//go:build windows

package shield

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/aegiswarp/aegiswarp-2/core/internal/config"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	RootCACommonName   = "AegisWarp Local Content Shield CA"
	RootCAOrganization = "AegisWarp Local Machine"

	caCertFileName = "content_shield_ca.crt"
	caKeyFileName  = "content_shield_ca.key.sealed"

	// Win32 CryptoAPI constants (wincrypt.h)
	certStoreReadOnlyFlag = 0x00008000
	certEncodingType      = windows.X509_ASN_ENCODING | windows.PKCS_7_ASN_ENCODING
	certFindSHA1Hash      = 0x00010000
)

var (
	modCrypt32Store         = windows.NewLazySystemDLL("crypt32.dll")
	procCertAddEncodedCert  = modCrypt32Store.NewProc("CertAddEncodedCertificateToStore")
	procCertFindCertInStore = modCrypt32Store.NewProc("CertFindCertificateInStore")
	procCertDeleteCert      = modCrypt32Store.NewProc("CertDeleteCertificateFromStore")

	// rootStoreEpoch increments whenever AegisWarp installs or uninstalls root CAs so
	// cached trust state invalidates immediately without re-enumerating LocalMachine\ROOT per flow.
	rootStoreEpoch atomic.Uint64
)

const rootTrustCacheTTL = 60 * time.Second

type cryptoHashBlob struct {
	cbData uint32
	pbData *byte
}

type leafCacheEntry struct {
	cert      *tls.Certificate
	expiresAt time.Time
}

// CertAuthority manages a unique, per-machine locally generated ECDSA P-256 Root CA
// whose private key is sealed at rest via Windows DPAPI + strict SYSTEM ACL,
// and mints short-lived leaf certificates on demand for selective Content Shield hosts.
type CertAuthority struct {
	rootCert      *x509.Certificate
	rootDER       []byte
	rootKey       *ecdsa.PrivateKey
	thumbprint    [20]byte
	thumbprintHex string
	inMemory      bool

	mu        sync.RWMutex
	leafCache map[string]leafCacheEntry

	// Lock-free cache for IsInstalledInMachineRoot() so hot-path DNS/TCP/UDP checks
	// never re-enumerate LocalMachine\ROOT (~300+ certs + SHA-1 hashes) per flow.
	trustCached          atomic.Bool
	trustCheckedUnixNano atomic.Int64
	trustCachedEpoch     atomic.Uint64
}

// NewInMemoryCA generates an ephemeral in-memory CA for automated unit/integration tests
// without touching disk, the Windows certificate store, or the registry.
func NewInMemoryCA() (*CertAuthority, error) {
	cert, der, key, err := generateRootCA()
	if err != nil {
		return nil, err
	}
	sum := sha1.Sum(der)
	return &CertAuthority{
		rootCert:      cert,
		rootDER:       der,
		rootKey:       key,
		thumbprint:    sum,
		thumbprintHex: strings.ToUpper(hex.EncodeToString(sum[:])),
		inMemory:      true,
		leafCache:     make(map[string]leafCacheEntry, 64),
	}, nil
}

// LoadOrCreateCA loads the per-machine DPAPI-sealed Content Shield CA from dataDir, or generates
// a brand-new unique CA if missing/corrupted. When installInStore is true, it ensures the CA is
// trusted in Windows LocalMachine\Root and enables Firefox Enterprise Roots policy.
func LoadOrCreateCA(dataDir string, serviceMode bool, installInStore bool) (*CertAuthority, error) {
	if dataDir == "" {
		return nil, errors.New("dataDir is required for persistent Content Shield CA")
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}

	certPath := filepath.Join(dataDir, caCertFileName)
	keyPath := filepath.Join(dataDir, caKeyFileName)

	ca, err := loadCAFromDisk(certPath, keyPath)
	if err != nil {
		// Missing or corrupted sealed key -> generate a fresh unique per-machine CA.
		cert, der, key, genErr := generateRootCA()
		if genErr != nil {
			return nil, fmt.Errorf("generate Content Shield CA: %w", genErr)
		}
		if saveErr := saveCAToDisk(certPath, keyPath, der, key, serviceMode); saveErr != nil {
			return nil, fmt.Errorf("persist Content Shield CA: %w", saveErr)
		}
		sum := sha1.Sum(der)
		ca = &CertAuthority{
			rootCert:      cert,
			rootDER:       der,
			rootKey:       key,
			thumbprint:    sum,
			thumbprintHex: strings.ToUpper(hex.EncodeToString(sum[:])),
			leafCache:     make(map[string]leafCacheEntry, 128),
		}
	}

	if installInStore {
		if err := ca.EnsureInstalledInMachineRoot(); err != nil {
			return ca, err
		}
		_ = EnableFirefoxEnterpriseRoots()
	}
	return ca, nil
}

func generateRootCA() (*x509.Certificate, []byte, *ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	serial, err := randomSerialNumber()
	if err != nil {
		return nil, nil, nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   RootCACommonName,
			Organization: []string{RootCAOrganization},
		},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, nil, err
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, err
	}
	return parsed, der, key, nil
}

func saveCAToDisk(certPath, keyPath string, der []byte, key *ecdsa.PrivateKey, serviceMode bool) error {
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	tmpCert := certPath + ".tmp"
	if err := os.WriteFile(tmpCert, certPEM, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmpCert, certPath); err != nil {
		_ = os.Remove(tmpCert)
		return err
	}

	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	defer clear(keyDER)
	defer clear(keyPEM)

	return config.WriteSealedFile(keyPath, keyPEM, serviceMode, serviceMode)
}

func loadCAFromDisk(certPath, keyPath string) (*CertAuthority, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(certPEM)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return nil, errors.New("invalid CA certificate PEM")
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return nil, err
	}
	if time.Now().UTC().After(cert.NotAfter.Add(-30 * 24 * time.Hour)) {
		return nil, errors.New("CA certificate expired or expiring soon")
	}

	keyPEM, err := config.ReadSealedFile(keyPath)
	if err != nil {
		return nil, err
	}
	defer clear(keyPEM)

	kBlk, _ := pem.Decode(keyPEM)
	if kBlk == nil {
		return nil, errors.New("invalid CA key PEM")
	}
	key, err := x509.ParseECPrivateKey(kBlk.Bytes)
	if err != nil {
		return nil, err
	}

	sum := sha1.Sum(blk.Bytes)
	return &CertAuthority{
		rootCert:      cert,
		rootDER:       append([]byte(nil), blk.Bytes...),
		rootKey:       key,
		thumbprint:    sum,
		thumbprintHex: strings.ToUpper(hex.EncodeToString(sum[:])),
		leafCache:     make(map[string]leafCacheEntry, 128),
	}, nil
}

func (c *CertAuthority) RootCertificate() *x509.Certificate { return c.rootCert }
func (c *CertAuthority) RootDER() []byte                    { return c.rootDER }
func (c *CertAuthority) Thumbprint() string                 { return c.thumbprintHex }
func (c *CertAuthority) IsInMemory() bool                   { return c.inMemory }

// RootCertPool returns an x509.CertPool trusting this CA (used by automated tests).
func (c *CertAuthority) RootCertPool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(c.rootCert)
	return pool
}

// MintLeafCert returns a cached or freshly minted ECDSA P-256 leaf TLS certificate for host.
func (c *CertAuthority) MintLeafCert(host string) (*tls.Certificate, error) {
	h := strings.TrimSpace(strings.ToLower(strings.TrimSuffix(host, ".")))
	if h == "" {
		return nil, errors.New("empty hostname for leaf certificate")
	}
	now := time.Now().UTC()

	c.mu.RLock()
	if ent, ok := c.leafCache[h]; ok && now.Before(ent.expiresAt) {
		c.mu.RUnlock()
		return ent.cert, nil
	}
	c.mu.RUnlock()

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerialNumber()
	if err != nil {
		return nil, err
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   h,
			Organization: []string{"AegisWarp Local Content Shield"},
		},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(30 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ip := net.ParseIP(h); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{h}
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.rootCert, &leafKey.PublicKey, c.rootKey)
	if err != nil {
		return nil, err
	}
	leafParsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	tlsCert := &tls.Certificate{
		Certificate: [][]byte{der, c.rootDER},
		PrivateKey:  leafKey,
		Leaf:        leafParsed,
	}

	c.mu.Lock()
	if len(c.leafCache) >= 512 {
		// Evict expired entries first, then clear half if still full.
		evicted := 0
		for k, v := range c.leafCache {
			if now.After(v.expiresAt) {
				delete(c.leafCache, k)
				evicted++
			}
		}
		if evicted == 0 {
			for k := range c.leafCache {
				delete(c.leafCache, k)
				evicted++
				if evicted >= 128 {
					break
				}
			}
		}
	}
	c.leafCache[h] = leafCacheEntry{
		cert:      tlsCert,
		expiresAt: now.Add(24 * time.Hour),
	}
	c.mu.Unlock()

	return tlsCert, nil
}

// IsInstalledInMachineRoot checks whether this exact CA thumbprint is present in LocalMachine\Root.
// Results are cached lock-free for 60s (and invalidated immediately on install/uninstall) so every
// DNS/TCP/UDP flow check costs ~1 ns instead of enumerating the Windows certificate store.
func (c *CertAuthority) IsInstalledInMachineRoot() bool {
	if c.inMemory {
		return true
	}
	now := time.Now().UnixNano()
	curEpoch := rootStoreEpoch.Load()
	checked := c.trustCheckedUnixNano.Load()
	if checked > 0 && c.trustCachedEpoch.Load() == curEpoch && now-checked < int64(rootTrustCacheTTL) {
		return c.trustCached.Load()
	}
	installed := IsThumbprintInMachineRoot(c.thumbprint[:])
	c.trustCached.Store(installed)
	c.trustCachedEpoch.Store(curEpoch)
	c.trustCheckedUnixNano.Store(now)
	return installed
}

// InvalidateTrustCache clears the cached Windows root store check (used after external store changes).
func (c *CertAuthority) InvalidateTrustCache() {
	c.trustCheckedUnixNano.Store(0)
}

// EnsureInstalledInMachineRoot installs this unique per-machine CA into Windows LocalMachine\Root
// (idempotent; skips write if already present).
func (c *CertAuthority) EnsureInstalledInMachineRoot() error {
	if c.inMemory {
		return nil
	}
	if c.IsInstalledInMachineRoot() {
		return nil
	}

	storeName, _ := windows.UTF16PtrFromString("ROOT")
	hStore, err := windows.CertOpenStore(
		windows.CERT_STORE_PROV_SYSTEM,
		0,
		0,
		windows.CERT_SYSTEM_STORE_LOCAL_MACHINE,
		uintptr(unsafe.Pointer(storeName)),
	)
	if err != nil || hStore == 0 {
		return fmt.Errorf("CertOpenStore(LocalMachine\\ROOT) failed (elevation required?): %w", err)
	}
	defer windows.CertCloseStore(hStore, 0)

	r1, _, addErr := procCertAddEncodedCert.Call(
		uintptr(hStore),
		uintptr(certEncodingType),
		uintptr(unsafe.Pointer(&c.rootDER[0])),
		uintptr(len(c.rootDER)),
		windows.CERT_STORE_ADD_REPLACE_EXISTING,
		0,
	)
	if r1 == 0 {
		return fmt.Errorf("CertAddEncodedCertificateToStore failed: %w", addErr)
	}
	ep := rootStoreEpoch.Add(1)
	c.trustCached.Store(true)
	c.trustCachedEpoch.Store(ep)
	c.trustCheckedUnixNano.Store(time.Now().UnixNano())
	return nil
}

// IsThumbprintInMachineRoot checks if a certificate matching the 20-byte SHA-1 thumbprint exists in LocalMachine\ROOT.
func IsThumbprintInMachineRoot(sha1Hash []byte) bool {
	if len(sha1Hash) != 20 {
		return false
	}
	storeName, _ := windows.UTF16PtrFromString("ROOT")
	hStore, err := windows.CertOpenStore(
		windows.CERT_STORE_PROV_SYSTEM,
		0,
		0,
		windows.CERT_SYSTEM_STORE_LOCAL_MACHINE|certStoreReadOnlyFlag,
		uintptr(unsafe.Pointer(storeName)),
	)
	if err != nil || hStore == 0 {
		return false
	}
	defer windows.CertCloseStore(hStore, 0)

	var prev *windows.CertContext
	for {
		cur, enumErr := windows.CertEnumCertificatesInStore(hStore, prev)
		if enumErr != nil || cur == nil {
			break
		}
		if cur.EncodedCert != nil && cur.Length > 0 {
			der := unsafe.Slice(cur.EncodedCert, cur.Length)
			sum := sha1.Sum(der)
			if string(sum[:]) == string(sha1Hash) {
				_ = windows.CertFreeCertificateContext(cur)
				return true
			}
		}
		prev = cur
	}
	return false
}

// UninstallAllAegisWarpRootCAs removes any AegisWarp Local Content Shield CA certificates from
// Windows LocalMachine\Root. Used by --restore-internet and uninstall cleanup.
func UninstallAllAegisWarpRootCAs() (int, error) {
	storeName, _ := windows.UTF16PtrFromString("ROOT")
	hStore, err := windows.CertOpenStore(
		windows.CERT_STORE_PROV_SYSTEM,
		0,
		0,
		windows.CERT_SYSTEM_STORE_LOCAL_MACHINE,
		uintptr(unsafe.Pointer(storeName)),
	)
	if err != nil || hStore == 0 {
		return 0, fmt.Errorf("CertOpenStore(LocalMachine\\ROOT) failed: %w", err)
	}
	defer windows.CertCloseStore(hStore, 0)

	var toDelete [][]byte
	var prev *windows.CertContext
	for {
		cur, enumErr := windows.CertEnumCertificatesInStore(hStore, prev)
		if enumErr != nil || cur == nil {
			break
		}
		if cur.EncodedCert != nil && cur.Length > 0 {
			der := unsafe.Slice(cur.EncodedCert, cur.Length)
			if parsed, pErr := x509.ParseCertificate(der); pErr == nil {
				if parsed.Subject.CommonName == RootCACommonName {
					sum := sha1.Sum(der)
					h := make([]byte, 20)
					copy(h, sum[:])
					toDelete = append(toDelete, h)
				}
			}
		}
		prev = cur
	}

	removed := 0
	for _, hash := range toDelete {
		blob := cryptoHashBlob{cbData: uint32(len(hash)), pbData: &hash[0]}
		ctxPtr, _, _ := procCertFindCertInStore.Call(
			uintptr(hStore),
			uintptr(certEncodingType),
			0,
			certFindSHA1Hash,
			uintptr(unsafe.Pointer(&blob)),
			0,
		)
		if ctxPtr != 0 {
			// CertDeleteCertificateFromStore frees ctxPtr on both success and failure.
			r1, _, _ := procCertDeleteCert.Call(ctxPtr)
			if r1 != 0 {
				removed++
			}
		}
	}
	rootStoreEpoch.Add(1)
	return removed, nil
}

// InspectInstalledCA inspects the persisted CA file in dataDir and checks whether it is trusted in LocalMachine\Root.
func InspectInstalledCA(dataDir string) (present bool, trusted bool, thumbprint string) {
	if dataDir == "" {
		return false, false, ""
	}
	certPEM, err := os.ReadFile(filepath.Join(dataDir, caCertFileName))
	if err != nil {
		return false, false, ""
	}
	blk, _ := pem.Decode(certPEM)
	if blk == nil {
		return false, false, ""
	}
	sum := sha1.Sum(blk.Bytes)
	return true, IsThumbprintInMachineRoot(sum[:]), strings.ToUpper(hex.EncodeToString(sum[:]))
}

// EnableFirefoxEnterpriseRoots sets HKLM\SOFTWARE\Policies\Mozilla\Firefox\Certificates\ImportEnterpriseRoots=1
// so Mozilla Firefox trusts the Windows LocalMachine\Root store automatically (same mechanism used by AdGuard).
func EnableFirefoxEnterpriseRoots() error {
	key, _, err := registry.CreateKey(
		registry.LOCAL_MACHINE,
		`SOFTWARE\Policies\Mozilla\Firefox\Certificates`,
		registry.SET_VALUE,
	)
	if err != nil {
		return err
	}
	defer key.Close()
	return key.SetDWordValue("ImportEnterpriseRoots", 1)
}

func randomSerialNumber() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, err
	}
	if n.Sign() <= 0 {
		n = big.NewInt(1)
	}
	return n, nil
}
