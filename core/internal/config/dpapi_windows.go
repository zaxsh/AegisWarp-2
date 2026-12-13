//go:build windows

package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	cryptProtectUIForbidden  = 0x01
	cryptProtectLocalMachine = 0x04

	// Strict service SDDL: Owner SYSTEM, Group SYSTEM, Protected DACL granting Full Control
	// to SYSTEM and Delete-only to Builtin Administrators (matches specification verbatim).
	ServiceSecretSDDL = "O:SYG:SYD:P(A;;FA;;;SY)(A;;SD;;;BA)"
)

var (
	ErrSealedNotFound  = errors.New("sealed credential file not found")
	ErrSealedCorrupted = errors.New("sealed credential file corrupted and purged for re-registration")

	modCrypt32           = windows.NewLazySystemDLL("crypt32.dll")
	procCryptProtect     = modCrypt32.NewProc("CryptProtectData")
	procCryptUnprotect   = modCrypt32.NewProc("CryptUnprotectData")
	dpapiEntropyBytes    = []byte("AegisWarp-2::DPAPI::Custody::v2")
)

type dataBlob struct {
	cbData uint32
	pbData *byte
}

func makeBlob(b []byte) dataBlob {
	if len(b) == 0 {
		return dataBlob{}
	}
	return dataBlob{
		cbData: uint32(len(b)),
		pbData: &b[0],
	}
}

func copyAndFreeBlob(blob *dataBlob) []byte {
	if blob == nil || blob.pbData == nil || blob.cbData == 0 {
		return nil
	}
	out := make([]byte, blob.cbData)
	src := unsafe.Slice(blob.pbData, blob.cbData)
	copy(out, src)
	// Wipe plaintext in unmanaged memory before freeing.
	clear(src)
	_, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(blob.pbData)))
	return out
}

// SealDPAPI encrypts plaintext using Windows DPAPI.
// When localMachine is true (Windows Service mode), CRYPTPROTECT_LOCAL_MACHINE is used.
func SealDPAPI(plaintext []byte, localMachine bool) ([]byte, error) {
	if len(plaintext) == 0 {
		return nil, errors.New("cannot seal empty secret")
	}
	inBlob := makeBlob(plaintext)
	entropy := makeBlob(dpapiEntropyBytes)
	var outBlob dataBlob

	flags := uintptr(cryptProtectUIForbidden)
	if localMachine {
		flags |= cryptProtectLocalMachine
	}
	desc, _ := windows.UTF16PtrFromString("AegisWarp-2 Credential Custody")

	r1, _, err := procCryptProtect.Call(
		uintptr(unsafe.Pointer(&inBlob)),
		uintptr(unsafe.Pointer(desc)),
		uintptr(unsafe.Pointer(&entropy)),
		0,
		0,
		flags,
		uintptr(unsafe.Pointer(&outBlob)),
	)
	if r1 == 0 {
		return nil, fmt.Errorf("CryptProtectData failed: %w", err)
	}
	defer func() {
		if outBlob.pbData != nil {
			_, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(outBlob.pbData)))
		}
	}()
	out := make([]byte, outBlob.cbData)
	copy(out, unsafe.Slice(outBlob.pbData, outBlob.cbData))
	return out, nil
}

// UnsealDPAPI decrypts a Windows DPAPI ciphertext blob.
func UnsealDPAPI(ciphertext []byte) ([]byte, error) {
	if len(ciphertext) == 0 {
		return nil, ErrSealedCorrupted
	}
	inBlob := makeBlob(ciphertext)
	entropy := makeBlob(dpapiEntropyBytes)
	var outBlob dataBlob

	r1, _, err := procCryptUnprotect.Call(
		uintptr(unsafe.Pointer(&inBlob)),
		0,
		uintptr(unsafe.Pointer(&entropy)),
		0,
		0,
		uintptr(cryptProtectUIForbidden),
		uintptr(unsafe.Pointer(&outBlob)),
	)
	if r1 == 0 {
		return nil, fmt.Errorf("CryptUnprotectData failed: %w", err)
	}
	return copyAndFreeBlob(&outBlob), nil
}

// WriteSealedFile seals plaintext with DPAPI, atomically writes it to path,
// and applies the strict ServiceSecretSDDL when applyServiceACL is true.
func WriteSealedFile(path string, plaintext []byte, localMachine bool, applyServiceACL bool) error {
	sealed, err := SealDPAPI(plaintext, localMachine)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, sealed, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if applyServiceACL {
		if err := ApplyStrictSDDL(path, ServiceSecretSDDL); err != nil {
			return fmt.Errorf("apply SDDL to %s: %w", path, err)
		}
	}
	return nil
}

// ReadSealedFile reads and decrypts a DPAPI-sealed file.
// If the file is corrupted or undecryptable, it is automatically removed and ErrSealedCorrupted
// is returned so callers cleanly re-register without getting stuck in a crash loop.
func ReadSealedFile(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrSealedNotFound
		}
		return nil, err
	}
	plain, err := UnsealDPAPI(raw)
	if err != nil {
		// Deterministic corruption recovery: remove unreadable cache file.
		_ = os.Remove(path)
		return nil, fmt.Errorf("%w: %v", ErrSealedCorrupted, err)
	}
	return plain, nil
}

// ApplyStrictSDDL sets the DACL (and owner/group when running as SYSTEM/elevated) on a file path.
func ApplyStrictSDDL(path string, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	secInfo := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)
	var owner *windows.SID
	var group *windows.SID
	if o, _, oErr := sd.Owner(); oErr == nil && o != nil {
		owner = o
		secInfo |= windows.OWNER_SECURITY_INFORMATION
	}
	if g, _, gErr := sd.Group(); gErr == nil && g != nil {
		group = g
		secInfo |= windows.GROUP_SECURITY_INFORMATION
	}
	err = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, secInfo, owner, group, dacl, nil)
	if err != nil && owner != nil {
		// Non-SYSTEM administrators may not have SeRestorePrivilege to set owner=SYSTEM;
		// fall back cleanly to enforcing the protected DACL.
		return windows.SetNamedSecurityInfo(
			path,
			windows.SE_FILE_OBJECT,
			windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
			nil,
			nil,
			dacl,
			nil,
		)
	}
	return err
}
