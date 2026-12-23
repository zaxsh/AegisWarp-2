package config

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestDefaultSettingsAndPersistence(t *testing.T) {
	def := DefaultSettings()
	if err := def.ValidateAndNormalize(); err != nil {
		t.Fatalf("default settings invalid: %v", err)
	}
	if def.Mode != ModeSmartHybrid {
		t.Fatalf("expected SmartHybrid default, got %s", def.Mode)
	}
	if !def.AutoReconnect.Enabled || def.AutoReconnect.MaxAttempts != 0 || def.AutoReconnect.DelaySeconds != 15 {
		t.Fatalf("unexpected auto-reconnect defaults: %+v", def.AutoReconnect)
	}
	if !def.ContentShield.Enabled || !def.ContentShield.YouTubeAdBlock || !def.ContentShield.StealthSurrogates || !def.ContentShield.BlockBrowserDoH {
		t.Fatalf("unexpected content_shield defaults: %+v", def.ContentShield)
	}

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")

	def.Mode = ModeFullAnycastPrivacy
	def.AutoReconnect.MaxAttempts = 5
	def.AutoReconnect.DelaySeconds = 20
	if err := SaveSettings(cfgPath, def); err != nil {
		t.Fatalf("SaveSettings failed: %v", err)
	}

	loaded, err := LoadSettings(cfgPath)
	if err != nil {
		t.Fatalf("LoadSettings failed: %v", err)
	}
	if loaded.Mode != ModeFullAnycastPrivacy || loaded.AutoReconnect.MaxAttempts != 5 || loaded.AutoReconnect.DelaySeconds != 20 {
		t.Fatalf("loaded mismatch: %+v", loaded)
	}
}

func TestValidationRejectsOutOfRangeValues(t *testing.T) {
	s := DefaultSettings()
	s.AutoReconnect.MaxAttempts = 25
	if err := s.ValidateAndNormalize(); err == nil {
		t.Fatal("expected error for MaxAttempts > 20")
	}

	s = DefaultSettings()
	s.AutoReconnect.DelaySeconds = 90
	if err := s.ValidateAndNormalize(); err == nil {
		t.Fatal("expected error for DelaySeconds > 60")
	}

	s = DefaultSettings()
	s.MTU = 1500
	if err := s.ValidateAndNormalize(); err == nil {
		t.Fatal("expected error for MTU > 1420")
	}
}

func TestDPAPIRoundTripAndCorruptionRecovery(t *testing.T) {
	dir := t.TempDir()
	secretPath := filepath.Join(dir, "warp_identity.sealed")
	payload := []byte(`{"device_id":"anon","private_key":"test-key"}`)

	if err := WriteSealedFile(secretPath, payload, false, false); err != nil {
		t.Fatalf("WriteSealedFile failed: %v", err)
	}

	rawOnDisk, err := os.ReadFile(secretPath)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}
	if bytes.Contains(rawOnDisk, []byte("test-key")) {
		t.Fatal("plaintext secret leaked onto disk!")
	}

	unsealed, err := ReadSealedFile(secretPath)
	if err != nil {
		t.Fatalf("ReadSealedFile failed: %v", err)
	}
	if !bytes.Equal(unsealed, payload) {
		t.Fatalf("unsealed mismatch: got %q want %q", unsealed, payload)
	}

	// Corrupt the sealed file and verify automatic cleanup + ErrSealedCorrupted recovery signal.
	if err := os.WriteFile(secretPath, []byte("corrupted-garbage-bytes"), 0o600); err != nil {
		t.Fatalf("write corrupt file: %v", err)
	}
	_, err = ReadSealedFile(secretPath)
	if !errors.Is(err, ErrSealedCorrupted) {
		t.Fatalf("expected ErrSealedCorrupted, got %v", err)
	}
	if _, statErr := os.Stat(secretPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("corrupted sealed file was not purged: %v", statErr)
	}
}

func TestValidateWireGuardConfigPathAndSettings(t *testing.T) {
	bad := []string{
		"",
		`\\attacker\share\wg0.conf`,
		`//attacker/share/wg0.conf`,
		`\\.\C:\wg0.conf`,
		`\\?\C:\wg0.conf`,
		`relative\wg0.conf`,
		`C:\Windows\System32\config\SAM`,
		`C:\temp\notes.txt`,
		"C:\\temp\\wg0.conf\x00.txt",
		"C:\\temp\\wg0\n.conf",
	}
	for _, p := range bad {
		if _, err := ValidateWireGuardConfigPath(p); err == nil {
			t.Fatalf("expected ValidateWireGuardConfigPath(%q) to fail", p)
		}
		s := DefaultSettings()
		s.Profiles = append(s.Profiles, WireGuardProfile{
			ID:            "wg-bad",
			Name:          "Bad",
			Type:          "wireguard",
			RawConfigPath: p,
		})
		if p != "" {
			if err := s.ValidateAndNormalize(); err == nil {
				t.Fatalf("expected ValidateAndNormalize to reject raw_config_path %q", p)
			}
		}
	}

	good := filepath.Join(t.TempDir(), "my-tunnel.conf")
	s := DefaultSettings()
	s.Profiles = append(s.Profiles, WireGuardProfile{
		ID:            "wg-good",
		Name:          "Good",
		Type:          "wireguard",
		RawConfigPath: "  " + good + "  ",
	})
	if err := s.ValidateAndNormalize(); err != nil {
		t.Fatalf("expected valid local .conf path to pass, got %v", err)
	}
	if s.Profiles[1].RawConfigPath != filepath.Clean(good) {
		t.Fatalf("expected normalized path %q, got %q", filepath.Clean(good), s.Profiles[1].RawConfigPath)
	}
}
