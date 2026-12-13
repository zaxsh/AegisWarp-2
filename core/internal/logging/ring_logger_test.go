package logging

import (
	"fmt"
	"strings"
	"testing"
)

func TestRedactSensitiveTokensAndIPs(t *testing.T) {
	cases := []struct {
		name     string
		in       string
		mustHide []string
	}{
		{
			name:     "ipv4 and bearer",
			in:       "Connected 203.0.113.45 with Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secretpayload",
			mustHide: []string{"203.0.113.45", "eyJhbGciOiJIUzI1NiJ9.secretpayload"},
		},
		{
			name:     "wireguard private key",
			in:       "private_key=yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk= token=abc123secret",
			mustHide: []string{"yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=", "abc123secret"},
		},
		{
			name:     "ipv6 address",
			in:       "Observed peer 2606:4700:4700::1111 on interface",
			mustHide: []string{"2606:4700:4700::1111"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := Redact(tc.in)
			if !strings.Contains(out, RedactedMarker) {
				t.Fatalf("expected %q in %q", RedactedMarker, out)
			}
			for _, secret := range tc.mustHide {
				if strings.Contains(out, secret) {
					t.Fatalf("secret %q leaked into redacted output %q", secret, out)
				}
			}
		})
	}
}

func TestRingLoggerBoundedOverwriteAndOrder(t *testing.T) {
	logger := NewRingLogger(5)
	for i := 1; i <= 12; i++ {
		logger.Info("test", "event %d from 198.51.100.%d", i, i)
	}

	if got := logger.Count(); got != 5 {
		t.Fatalf("expected bounded count 5, got %d", got)
	}
	entries := logger.Snapshot(0)
	if len(entries) != 5 {
		t.Fatalf("expected 5 entries, got %d", len(entries))
	}
	for idx, e := range entries {
		wantSeq := uint64(8 + idx)
		if e.Seq != wantSeq {
			t.Fatalf("entry[%d] seq=%d want=%d", idx, e.Seq, wantSeq)
		}
		if strings.Contains(e.Message, "198.51.100.") {
			t.Fatalf("IP leaked in entry: %s", e.Message)
		}
		wantPrefix := fmt.Sprintf("event %d from [REDACTED]", 8+idx)
		if e.Message != wantPrefix {
			t.Fatalf("unexpected message %q want %q", e.Message, wantPrefix)
		}
	}

	lastTwo := logger.Snapshot(2)
	if len(lastTwo) != 2 || lastTwo[0].Seq != 11 || lastTwo[1].Seq != 12 {
		t.Fatalf("unexpected Snapshot(2): %+v", lastTwo)
	}

	logger.Clear()
	if logger.Count() != 0 {
		t.Fatalf("expected count 0 after clear")
	}
}
