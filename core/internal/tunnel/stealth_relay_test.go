//go:build windows

package tunnel

import (
	"context"
	"errors"
	"net"
	"testing"
)

func TestStealthRelayErrorClassification(t *testing.T) {
	// 1. Invalid URL -> permanently incompatible.
	rInvalid := NewStealthRelay("://bad-url", nil)
	_, _, err := rInvalid.ProbeReachability(context.Background())
	if !IsStealthRelayIncompatible(err) {
		t.Fatalf("expected invalid URL to be marked incompatible, got %v", err)
	}

	// 2. Transient i/o timeout -> NOT marked permanently incompatible.
	timeoutErr := &net.DNSError{Err: "i/o timeout", IsTimeout: true}
	rTimeout := NewStealthRelay("https://example.com", func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, timeoutErr
	})
	_, _, err = rTimeout.ProbeReachability(context.Background())
	if err == nil {
		t.Fatal("expected timeout error")
	}
	if IsStealthRelayIncompatible(err) {
		t.Fatalf("transient i/o timeout must NOT be marked incompatible, got %v", err)
	}

	// 3. context.DeadlineExceeded -> NOT marked permanently incompatible.
	rDeadline := NewStealthRelay("https://example.com", func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, context.DeadlineExceeded
	})
	_, _, err = rDeadline.ProbeReachability(context.Background())
	if err == nil || IsStealthRelayIncompatible(err) {
		t.Fatalf("deadline exceeded must NOT be marked incompatible, got %v", err)
	}

	// 4. Wrapped ErrStealthRelayIncompatible (HTTP 400/404/405 CONNECT rejection) -> incompatible.
	wrapped := errors.Join(ErrStealthRelayIncompatible, errors.New("HTTP 400"))
	if !IsStealthRelayIncompatible(wrapped) {
		t.Fatal("expected wrapped ErrStealthRelayIncompatible to be detected")
	}
}
