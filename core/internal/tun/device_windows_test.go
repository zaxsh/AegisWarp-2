//go:build windows

package tun

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wintun"
)

func TestCreateAdapterWithFallback_DeterministicSuccess(t *testing.T) {
	want := &wintun.Adapter{}
	var calls []*windows.GUID
	ops := wintunAdapterOps{
		openAdapter: func(name string) (*wintun.Adapter, error) {
			return nil, windows.ERROR_FILE_NOT_FOUND
		},
		createAdapter: func(name, tunnelType string, guid *windows.GUID) (*wintun.Adapter, error) {
			calls = append(calls, guid)
			return want, nil
		},
		closeAdapter: func(a *wintun.Adapter) error { return nil },
		settleDelay:  time.Millisecond,
	}

	got, usedFallback, err := createAdapterWithFallback(context.Background(), ops, AdapterName, AdapterTunnelType, &adapterGUID)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != want || usedFallback {
		t.Fatalf("got=(%p, fallback=%v), want=(%p, false)", got, usedFallback, want)
	}
	if len(calls) != 1 || calls[0] != &adapterGUID {
		t.Fatalf("expected 1 deterministic GUID call, got %d (%v)", len(calls), calls)
	}
}

func TestCreateAdapterWithFallback_RecoversFromWedgedGUIDFileNotFound(t *testing.T) {
	want := &wintun.Adapter{}
	var calls []*windows.GUID
	ops := wintunAdapterOps{
		openAdapter: func(name string) (*wintun.Adapter, error) {
			return nil, windows.ERROR_FILE_NOT_FOUND
		},
		createAdapter: func(name, tunnelType string, guid *windows.GUID) (*wintun.Adapter, error) {
			calls = append(calls, guid)
			if guid != nil {
				// Simulates Windows Kernel-PnP Event 411 (0x1F / 0xC00002F0) -> 15s WaitForInterface timeout.
				return nil, windows.ERROR_FILE_NOT_FOUND
			}
			return want, nil
		},
		closeAdapter: func(a *wintun.Adapter) error { return nil },
		settleDelay:  time.Millisecond,
	}

	got, usedFallback, err := createAdapterWithFallback(context.Background(), ops, AdapterName, AdapterTunnelType, &adapterGUID)
	if err != nil {
		t.Fatalf("expected fresh-GUID fallback to recover, got error: %v", err)
	}
	if got != want || !usedFallback {
		t.Fatalf("got=(%p, fallback=%v), want=(%p, true)", got, usedFallback, want)
	}
	if len(calls) != 2 || calls[0] != &adapterGUID || calls[1] != nil {
		t.Fatalf("expected [deterministic, nil] calls, got %v", calls)
	}
}

func TestCreateAdapterWithFallback_AccessDeniedDoesNotRetryAndReportsElevation(t *testing.T) {
	var callCount int
	ops := wintunAdapterOps{
		openAdapter: func(name string) (*wintun.Adapter, error) {
			return nil, windows.ERROR_ACCESS_DENIED
		},
		createAdapter: func(name, tunnelType string, guid *windows.GUID) (*wintun.Adapter, error) {
			callCount++
			return nil, windows.ERROR_ACCESS_DENIED
		},
		closeAdapter: func(a *wintun.Adapter) error { return nil },
		settleDelay:  time.Millisecond,
	}

	_, _, err := createAdapterWithFallback(context.Background(), ops, AdapterName, AdapterTunnelType, &adapterGUID)
	if err == nil {
		t.Fatal("expected error on ERROR_ACCESS_DENIED")
	}
	if callCount != 1 {
		t.Fatalf("expected no fallback retry on ERROR_ACCESS_DENIED, got %d calls", callCount)
	}
	if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Fatalf("expected wrapped ERROR_ACCESS_DENIED, got %v", err)
	}
	if !strings.Contains(strings.ToLower(err.Error()), "elevation") {
		t.Fatalf("expected elevation hint for ERROR_ACCESS_DENIED, got %q", err.Error())
	}
}

func TestCreateAdapterWithFallback_BothFailFileNotFoundGivesAccurateDiagnostic(t *testing.T) {
	ops := wintunAdapterOps{
		openAdapter: func(name string) (*wintun.Adapter, error) {
			return nil, windows.ERROR_FILE_NOT_FOUND
		},
		createAdapter: func(name, tunnelType string, guid *windows.GUID) (*wintun.Adapter, error) {
			return nil, windows.ERROR_FILE_NOT_FOUND
		},
		closeAdapter: func(a *wintun.Adapter) error { return nil },
		settleDelay:  time.Millisecond,
	}

	_, _, err := createAdapterWithFallback(context.Background(), ops, AdapterName, AdapterTunnelType, &adapterGUID)
	if err == nil {
		t.Fatal("expected error when both deterministic and fresh-GUID attempts fail")
	}
	if !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		t.Fatalf("expected wrapped ERROR_FILE_NOT_FOUND, got %v", err)
	}
	if strings.Contains(strings.ToLower(err.Error()), "elevation required") {
		t.Fatalf("ERROR_FILE_NOT_FOUND must not blame elevation: %q", err.Error())
	}
}

func TestCreateAdapterWithFallback_HonorsCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	var called bool
	ops := wintunAdapterOps{
		openAdapter: func(name string) (*wintun.Adapter, error) {
			called = true
			return nil, windows.ERROR_FILE_NOT_FOUND
		},
		createAdapter: func(name, tunnelType string, guid *windows.GUID) (*wintun.Adapter, error) {
			called = true
			return &wintun.Adapter{}, nil
		},
		closeAdapter: func(a *wintun.Adapter) error { return nil },
		settleDelay:  time.Millisecond,
	}

	_, _, err := createAdapterWithFallback(ctx, ops, AdapterName, AdapterTunnelType, &adapterGUID)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if called {
		t.Fatal("must not call wintun APIs when context is already cancelled")
	}
}
