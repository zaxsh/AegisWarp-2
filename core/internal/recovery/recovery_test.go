//go:build windows

package recovery

import (
	"context"
	"errors"
	"runtime"
	"sync/atomic"
	"testing"
)

func TestExecuteRequiresElevationGracefully(t *testing.T) {
	if IsElevated() {
		t.Skip("running elevated; skipping unprivileged elevation-hint check")
	}
	rep, err := Execute(context.Background(), t.TempDir(), "", false)
	if !errors.Is(err, ErrElevationRequired) {
		t.Fatalf("expected ErrElevationRequired when unprivileged, got %v", err)
	}
	if rep.Elevated {
		t.Fatal("expected report.Elevated=false")
	}
}

func TestBootCleanupSkipsWhenServiceOrLockActive(t *testing.T) {
	cases := []struct {
		name string
		deps BootCleanupDeps
	}{
		{
			name: "session lock held",
			deps: BootCleanupDeps{
				TryAcquireSessionLock: func() (func(), bool, error) { return nil, true, nil },
				QueryServiceActive:    func() (bool, string, error) { return false, "SERVICE_STOPPED", nil },
				QueryPipeSession:      func(context.Context) (bool, string, error) { return false, "", nil },
			},
		},
		{
			name: "SCM running",
			deps: BootCleanupDeps{
				TryAcquireSessionLock: func() (func(), bool, error) { return func() {}, false, nil },
				QueryServiceActive:    func() (bool, string, error) { return true, "SERVICE_RUNNING", nil },
				QueryPipeSession:      func(context.Context) (bool, string, error) { return false, "", nil },
			},
		},
		{
			name: "IPC pipe active",
			deps: BootCleanupDeps{
				TryAcquireSessionLock: func() (func(), bool, error) { return func() {}, false, nil },
				QueryServiceActive:    func() (bool, string, error) { return false, "SERVICE_STOPPED", nil },
				QueryPipeSession:      func(context.Context) (bool, string, error) { return true, "state=Connected", nil },
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var wfpCalled, tunCalled, caCalled, dnsCalled atomic.Bool
			ops := CleanupOps{
				CheckElevation: func() bool { return true },
				RemoveWFP:      func() error { wfpCalled.Store(true); return nil },
				CleanupTUN:     func(string) (bool, error) { tunCalled.Store(true); return true, nil },
				RemoveCA:       func() (int, error) { caCalled.Store(true); return 1, nil },
				FlushDNS:       func(context.Context) error { dnsCalled.Store(true); return nil },
			}
			rep, err := ExecuteWithDeps(context.Background(), t.TempDir(), "", true, tc.deps, ops)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !rep.Skipped || rep.SkipReason == "" {
				t.Fatalf("expected Skipped=true with reason, got %+v", rep)
			}
			if wfpCalled.Load() || tunCalled.Load() || caCalled.Load() || dnsCalled.Load() {
				t.Fatalf("boot-cleanup touched active state! wfp=%v tun=%v ca=%v dns=%v",
					wfpCalled.Load(), tunCalled.Load(), caCalled.Load(), dnsCalled.Load())
			}
		})
	}
}

func TestBootCleanupRunsWhenServiceStoppedAndLockFree(t *testing.T) {
	var released, wfpCalled, tunCalled, caCalled, dnsCalled atomic.Bool
	deps := BootCleanupDeps{
		TryAcquireSessionLock: func() (func(), bool, error) {
			return func() { released.Store(true) }, false, nil
		},
		QueryServiceActive: func() (bool, string, error) { return false, "SERVICE_STOPPED", nil },
		QueryPipeSession:   func(context.Context) (bool, string, error) { return false, "", nil },
	}
	ops := CleanupOps{
		CheckElevation: func() bool { return true },
		RemoveWFP:      func() error { wfpCalled.Store(true); return nil },
		CleanupTUN:     func(string) (bool, error) { tunCalled.Store(true); return true, nil },
		RemoveCA:       func() (int, error) { caCalled.Store(true); return 1, nil },
		FlushDNS:       func(context.Context) error { dnsCalled.Store(true); return nil },
	}

	rep, err := ExecuteWithDeps(context.Background(), t.TempDir(), "", true, deps, ops)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if rep.Skipped {
		t.Fatalf("expected boot-cleanup to run when service is stopped, got Skipped=%q", rep.SkipReason)
	}
	if !wfpCalled.Load() || !tunCalled.Load() || !dnsCalled.Load() {
		t.Fatalf("expected WFP/TUN/DNS cleanup to run, got wfp=%v tun=%v dns=%v",
			wfpCalled.Load(), tunCalled.Load(), dnsCalled.Load())
	}
	if caCalled.Load() {
		t.Fatal("boot-cleanup must NOT remove local Content Shield CA")
	}
	if !released.Load() {
		t.Fatal("expected session lock to be released")
	}
}

func TestManualRestoreInternetRunsEvenWhenServiceAndLockActive(t *testing.T) {
	var lockChecked, svcChecked, pipeChecked atomic.Bool
	var wfpCalled, tunCalled, caCalled, dnsCalled atomic.Bool
	deps := BootCleanupDeps{
		TryAcquireSessionLock: func() (func(), bool, error) {
			lockChecked.Store(true)
			return nil, true, nil
		},
		QueryServiceActive: func() (bool, string, error) {
			svcChecked.Store(true)
			return true, "SERVICE_RUNNING", nil
		},
		QueryPipeSession: func(context.Context) (bool, string, error) {
			pipeChecked.Store(true)
			return true, "state=Connected", nil
		},
	}
	ops := CleanupOps{
		CheckElevation: func() bool { return true },
		RemoveWFP:      func() error { wfpCalled.Store(true); return nil },
		CleanupTUN:     func(string) (bool, error) { tunCalled.Store(true); return true, nil },
		RemoveCA:       func() (int, error) { caCalled.Store(true); return 1, nil },
		FlushDNS:       func(context.Context) error { dnsCalled.Store(true); return nil },
	}

	rep, err := ExecuteWithDeps(context.Background(), t.TempDir(), "", false, deps, ops)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if rep.Skipped {
		t.Fatal("manual --restore-internet must NEVER be skipped")
	}
	if lockChecked.Load() || svcChecked.Load() || pipeChecked.Load() {
		t.Fatal("manual --restore-internet must NOT block on session lock or SCM/pipe checks")
	}
	if !wfpCalled.Load() || !tunCalled.Load() || !caCalled.Load() || !dnsCalled.Load() {
		t.Fatalf("expected full cleanup including CA, got wfp=%v tun=%v ca=%v dns=%v",
			wfpCalled.Load(), tunCalled.Load(), caCalled.Load(), dnsCalled.Load())
	}
}

func TestNamedMutexPreventsDoubleAcquire(t *testing.T) {
	name := `Local\AegisWarp2SessionTest-` + t.Name()
	// Windows mutexes are re-entrant on the same OS thread, so hold lock 1 and probe lock 2
	// on distinct OS-locked threads to accurately simulate cross-process contention.
	acquired := make(chan struct{})
	release := make(chan struct{})
	done1 := make(chan error, 1)

	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		rel1, busy1, err := TryAcquireNamedMutex(name)
		if err != nil || busy1 || rel1 == nil {
			done1 <- errors.New("first acquire failed")
			close(acquired)
			return
		}
		defer rel1()
		close(acquired)
		<-release
		done1 <- nil
	}()
	<-acquired

	done2 := make(chan struct {
		busy bool
		err  error
	}, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		rel2, busy2, err := TryAcquireNamedMutex(name)
		if rel2 != nil {
			rel2()
		}
		done2 <- struct {
			busy bool
			err  error
		}{busy: busy2, err: err}
	}()
	res2 := <-done2
	if res2.err != nil || !res2.busy {
		close(release)
		<-done1
		t.Fatalf("second acquire from another thread should report busy=true: busy=%v err=%v", res2.busy, res2.err)
	}

	close(release)
	if err := <-done1; err != nil {
		t.Fatalf("holder error: %v", err)
	}

	rel3, busy3, err := TryAcquireNamedMutex(name)
	if err != nil || busy3 || rel3 == nil {
		t.Fatalf("third acquire after release failed: busy=%v err=%v", busy3, err)
	}
	rel3()
}
