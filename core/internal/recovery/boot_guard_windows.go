//go:build windows

package recovery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	// SessionMutexName is held by AegisWarp2Service for the lifetime of its runtime
	// so --boot-cleanup never tears down an active or starting session.
	SessionMutexName = `Global\AegisWarp2Session`
	DefaultSvcName   = "AegisWarp2Service"
	DefaultPipePath  = `\\.\pipe\AegisWarp2`
)

// BootCleanupDeps abstracts active-session probes for deterministic testing.
type BootCleanupDeps struct {
	TryAcquireSessionLock func() (release func(), busy bool, err error)
	QueryServiceActive    func() (active bool, state string, err error)
	QueryPipeSession      func(ctx context.Context) (active bool, detail string, err error)
}

func defaultBootCleanupDeps() BootCleanupDeps {
	return BootCleanupDeps{
		TryAcquireSessionLock: func() (func(), bool, error) {
			return TryAcquireNamedMutex(SessionMutexName)
		},
		QueryServiceActive: func() (bool, string, error) {
			return QueryServiceActive(DefaultSvcName)
		},
		QueryPipeSession: func(ctx context.Context) (bool, string, error) {
			return QueryPipeSession(ctx, DefaultPipePath)
		},
	}
}

// AcquireSessionLock acquires the named cross-process session mutex, retrying briefly
// if a previous service instance is in the middle of OS handle teardown.
func AcquireSessionLock(name string, waitTimeout time.Duration) (release func(), busy bool, err error) {
	if strings.TrimSpace(name) == "" {
		name = SessionMutexName
	}
	deadline := time.Now().Add(waitTimeout)
	for {
		rel, isBusy, aErr := TryAcquireNamedMutex(name)
		if aErr != nil {
			return nil, false, aErr
		}
		if !isBusy {
			return rel, false, nil
		}
		if waitTimeout <= 0 || time.Now().After(deadline) {
			return nil, true, nil
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// TryAcquireNamedMutex attempts a non-blocking acquire on a named Windows mutex.
// The handle is owned by a dedicated OS-locked goroutine so ReleaseMutex always runs on
// the exact owning thread regardless of Go goroutine scheduling.
// Returns (release, false, nil) on WAIT_OBJECT_0 or WAIT_ABANDONED (crashed previous holder),
// and (nil, true, nil) on WAIT_TIMEOUT (another live process holds the mutex).
func TryAcquireNamedMutex(name string) (release func(), busy bool, err error) {
	type result struct {
		rel  func()
		busy bool
		err  error
	}
	resCh := make(chan result, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		namePtr, pErr := windows.UTF16PtrFromString(name)
		if pErr != nil {
			resCh <- result{err: pErr}
			return
		}
		h, cErr := windows.CreateMutex(nil, false, namePtr)
		if cErr != nil && !errors.Is(cErr, windows.ERROR_ALREADY_EXISTS) {
			resCh <- result{err: fmt.Errorf("CreateMutex(%s): %w", name, cErr)}
			return
		}
		if h == 0 {
			resCh <- result{err: fmt.Errorf("CreateMutex(%s) returned null handle", name)}
			return
		}

		rc, waitErr := windows.WaitForSingleObject(h, 0)
		switch rc {
		case windows.WAIT_OBJECT_0, windows.WAIT_ABANDONED:
			stopCh := make(chan struct{})
			doneCh := make(chan struct{})
			var once sync.Once
			rel := func() {
				once.Do(func() {
					close(stopCh)
					<-doneCh
				})
			}
			resCh <- result{rel: rel}
			<-stopCh
			_ = windows.ReleaseMutex(h)
			_ = windows.CloseHandle(h)
			close(doneCh)
		case uint32(windows.WAIT_TIMEOUT):
			_ = windows.CloseHandle(h)
			resCh <- result{busy: true}
		default:
			_ = windows.CloseHandle(h)
			if waitErr != nil {
				resCh <- result{err: fmt.Errorf("WaitForSingleObject(%s): %w", name, waitErr)}
				return
			}
			resCh <- result{err: fmt.Errorf("WaitForSingleObject(%s) returned 0x%X", name, rc)}
		}
	}()

	r := <-resCh
	return r.rel, r.busy, r.err
}

// QueryServiceActive checks Windows SCM to see if the service is running or starting.
func QueryServiceActive(serviceName string) (active bool, state string, err error) {
	m, err := mgr.Connect()
	if err != nil {
		return false, "", err
	}
	defer m.Disconnect()

	s, err := m.OpenService(serviceName)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return false, "NotInstalled", nil
		}
		return false, "", err
	}
	defer s.Close()

	st, err := s.Query()
	if err != nil {
		return false, "", err
	}
	switch st.State {
	case svc.Running:
		return true, "SERVICE_RUNNING", nil
	case svc.StartPending:
		return true, "SERVICE_START_PENDING", nil
	case svc.ContinuePending:
		return true, "SERVICE_CONTINUE_PENDING", nil
	case svc.StopPending:
		return false, "SERVICE_STOP_PENDING", nil
	case svc.Stopped:
		return false, "SERVICE_STOPPED", nil
	case svc.Paused:
		return true, "SERVICE_PAUSED", nil
	case svc.PausePending:
		return true, "SERVICE_PAUSE_PENDING", nil
	default:
		return false, fmt.Sprintf("STATE_%d", st.State), nil
	}
}

// QueryPipeSession probes the live service Named Pipe (/v1/status) with a tight timeout.
// Any valid response means AegisWarp2Service is alive and owns session cleanup.
func QueryPipeSession(ctx context.Context, pipePath string) (active bool, detail string, err error) {
	if pipePath == "" {
		pipePath = DefaultPipePath
	}
	pCtx, cancel := context.WithTimeout(ctx, 600*time.Millisecond)
	defer cancel()

	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(dCtx context.Context, _, _ string) (net.Conn, error) {
				return winio.DialPipeContext(dCtx, pipePath)
			},
			DisableKeepAlives: true,
		},
		Timeout: 600 * time.Millisecond,
	}
	req, err := http.NewRequestWithContext(pCtx, http.MethodGet, "http://aegiswarp/v1/status", nil)
	if err != nil {
		return false, "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, "", nil
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return true, fmt.Sprintf("HTTP %d", resp.StatusCode), nil
	}
	var snap struct {
		State            string `json:"state"`
		DesiredConnected bool   `json:"desired_connected"`
		Mode             string `json:"mode"`
	}
	if decErr := json.NewDecoder(resp.Body).Decode(&snap); decErr == nil && snap.State != "" {
		return true, fmt.Sprintf("state=%s desired=%v mode=%s", snap.State, snap.DesiredConnected, snap.Mode), nil
	}
	return true, "pipe responding", nil
}
