//go:build windows

package recovery

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/aegiswarp/aegiswarp-2/core/internal/shield"
	"github.com/aegiswarp/aegiswarp-2/core/internal/tun"
	"github.com/aegiswarp/aegiswarp-2/core/internal/wfp"
	"golang.org/x/sys/windows"
)

var ErrElevationRequired = errors.New("administrator or SYSTEM elevation is required for --restore-internet")

// Report summarizes every atomic cleanup step executed by RestoreInternet.
type Report struct {
	Elevated               bool     `json:"elevated"`
	BootCleanup            bool     `json:"boot_cleanup"`
	Skipped                bool     `json:"skipped,omitempty"`
	SkipReason             string   `json:"skip_reason,omitempty"`
	WfpObjectsRemoved      bool     `json:"wfp_objects_removed"`
	TunAdapterCleaned      bool     `json:"tun_adapter_cleaned"`
	ContentShieldCARemoved bool     `json:"content_shield_ca_removed"`
	DNSFlushed             bool     `json:"dns_flushed"`
	Warnings               []string `json:"warnings,omitempty"`
}

// CleanupOps allows unit tests to verify whether destructive cleanup ran without touching OS state.
type CleanupOps struct {
	RemoveWFP      func() error
	CleanupTUN     func(journalPath string) (bool, error)
	RemoveCA       func() (int, error)
	FlushDNS       func(ctx context.Context) error
	CheckElevation func() bool
}

// IsElevated reports whether the current process holds an elevated Administrator/SYSTEM token.
func IsElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

// Execute deterministically removes all AegisWarp WFP objects, orphaned Wintun adapter & route
// journal entries, and flushes the Windows DNS resolver cache.
// When bootCleanup is true, it refuses to tear down an active/starting AegisWarp2Service session.
// Manual recovery (bootCleanup == false) always runs unconditionally without acquiring the session lock.
// Returns ErrElevationRequired without crashing when invoked unprivileged.
func Execute(ctx context.Context, dataDir string, wfpDLLPath string, bootCleanup bool) (Report, error) {
	return ExecuteWithDeps(ctx, dataDir, wfpDLLPath, bootCleanup, defaultBootCleanupDeps(), CleanupOps{})
}

// ExecuteWithDeps is the testable core of Execute.
func ExecuteWithDeps(
	ctx context.Context,
	dataDir string,
	wfpDLLPath string,
	bootCleanup bool,
	deps BootCleanupDeps,
	ops CleanupOps,
) (Report, error) {
	checkElev := ops.CheckElevation
	if checkElev == nil {
		checkElev = IsElevated
	}
	rep := Report{
		Elevated:    checkElev(),
		BootCleanup: bootCleanup,
	}
	if !rep.Elevated {
		return rep, ErrElevationRequired
	}

	// Race-proof boot-cleanup guard: NEVER touch routes, DNS, WFP, or Wintun when the service
	// is already running, starting, responding over IPC, or holding the cross-process session lock.
	if bootCleanup {
		if deps.TryAcquireSessionLock != nil {
			release, busy, lErr := deps.TryAcquireSessionLock()
			if lErr != nil {
				rep.Warnings = append(rep.Warnings, fmt.Sprintf("session lock probe warning: %v", lErr))
			} else if busy {
				rep.Skipped = true
				rep.SkipReason = "AegisWarp2Service holds active session lock"
				return rep, nil
			} else if release != nil {
				defer release()
			}
		}
		if deps.QueryServiceActive != nil {
			active, state, sErr := deps.QueryServiceActive()
			if sErr != nil {
				rep.Warnings = append(rep.Warnings, fmt.Sprintf("SCM query warning: %v", sErr))
			} else if active {
				rep.Skipped = true
				rep.SkipReason = fmt.Sprintf("AegisWarp2Service is active (%s)", state)
				return rep, nil
			}
		}
		if deps.QueryPipeSession != nil {
			active, detail, pErr := deps.QueryPipeSession(ctx)
			if pErr != nil {
				rep.Warnings = append(rep.Warnings, fmt.Sprintf("IPC pipe probe warning: %v", pErr))
			} else if active {
				rep.Skipped = true
				rep.SkipReason = fmt.Sprintf("AegisWarp2Service IPC pipe active (%s)", detail)
				return rep, nil
			}
		}
	}

	// 1. Deterministically remove all AegisWarp dynamic, permanent, and split-tunnel WFP objects.
	if ops.RemoveWFP != nil {
		if rErr := ops.RemoveWFP(); rErr != nil {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("AegisWfpRemoveAllObjects: %v", rErr))
		} else {
			rep.WfpObjectsRemoved = true
		}
	} else {
		eng, err := wfp.OpenEngine(wfpDLLPath)
		if err != nil {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("aegis_wfp.dll unavailable: %v", err))
		} else {
			defer eng.Close()
			if rErr := eng.RemoveAllObjects(); rErr != nil {
				rep.Warnings = append(rep.Warnings, fmt.Sprintf("AegisWfpRemoveAllObjects: %v", rErr))
			} else {
				rep.WfpObjectsRemoved = true
			}
		}
	}

	// 2. Remove any orphaned AegisWarp TUN Wintun adapter and persisted route journal.
	journalPath := filepath.Join(dataDir, "route_journal.json")
	var (
		cleaned bool
		tErr    error
	)
	if ops.CleanupTUN != nil {
		cleaned, tErr = ops.CleanupTUN(journalPath)
	} else {
		cleaned, tErr = tun.CleanupOrphanedAdapterAndJournal(journalPath)
	}
	if tErr != nil {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("TUN/route cleanup: %v", tErr))
	} else {
		rep.TunAdapterCleaned = cleaned || true
	}

	// 3. On explicit manual recovery / uninstall (not boot-cleanup), remove local Content Shield CA from Root store.
	if !bootCleanup {
		var (
			removed int
			caErr   error
		)
		if ops.RemoveCA != nil {
			removed, caErr = ops.RemoveCA()
		} else {
			removed, caErr = shield.UninstallAllAegisWarpRootCAs()
		}
		if caErr != nil {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("Content Shield CA cleanup: %v", caErr))
		} else {
			rep.ContentShieldCARemoved = removed > 0
		}
	}

	// 4. Flush Windows DNS client cache.
	flushCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if ops.FlushDNS != nil {
		if fErr := ops.FlushDNS(flushCtx); fErr != nil {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("ipconfig /flushdns: %v", fErr))
		} else {
			rep.DNSFlushed = true
		}
	} else {
		cmd := exec.CommandContext(flushCtx, "ipconfig.exe", "/flushdns")
		if out, fErr := cmd.CombinedOutput(); fErr != nil {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("ipconfig /flushdns: %v (%s)", fErr, string(out)))
		} else {
			rep.DNSFlushed = true
		}
	}

	return rep, nil
}
