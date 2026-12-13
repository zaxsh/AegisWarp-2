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
	WfpObjectsRemoved      bool     `json:"wfp_objects_removed"`
	TunAdapterCleaned      bool     `json:"tun_adapter_cleaned"`
	ContentShieldCARemoved bool     `json:"content_shield_ca_removed"`
	DNSFlushed             bool     `json:"dns_flushed"`
	Warnings               []string `json:"warnings,omitempty"`
}

// IsElevated reports whether the current process holds an elevated Administrator/SYSTEM token.
func IsElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

// Execute deterministically removes all AegisWarp WFP objects, orphaned Wintun adapter & route
// journal entries, and flushes the Windows DNS resolver cache.
// Returns ErrElevationRequired without crashing when invoked unprivileged.
func Execute(ctx context.Context, dataDir string, wfpDLLPath string, bootCleanup bool) (Report, error) {
	rep := Report{
		Elevated:    IsElevated(),
		BootCleanup: bootCleanup,
	}
	if !rep.Elevated {
		return rep, ErrElevationRequired
	}

	// 1. Deterministically remove all AegisWarp dynamic, permanent, and split-tunnel WFP objects.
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

	// 2. Remove any orphaned AegisWarp TUN Wintun adapter and persisted route journal.
	journalPath := filepath.Join(dataDir, "route_journal.json")
	cleaned, tErr := tun.CleanupOrphanedAdapterAndJournal(journalPath)
	if tErr != nil {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("TUN/route cleanup: %v", tErr))
	} else {
		rep.TunAdapterCleaned = cleaned || true
	}

	// 3. On explicit manual recovery / uninstall (not boot-cleanup), remove local Content Shield CA from Root store.
	if !bootCleanup {
		if removed, caErr := shield.UninstallAllAegisWarpRootCAs(); caErr != nil {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("Content Shield CA cleanup: %v", caErr))
		} else {
			rep.ContentShieldCARemoved = removed > 0
		}
	}

	// 4. Flush Windows DNS client cache.
	flushCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(flushCtx, "ipconfig.exe", "/flushdns")
	if out, fErr := cmd.CombinedOutput(); fErr != nil {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("ipconfig /flushdns: %v (%s)", fErr, string(out)))
	} else {
		rep.DNSFlushed = true
	}

	return rep, nil
}
