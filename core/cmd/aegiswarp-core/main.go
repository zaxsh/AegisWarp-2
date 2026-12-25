//go:build windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/aegiswarp/aegiswarp-2/core/internal/config"
	"github.com/aegiswarp/aegiswarp-2/core/internal/doctor"
	"github.com/aegiswarp/aegiswarp-2/core/internal/ipc"
	"github.com/aegiswarp/aegiswarp-2/core/internal/recovery"
)

// Build-time version variables injected via -ldflags="-X main.Version=...".
var (
	Version   = "2.0.1"
	Commit    = "dev"
	BuildDate = "unknown"
)

const (
	ExitOK                = 0
	ExitError             = 1
	ExitUsage             = 2
	ExitIPCUnreachable    = 3
	ExitElevationRequired = 5
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		printTopHelp()
		return ExitUsage
	}

	switch args[0] {
	case "--help", "-h", "help":
		printTopHelp()
		return ExitOK

	case "--version", "-v":
		fmt.Printf("AegisWarp-2 Core %s (%s, %s)\n", Version, Commit, BuildDate)
		return ExitOK

	case "--service":
		return runServiceHost()

	case "--install-service":
		return runInstallService(args[1:])

	case "--start-service":
		return runStartService(args[1:])

	case "--uninstall-service":
		return runUninstallService(args[1:])

	case "--cli":
		return runCLI(args[1:])

	case "--doctor":
		jsonOut := false
		for _, a := range args[1:] {
			switch a {
			case "--json":
				jsonOut = true
			case "--help", "-h":
				fmt.Println("Usage: aegiswarp-core.exe --doctor [--json]")
				return ExitOK
			default:
				fmt.Fprintf(os.Stderr, "Unknown --doctor argument: %s\n", a)
				return ExitUsage
			}
		}
		var liveSession doctor.LiveSessionInfo
		sCtx, sCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		if snap, sErr := ipc.NewClient(ipc.DefaultPipeName).Status(sCtx); sErr == nil {
			liveSession = doctor.LiveSessionInfo{
				Known:         true,
				State:         string(snap.State),
				Mode:          string(snap.Mode),
				Protocol:      snap.Protocol,
				TunnelStandby: snap.TunnelStandby,
				StandbyReason: snap.StandbyReason,
			}
		}
		sCancel()
		rep := doctor.RunWithSession(context.Background(), config.DataDir(false), "", liveSession, nil)
		if jsonOut {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(rep)
		} else {
			fmt.Print(doctor.FormatTable(rep))
		}
		if !rep.Healthy {
			return ExitError
		}
		return ExitOK

	case "--restore-internet":
		bootCleanup := false
		for _, a := range args[1:] {
			switch a {
			case "--boot-cleanup":
				bootCleanup = true
			case "--help", "-h":
				fmt.Println("Usage: aegiswarp-core.exe --restore-internet [--boot-cleanup]")
				return ExitOK
			default:
				fmt.Fprintf(os.Stderr, "Unknown --restore-internet argument: %s\n", a)
				return ExitUsage
			}
		}
		rep, err := recovery.Execute(context.Background(), config.DataDir(true), "", bootCleanup)
		if err != nil {
			if errors.Is(err, recovery.ErrElevationRequired) {
				fmt.Fprintln(os.Stderr, "ERROR: Administrator elevation is required to run --restore-internet.")
				fmt.Fprintln(os.Stderr, "Hint: Re-run from an elevated PowerShell/CMD terminal (Run as Administrator) or use the UI Emergency Restore button.")
				return ExitElevationRequired
			}
			fmt.Fprintf(os.Stderr, "ERROR: restore-internet failed: %v\n", err)
			return ExitError
		}
		if rep.Skipped {
			fmt.Printf("Boot cleanup skipped: %s (active session left untouched)\n", rep.SkipReason)
			if len(rep.Warnings) > 0 {
				fmt.Fprintf(os.Stderr, "Warnings: %s\n", strings.Join(rep.Warnings, "; "))
			}
			return ExitOK
		}
		fmt.Printf("Internet recovery complete (WFP removed=%v, TUN cleaned=%v, DNS flushed=%v)\n",
			rep.WfpObjectsRemoved, rep.TunAdapterCleaned, rep.DNSFlushed)
		if len(rep.Warnings) > 0 {
			fmt.Fprintf(os.Stderr, "Warnings: %s\n", strings.Join(rep.Warnings, "; "))
		}
		return ExitOK

	default:
		fmt.Fprintf(os.Stderr, "Unknown flag or command: %s\n\n", args[0])
		printTopHelp()
		return ExitUsage
	}
}

func printTopHelp() {
	fmt.Println(`AegisWarp-2 Core Daemon, CLI & Recovery Utility
Usage:
  aegiswarp-core.exe --service                          Run Windows Service (AegisWarp2Service)
  aegiswarp-core.exe --install-service [--start]        Install/update Windows Service & boot recovery
  aegiswarp-core.exe --start-service                    Start (or install & start) AegisWarp2Service
  aegiswarp-core.exe --uninstall-service [--restore-internet] Remove Windows Service & boot task
  aegiswarp-core.exe --cli <command> [args...]          Control running service over Named Pipe
  aegiswarp-core.exe --doctor [--json]                  Run live self-diagnostic checks
  aegiswarp-core.exe --restore-internet [--boot-cleanup] Remove WFP filters, TUN adapter & flush DNS
  aegiswarp-core.exe --version                          Show build version
  aegiswarp-core.exe --help                             Show this help

Exit codes:
  0 = Success / Help
  2 = Usage / Invalid arguments
  3 = IPC / AegisWarp2Service unreachable
  5 = Administrator elevation required`)
}
