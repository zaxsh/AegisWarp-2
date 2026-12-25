//go:build windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/aegiswarp/aegiswarp-2/core/internal/config"
	"github.com/aegiswarp/aegiswarp-2/core/internal/doctor"
	"github.com/aegiswarp/aegiswarp-2/core/internal/fsm"
	"github.com/aegiswarp/aegiswarp-2/core/internal/ipc"
	"github.com/aegiswarp/aegiswarp-2/core/internal/router"
)

func runCLI(args []string) int {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" || args[0] == "help" {
		printCLIHelp()
		return ExitOK
	}

	jsonOut := false
	filtered := make([]string, 0, len(args))
	for _, a := range args {
		if a == "--json" {
			jsonOut = true
			continue
		}
		filtered = append(filtered, a)
	}
	if len(filtered) == 0 {
		printCLIHelp()
		return ExitUsage
	}

	cmd := strings.ToLower(filtered[0])
	rest := filtered[1:]
	client := ipc.NewClient(ipc.DefaultPipeName)
	timeout := 15 * time.Second
	if cmd == "connect" || cmd == "mode" {
		// Allow room for Wintun deterministic-GUID PnP timeout + fresh-GUID fallback + tunnel handshake.
		timeout = 45 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	handleErr := func(err error) int {
		if errors.Is(err, ipc.ErrServiceUnreachable) {
			fmt.Fprintf(os.Stderr, "ERROR: %v\nHint: Ensure AegisWarp2Service is installed and running (scripts\\Install-Service.ps1 -StartNow).\n", err)
			return ExitIPCUnreachable
		}
		fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
		return ExitError
	}

	switch cmd {
	case "status":
		snap, err := client.Status(ctx)
		if err != nil {
			return handleErr(err)
		}
		if jsonOut {
			printJSON(snap)
		} else {
			fmt.Println(formatStatusLine(snap))
		}
		return ExitOK

	case "connect":
		snap, err := client.Connect(ctx)
		if err != nil {
			return handleErr(err)
		}
		if jsonOut {
			printJSON(snap)
		} else {
			fmt.Println(formatStatusLine(snap))
		}
		return ExitOK

	case "disconnect":
		snap, err := client.Disconnect(ctx)
		if err != nil {
			return handleErr(err)
		}
		if jsonOut {
			printJSON(snap)
		} else {
			fmt.Println(formatStatusLine(snap))
		}
		return ExitOK

	case "mode":
		if len(rest) != 1 {
			fmt.Fprintln(os.Stderr, "Usage: aegiswarp-core.exe --cli mode <SmartHybrid|ZeroVpnIpAccelerator|FullAnycastPrivacy>")
			return ExitUsage
		}
		m := config.OperatingMode(rest[0])
		switch m {
		case config.ModeSmartHybrid, config.ModeZeroVpnIpAccelerator, config.ModeFullAnycastPrivacy:
		default:
			fmt.Fprintf(os.Stderr, "Invalid mode %q. Valid: SmartHybrid, ZeroVpnIpAccelerator, FullAnycastPrivacy\n", rest[0])
			return ExitUsage
		}
		snap, err := client.SetMode(ctx, m)
		if err != nil {
			return handleErr(err)
		}
		if jsonOut {
			printJSON(snap)
		} else {
			fmt.Println(formatStatusLine(snap))
		}
		return ExitOK

	case "settings":
		s, err := client.Settings(ctx)
		if err != nil {
			return handleErr(err)
		}
		printJSON(s)
		return ExitOK

	case "domains":
		if len(rest) == 0 || rest[0] == "list" {
			doms, err := client.Domains(ctx)
			if err != nil {
				return handleErr(err)
			}
			if jsonOut {
				printJSON(doms)
				return ExitOK
			}
			for _, d := range doms {
				pin := ""
				if d.Pinned {
					pin = " [PINNED]"
				}
				fmt.Printf("%-36s %-14s hits=%-5d%s\n", d.Domain, d.Route, d.Hits, pin)
			}
			return ExitOK
		}
		if rest[0] == "override" && len(rest) == 3 {
			if err := client.SetDomainOverride(ctx, rest[1], router.RouteDecision(rest[2])); err != nil {
				return handleErr(err)
			}
			fmt.Printf("Pinned %s -> %s\n", rest[1], rest[2])
			return ExitOK
		}
		if rest[0] == "wipe" {
			if err := client.WipeDomainCache(ctx); err != nil {
				return handleErr(err)
			}
			fmt.Println("Domain route cache wiped.")
			return ExitOK
		}
		fmt.Fprintln(os.Stderr, "Usage: aegiswarp-core.exe --cli domains [list | override <domain> <Auto|Direct|DpiBypass|AnycastTunnel> | wipe]")
		return ExitUsage

	case "restore-internet":
		snap, err := client.RestoreInternet(ctx)
		if err != nil {
			return handleErr(err)
		}
		if jsonOut {
			printJSON(snap)
		} else {
			fmt.Println(formatStatusLine(snap))
		}
		return ExitOK

	case "doctor":
		rep, err := client.Doctor(ctx)
		if err != nil {
			return handleErr(err)
		}
		if jsonOut {
			printJSON(rep)
		} else {
			fmt.Print(doctor.FormatTable(rep))
		}
		if !rep.Healthy {
			return ExitError
		}
		return ExitOK

	case "netshield":
		if len(rest) == 1 && strings.EqualFold(rest[0], "update") {
			updCtx, updCancel := context.WithTimeout(context.Background(), 90*time.Second)
			defer updCancel()
			res, err := client.UpdateNetShield(updCtx)
			if err != nil {
				return handleErr(err)
			}
			if jsonOut {
				printJSON(res)
			} else {
				fmt.Printf("NetShield updated: feeds_ok=%d feeds_failed=%d added=%d total_domains=%d\n",
					res.FeedsSucceeded, res.FeedsFailed, res.DomainsAdded, res.TotalDomains)
				for _, e := range res.Errors {
					fmt.Fprintf(os.Stderr, "  feed warning: %s\n", e)
				}
			}
			return ExitOK
		}
		fmt.Fprintln(os.Stderr, "Usage: aegiswarp-core.exe --cli netshield update [--json]")
		return ExitUsage

	case "logs":
		entries, err := client.Logs(ctx)
		if err != nil {
			return handleErr(err)
		}
		if jsonOut {
			printJSON(entries)
			return ExitOK
		}
		for _, e := range entries {
			fmt.Printf("%s [%-5s] %-10s %s\n", e.Timestamp.Format(time.RFC3339), e.Level, e.Component, e.Message)
		}
		return ExitOK

	case "watch":
		watchCtx, stopSig := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stopSig()
		err := client.StreamEvents(watchCtx, func(snap fsm.StatusSnapshot) {
			if jsonOut {
				raw, _ := json.Marshal(snap)
				fmt.Println(string(raw))
			} else {
				fmt.Println(formatStatusLine(snap))
			}
		})
		if err != nil && !errors.Is(err, context.Canceled) {
			return handleErr(err)
		}
		return ExitOK

	default:
		fmt.Fprintf(os.Stderr, "Unknown CLI command: %s\n\n", cmd)
		printCLIHelp()
		return ExitUsage
	}
}

func formatStatusLine(s fsm.StatusSnapshot) string {
	rtt := "--"
	if s.RTTMs > 0 {
		rtt = fmt.Sprintf("%.1fms", s.RTTMs)
	}
	parts := []string{
		fmt.Sprintf("State=%s", s.State),
		fmt.Sprintf("Mode=%s", s.Mode),
		fmt.Sprintf("RTT=%s", rtt),
		fmt.Sprintf("Rx=%.0fB/s", s.Traffic.RxBytesPerSec),
		fmt.Sprintf("Tx=%.0fB/s", s.Traffic.TxBytesPerSec),
		fmt.Sprintf("Blocked=%d", s.NetShield.TotalBlocked),
	}
	if s.Protocol != "" {
		parts = append(parts, fmt.Sprintf("Proto=%s", s.Protocol))
	}
	if s.TunnelStandby {
		parts = append(parts, "Standby=true")
	}
	if s.Endpoint != "" {
		parts = append(parts, fmt.Sprintf("Endpoint=%s", s.Endpoint))
	}
	if s.ReconnectAttempt > 0 || s.ReconnectNextAttemptUTC != nil {
		retryIn := 0
		if s.ReconnectNextAttemptUTC != nil {
			rem := time.Until(*s.ReconnectNextAttemptUTC).Seconds()
			if rem > 0 {
				retryIn = int(math.Ceil(rem))
			}
		}
		parts = append(parts, fmt.Sprintf("Reconnect=%d RetryIn=%ds", s.ReconnectAttempt, retryIn))
	}
	if s.ErrorCode != "" {
		parts = append(parts, fmt.Sprintf("Error=%s", s.ErrorCode))
	}
	return strings.Join(parts, " ")
}

func printJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func printCLIHelp() {
	fmt.Println(`AegisWarp-2 CLI
Usage:
  aegiswarp-core.exe --cli <command> [--json]

Commands:
  status                                          Print live daemon status
  connect                                         Connect active protection mode
  disconnect                                      Disconnect cleanly
  mode <SmartHybrid|ZeroVpnIpAccelerator|FullAnycastPrivacy>
  settings                                        Dump active JSON configuration
  domains [list|override <domain> <route>|wipe]   Inspect/pin/wipe Smart Router cache
  netshield update                                Download & persist community blocklists
  logs                                            Print recent in-memory daemon logs
  restore-internet                                Request emergency internet recovery via service
  doctor                                          Run service-side self-diagnostic checks
  watch                                           Stream live SSE status updates`)
}
