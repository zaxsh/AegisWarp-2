//go:build windows

package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/aegiswarp/aegiswarp-2/core/internal/config"
	"github.com/aegiswarp/aegiswarp-2/core/internal/dns"
	"github.com/aegiswarp/aegiswarp-2/core/internal/doctor"
	"github.com/aegiswarp/aegiswarp-2/core/internal/fsm"
	"github.com/aegiswarp/aegiswarp-2/core/internal/ipc"
	"github.com/aegiswarp/aegiswarp-2/core/internal/logging"
	"github.com/aegiswarp/aegiswarp-2/core/internal/recovery"
	"github.com/aegiswarp/aegiswarp-2/core/internal/router"
	"github.com/aegiswarp/aegiswarp-2/core/internal/shield"
	"github.com/aegiswarp/aegiswarp-2/core/internal/tun"
	"github.com/aegiswarp/aegiswarp-2/core/internal/wfp"
	"golang.org/x/sys/windows/svc"
)

const (
	ServiceName = "AegisWarp2Service"

	// Windows WM_POWERBROADCAST wParam values delivered via SERVICE_CONTROL_POWEREVENT.
	pbtAPMResumeSuspend   = 7  // PBT_APMRESUMESUSPEND
	pbtAPMResumeAutomatic = 18 // PBT_APMRESUMEAUTOMATIC
)

type serviceRuntime struct {
	actor          *fsm.Actor
	ipcServer      *ipc.Server
	netGuard       *wfp.NetworkChangeGuard
	wfpEngine      *wfp.Engine
	routeCache     *router.RouteCache
	dnsServer      *dns.Server
	logger         *logging.RingLogger
	releaseSession func()
}

type ringLogBridge struct {
	logger    *logging.RingLogger
	component string
}

func (b ringLogBridge) Write(p []byte) (int, error) {
	if b.logger != nil {
		for _, line := range strings.Split(strings.ReplaceAll(string(p), "\r\n", "\n"), "\n") {
			msg := strings.TrimSpace(line)
			if msg == "" {
				continue
			}
			lower := strings.ToLower(msg)
			if strings.Contains(lower, "fail") || strings.Contains(lower, "error") || strings.Contains(lower, "timed out") || strings.Contains(lower, "fallback") {
				b.logger.Warn(b.component, "%s", msg)
			} else {
				b.logger.Info(b.component, "%s", msg)
			}
		}
	}
	return len(p), nil
}

func startServiceRuntime(isSCM bool) (*serviceRuntime, error) {
	// Tune Go GC for low tail-latency packet forwarding with bounded memory footprint.
	debug.SetMemoryLimit(512 << 20) // 512 MiB soft cap
	debug.SetGCPercent(200)

	logger := logging.NewRingLogger(logging.DefaultCapacity)
	// Forward golang.zx2c4.com/wintun C-callback logs (which write to stdlib log.Default())
	// into the live RingLogger so Windows Service mode never drops Wintun diagnostics.
	log.SetFlags(0)
	log.SetOutput(ringLogBridge{logger: logger, component: "wintun"})
	dataDir := config.DataDir(isSCM)
	_ = os.MkdirAll(dataDir, 0o700)

	// Acquire cross-process session mutex BEFORE stale-state cleanup or connecting so
	// --boot-cleanup never races against AegisWarp2Service startup.
	releaseSession, lockBusy, lockErr := recovery.AcquireSessionLock(recovery.SessionMutexName, 3*time.Second)
	if lockErr != nil {
		logger.Warn("service", "failed acquiring session mutex %s: %v", recovery.SessionMutexName, lockErr)
	} else if lockBusy {
		logger.Warn("service", "session mutex %s is already held by another process", recovery.SessionMutexName)
	} else {
		// Single-writer stale route journal / orphaned Wintun cleanup before opening IPC/connecting.
		journalPath := filepath.Join(dataDir, "route_journal.json")
		if _, statErr := os.Stat(journalPath); statErr == nil {
			if cleaned, cErr := tun.CleanupOrphanedAdapterAndJournal(journalPath); cErr != nil {
				logger.Warn("service", "startup orphaned TUN/route cleanup warning: %v", cErr)
			} else if cleaned {
				logger.Info("service", "cleaned orphaned Wintun adapter/route journal from previous crash")
			}
		}
	}

	cfgPath := filepath.Join(dataDir, "config.json")
	settings, err := config.LoadSettings(cfgPath)
	if err != nil {
		logger.Warn("config", "failed loading settings, using defaults: %v", err)
		settings = config.DefaultSettings()
	}

	// Open pure-Go SQLite route cache for Engine C.
	dbPath := filepath.Join(dataDir, "route_cache.db")
	routeCache, err := router.OpenRouteCache(dbPath)
	if err != nil {
		logger.Warn("router", "SQLite route cache fallback to memory: %v", err)
		routeCache, _ = router.OpenRouteCache(":memory:")
	}

	// Load compiled native C++20 WFP DLL (aegis_wfp.dll).
	wfpEng, wErr := wfp.OpenEngine("")
	if wErr != nil {
		logger.Warn("wfp", "aegis_wfp.dll load warning: %v", wErr)
	}

	var wfpCtrl wfp.Controller
	if wfpEng != nil {
		wfpCtrl = wfpEng
	}

	// Build Engine A (DNS + lock-free CoW Radix NetShield + Selective Content Shield) & Engine C (Smart Router).
	nsTrie := dns.NewNetShield(settings.NetShield)
	nsCacheDir := filepath.Join(dataDir, "netshield_cache")
	dnsUpstream := dns.NewUpstreamResolver(settings.DNS, nil)
	dnsSrv := dns.NewServer(settings.DNS, nsTrie, dnsUpstream, nil, logger)
	dnsSrv.UpdateContentShield(settings.ContentShield)

	shieldEng := shield.NewEngine(settings.ContentShield, nsTrie, logger)
	smartRouter := router.NewSmartRouter(settings, dnsSrv, routeCache, nil, nil, logger)
	smartRouter.SetContentShield(shieldEng)

	driver := fsm.NewLiveRuntimeDriver(dataDir, isSCM, logger, dnsSrv, smartRouter, wfpCtrl)
	driver.SetContentShield(shieldEng)
	exePath, _ := os.Executable()

	actor := fsm.NewActor(
		settings,
		driver,
		logger,
		Version,
		exePath,
		func(s config.Settings) error {
			return config.SaveSettings(cfgPath, s)
		},
	)

	// Start optional local diagnostic DNS listener on 127.0.0.1:5354 (non-fatal if port busy).
	_, _, _ = dnsSrv.StartLocal(context.Background(), "127.0.0.1:5354", "")

	// NetworkChangeGuard monitors DHCP lease renewals and Wi-Fi/Ethernet adapter switches.
	netGuard := wfp.NewNetworkChangeGuard(2*time.Second, func() {
		_ = actor.ReapplyNetworkGuard()
	})
	netGuard.Start(context.Background())

	// Start Authenticated Named Pipe IPC server (\\.\pipe\AegisWarp2).
	ipcSrv := ipc.NewServer(ipc.DefaultPipeName, ipc.BackendCallbacks{
		Actor:  actor,
		Router: smartRouter,
		Logger: logger,
		UpdateNetShield: func(ctx context.Context) dns.UpdateResult {
			curSettings := actor.Settings()
			dialFn := driver.NetShieldDialContext(curSettings)
			res := nsTrie.UpdateFromFeedsCached(ctx, nil, dialFn, nsCacheDir)
			dnsSrv.FlushCache()
			dns.FlushWindowsDNSCache()
			logger.Info("netshield", "blocklist update complete: %d/%d feeds OK, +%d domains (total=%d)",
				res.FeedsSucceeded, res.FeedsSucceeded+res.FeedsFailed, res.DomainsAdded, res.TotalDomains)
			return res
		},
		RunDoctor: func(ctx context.Context) doctor.Report {
			snap := actor.Status()
			session := doctor.LiveSessionInfo{
				Known:         true,
				State:         string(snap.State),
				Mode:          string(snap.Mode),
				Protocol:      snap.Protocol,
				TunnelStandby: snap.TunnelStandby,
				StandbyReason: snap.StandbyReason,
				ExpectIPv6:    driver.ExpectsTUNIPv6(),
			}
			return doctor.RunWithSession(ctx, dataDir, "", session, nil)
		},
	})
	if err := ipcSrv.Start(); err != nil {
		netGuard.Stop()
		dnsSrv.StopLocal()
		actor.Shutdown()
		if routeCache != nil {
			_ = routeCache.Close()
		}
		if wfpEng != nil {
			_ = wfpEng.Close()
		}
		if releaseSession != nil {
			releaseSession()
		}
		return nil, fmt.Errorf("start IPC Named Pipe: %w", err)
	}

	// Hydrate cached disk blocklists asynchronously after IPC is up (built-in seed is active
	// immediately and lock-free CoW swap causes zero DNS stalls during hydration).
	go func() {
		if filesLoaded, cachedAdded := nsTrie.LoadCachedFeeds(nsCacheDir); filesLoaded > 0 {
			dnsSrv.FlushCache()
			logger.Info("netshield", "loaded %d cached blocklist feed(s) (+%d domains, total=%d)", filesLoaded, cachedAdded, nsTrie.Stats().DomainCount)
		}
	}()

	logger.Info("service", "AegisWarp-2 core started (version=%s scm=%v)", Version, isSCM)
	if settings.AutoConnectOnLaunch {
		_ = actor.Connect()
	}

	return &serviceRuntime{
		actor:          actor,
		ipcServer:      ipcSrv,
		netGuard:       netGuard,
		wfpEngine:      wfpEng,
		routeCache:     routeCache,
		dnsServer:      dnsSrv,
		logger:         logger,
		releaseSession: releaseSession,
	}, nil
}

func (rt *serviceRuntime) stop() {
	if rt == nil {
		return
	}
	rt.netGuard.Stop()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	_ = rt.ipcServer.Stop(ctx)
	cancel()
	rt.dnsServer.StopLocal()
	rt.actor.Shutdown()
	if rt.routeCache != nil {
		_ = rt.routeCache.Close()
	}
	if rt.wfpEngine != nil {
		_ = rt.wfpEngine.Close()
	}
	if rt.releaseSession != nil {
		rt.releaseSession()
	}
}

type scmHandler struct{}

func (h *scmHandler) Execute(args []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const cmdsAccepted = svc.AcceptStop | svc.AcceptShutdown | svc.AcceptPowerEvent
	changes <- svc.Status{State: svc.StartPending}

	rt, err := startServiceRuntime(true)
	if err != nil {
		return false, 1
	}
	defer rt.stop()

	changes <- svc.Status{State: svc.Running, Accepts: cmdsAccepted}

	for c := range r {
		switch c.Cmd {
		case svc.Interrogate:
			changes <- c.CurrentStatus
		case svc.PowerEvent:
			if c.EventType == pbtAPMResumeAutomatic || c.EventType == pbtAPMResumeSuspend {
				go func() {
					_ = rt.actor.HandlePowerResume()
				}()
			}
		case svc.Stop, svc.Shutdown:
			changes <- svc.Status{State: svc.StopPending}
			return false, 0
		}
	}
	return false, 0
}

func runServiceHost() int {
	isWinSvc, err := svc.IsWindowsService()
	if err == nil && isWinSvc {
		if err := svc.Run(ServiceName, &scmHandler{}); err != nil {
			fmt.Fprintf(os.Stderr, "SCM service failed: %v\n", err)
			return ExitError
		}
		return ExitOK
	}

	// Interactive foreground mode (for elevated local debugging).
	rt, err := startServiceRuntime(false)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to start service runtime: %v\n", err)
		return ExitError
	}
	fmt.Printf("AegisWarp-2 service listening on %s (Ctrl+C to stop)...\n", ipc.DefaultPipeName)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh
	fmt.Println("Shutting down AegisWarp-2...")
	rt.stop()
	return ExitOK
}
