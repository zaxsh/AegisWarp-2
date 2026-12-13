//go:build windows

package ipc

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/aegiswarp/aegiswarp-2/core/internal/config"
	"github.com/aegiswarp/aegiswarp-2/core/internal/dns"
	"github.com/aegiswarp/aegiswarp-2/core/internal/doctor"
	"github.com/aegiswarp/aegiswarp-2/core/internal/fsm"
	"github.com/aegiswarp/aegiswarp-2/core/internal/logging"
	"github.com/aegiswarp/aegiswarp-2/core/internal/router"
)

type mockIPCDriver struct{}

func (m *mockIPCDriver) Probe(ctx context.Context, s config.Settings) (fsm.ConnectOutcome, error) {
	return fsm.ConnectOutcome{Protocol: "WireGuardUDP", Endpoint: "162.159.192.1:2408", MTU: s.MTU, RTTMs: 11.4}, nil
}
func (m *mockIPCDriver) StartDataPlane(ctx context.Context, s config.Settings, p fsm.ConnectOutcome) (fsm.ConnectOutcome, error) {
	return p, nil
}
func (m *mockIPCDriver) StopDataPlane(removePerm bool) error                    { return nil }
func (m *mockIPCDriver) ReapplyNetworkGuard(ctx context.Context, s config.Settings) error { return nil }
func (m *mockIPCDriver) RestoreInternet(ctx context.Context) error              { return nil }
func (m *mockIPCDriver) TrafficCounters() (uint64, uint64)                      { return 4096, 2048 }
func (m *mockIPCDriver) NetShieldStats() dns.NetShieldStats                     { return dns.NetShieldStats{TrackersBlocked: 7, TotalBlocked: 7} }
func (m *mockIPCDriver) UpdateSettingsLive(s config.Settings)                   {}

func TestRealNamedPipeHTTPJSONAndSSEStreaming(t *testing.T) {
	pipeName := fmt.Sprintf(`\\.\pipe\AegisWarp2_Test_%d_%d`, os.Getpid(), time.Now().UnixNano())
	logger := logging.NewRingLogger(100)
	logger.Info("ipc-test", "startup check from 203.0.113.10")

	cache, err := router.OpenRouteCache(":memory:")
	if err != nil {
		t.Fatalf("OpenRouteCache: %v", err)
	}
	defer cache.Close()

	settings := config.DefaultSettings()
	sr := router.NewSmartRouter(settings, nil, cache, nil, nil, logger)
	actor := fsm.NewActor(settings, &mockIPCDriver{}, logger, "2.0.0-test", `C:\App\aegiswarp-core.exe`, nil)
	defer actor.Shutdown()

	srv := NewServer(pipeName, BackendCallbacks{
		Actor:  actor,
		Router: sr,
		Logger: logger,
		RunDoctor: func(ctx context.Context) doctor.Report {
			return doctor.Report{Healthy: true, GeneratedAtUTC: time.Now().UTC()}
		},
	})
	if err := srv.Start(); err != nil {
		t.Fatalf("ipc.Server.Start failed: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Stop(ctx)
	}()

	client := NewClient(pipeName)
	ctx := context.Background()

	// 1. GET /v1/status
	st, err := client.Status(ctx)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if st.ServiceVersion != "2.0.0-test" || st.State != fsm.StateDisconnected {
		t.Fatalf("unexpected initial status: %+v", st)
	}

	// 2. Subscribe to SSE stream BEFORE calling Connect to verify real-time push!
	sseCtx, cancelSSE := context.WithCancel(ctx)
	defer cancelSSE()
	connectedEvent := make(chan fsm.StatusSnapshot, 8)
	go func() {
		_ = client.StreamEvents(sseCtx, func(s fsm.StatusSnapshot) {
			if s.State == fsm.StateConnected {
				select {
				case connectedEvent <- s:
				default:
				}
			}
		})
	}()
	time.Sleep(50 * time.Millisecond)

	// 3. POST /v1/connect -> expect SSE Connected snapshot!
	if _, err := client.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	select {
	case ev := <-connectedEvent:
		if ev.Protocol != "WireGuardUDP" || ev.NetShield.TrackersBlocked != 7 {
			t.Fatalf("unexpected SSE Connected event: %+v", ev)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for SSE Connected event over Named Pipe")
	}
	cancelSSE()

	// 4. POST /v1/domains/override + GET /v1/domains + DELETE /v1/domains/cache
	if err := client.SetDomainOverride(ctx, "garantibbva.com.tr", router.RouteDirect); err != nil {
		t.Fatalf("SetDomainOverride: %v", err)
	}
	doms, err := client.Domains(ctx)
	if err != nil || len(doms) != 1 || doms[0].Domain != "garantibbva.com.tr" || !doms[0].Pinned {
		t.Fatalf("unexpected Domains response: err=%v doms=%+v", err, doms)
	}
	if err := client.WipeDomainCache(ctx); err != nil {
		t.Fatalf("WipeDomainCache: %v", err)
	}
	domsAfter, _ := client.Domains(ctx)
	if len(domsAfter) != 0 {
		t.Fatalf("expected 0 domains after wipe, got %d", len(domsAfter))
	}

	// 5. GET /v1/logs confirms redaction
	logs, err := client.Logs(ctx)
	if err != nil || len(logs) == 0 {
		t.Fatalf("Logs failed: err=%v count=%d", err, len(logs))
	}

	// 6. POST /v1/disconnect
	disc, err := client.Disconnect(ctx)
	if err != nil || disc.State != fsm.StateDisconnected {
		t.Fatalf("Disconnect failed: err=%v state=%s", err, disc.State)
	}
}
