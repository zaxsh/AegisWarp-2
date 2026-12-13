//go:build windows

package wfp

import (
	"context"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modIphlpapi                = windows.NewLazySystemDLL("iphlpapi.dll")
	procNotifyIpInterface      = modIphlpapi.NewProc("NotifyIpInterfaceChange")
	procNotifyRouteChange2     = modIphlpapi.NewProc("NotifyRouteChange2")
	procNotifyUnicastIpAddress = modIphlpapi.NewProc("NotifyUnicastIpAddressChange")
	procCancelMibChangeNotify2 = modIphlpapi.NewProc("CancelMibChangeNotify2")
)

// NetworkChangeGuard monitors Windows IP interface, route table, and unicast IP changes via
// NotifyIpInterfaceChange + NotifyRouteChange2 + NotifyUnicastIpAddressChange with a 2-second
// debounce (plus a lightweight polling fallback if callback registration fails).
type NetworkChangeGuard struct {
	mu       sync.Mutex
	debounce time.Duration
	onChange func()
	handles  []windows.Handle
	cancel   context.CancelFunc
	trigger  chan struct{}
	wg       sync.WaitGroup
}

func NewNetworkChangeGuard(debounce time.Duration, onChange func()) *NetworkChangeGuard {
	if debounce <= 0 {
		debounce = 2 * time.Second
	}
	return &NetworkChangeGuard{
		debounce: debounce,
		onChange: onChange,
		trigger:  make(chan struct{}, 1),
	}
}

func (g *NetworkChangeGuard) Start(ctx context.Context) {
	g.mu.Lock()
	if g.cancel != nil {
		g.mu.Unlock()
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	g.cancel = cancel

	// Register Windows IP interface, route table, and unicast IP change callbacks (AF_UNSPEC = 0).
	cb := syscall.NewCallback(func(callerContext, row, notificationType uintptr) uintptr {
		select {
		case g.trigger <- struct{}{}:
		default:
		}
		return 0
	})

	register := func(proc *windows.LazyProc) {
		var h windows.Handle
		r1, _, _ := proc.Call(
			0, // AF_UNSPEC (IPv4 + IPv6)
			cb,
			0,
			0, // initialNotification = FALSE
			uintptr(unsafe.Pointer(&h)),
		)
		if r1 == 0 && h != 0 {
			g.handles = append(g.handles, h)
		}
	}
	register(procNotifyIpInterface)
	register(procNotifyRouteChange2)
	register(procNotifyUnicastIpAddress)

	registered := len(g.handles) > 0
	g.mu.Unlock()

	g.wg.Add(1)
	go g.loop(runCtx, registered)
}

func (g *NetworkChangeGuard) loop(ctx context.Context, hasKernelCallback bool) {
	defer g.wg.Done()

	var debounceTimer *time.Timer
	var debounceC <-chan time.Time

	var fallbackTicker *time.Ticker
	var fallbackC <-chan time.Time
	if !hasKernelCallback {
		fallbackTicker = time.NewTicker(15 * time.Second)
		fallbackC = fallbackTicker.C
		defer fallbackTicker.Stop()
	}

	for {
		select {
		case <-ctx.Done():
			if debounceTimer != nil {
				debounceTimer.Stop()
			}
			return
		case <-g.trigger:
			if debounceTimer == nil {
				debounceTimer = time.NewTimer(g.debounce)
				debounceC = debounceTimer.C
			} else {
				if !debounceTimer.Stop() {
					select {
					case <-debounceTimer.C:
					default:
					}
				}
				debounceTimer.Reset(g.debounce)
			}
		case <-debounceC:
			debounceTimer = nil
			debounceC = nil
			if g.onChange != nil {
				g.onChange()
			}
		case <-fallbackC:
			if g.onChange != nil {
				g.onChange()
			}
		}
	}
}

func (g *NetworkChangeGuard) Stop() {
	g.mu.Lock()
	cancel := g.cancel
	handles := g.handles
	g.cancel = nil
	g.handles = nil
	g.mu.Unlock()

	for _, h := range handles {
		if h != 0 {
			_, _, _ = procCancelMibChangeNotify2.Call(uintptr(h))
		}
	}
	if cancel != nil {
		cancel()
	}
	g.wg.Wait()
}
