//go:build windows

package tunnel

import (
	"context"
	"encoding/binary"
	"math"
	"net/netip"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	icmpInvalidHandle = ^uintptr(0)
	ipSuccessStatus   = 0
)

var (
	modIPHlpAPI         = windows.NewLazySystemDLL("iphlpapi.dll")
	procIcmpCreateFile  = modIPHlpAPI.NewProc("IcmpCreateFile")
	procIcmpCloseHandle = modIPHlpAPI.NewProc("IcmpCloseHandle")
	procIcmpSendEcho2Ex = modIPHlpAPI.NewProc("IcmpSendEcho2Ex")
	procIcmpParseReplies = modIPHlpAPI.NewProc("IcmpParseReplies")
)

func ipv4ToWin32Addr(ip netip.Addr) uint32 {
	if !ip.IsValid() {
		return 0
	}
	u := ip.Unmap()
	if !u.Is4() {
		return 0
	}
	b := u.As4()
	return binary.LittleEndian.Uint32(b[:])
}

func probeICMPBurst(
	ctx context.Context,
	srcIP netip.Addr,
	dstIP netip.Addr,
	samples int,
	timeout time.Duration,
	sampleDelay time.Duration,
) []ProbeSample {
	if samples <= 0 {
		samples = 1
	}
	dstAddr := ipv4ToWin32Addr(dstIP)
	if dstAddr == 0 {
		return nil
	}
	handle, _, _ := procIcmpCreateFile.Call()
	if handle == 0 || handle == icmpInvalidHandle {
		return nil
	}
	srcAddr := ipv4ToWin32Addr(srcIP)
	payload := []byte("aegiswarp-2-link-quality-probe!!")
	replyBuf := make([]byte, 256)
	out := make([]ProbeSample, 0, samples)

	// Keep payload & replyBuf pinned until IcmpCloseHandle cancels any in-flight async IRP.
	defer func() {
		_, _, _ = procIcmpCloseHandle.Call(handle)
		runtime.KeepAlive(payload)
		runtime.KeepAlive(replyBuf)
	}()

	for s := 0; s < samples; s++ {
		if ctx.Err() != nil {
			break
		}
		if s > 0 && sampleDelay > 0 {
			timer := time.NewTimer(sampleDelay)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				return out
			}
		}
		rttMs, ok := sendICMPSingle(ctx, handle, srcAddr, dstAddr, payload, replyBuf, timeout)
		if !ok && ctx.Err() != nil {
			break
		}
		out = append(out, ProbeSample{
			RTTMs:     rttMs,
			Reachable: ok,
		})
	}
	return out
}

func probeICMPSingle(ctx context.Context, srcIP, dstIP netip.Addr, timeout time.Duration) ProbeSample {
	burst := probeICMPBurst(ctx, srcIP, dstIP, 1, timeout, 0)
	if len(burst) == 0 {
		return ProbeSample{}
	}
	return burst[0]
}

func sendICMPSingle(
	ctx context.Context,
	handle uintptr,
	srcAddr uint32,
	dstAddr uint32,
	payload []byte,
	replyBuf []byte,
	timeout time.Duration,
) (float64, bool) {
	if ctx.Err() != nil {
		return 0, false
	}
	effTimeout := timeout
	if effTimeout <= 0 {
		effTimeout = 700 * time.Millisecond
	}
	if dl, ok := ctx.Deadline(); ok {
		rem := time.Until(dl)
		if rem <= 0 {
			return 0, false
		}
		if rem < effTimeout {
			effTimeout = rem
		}
	}
	timeoutMs := uint32(effTimeout.Milliseconds())
	if timeoutMs < 100 {
		timeoutMs = 100
	}
	if timeoutMs > 10000 {
		timeoutMs = 10000
	}

	// Use an async Win32 Event + WaitForMultipleObjects so ctx cancellation aborts
	// pending ICMP probes immediately instead of pinning an OS thread for timeoutMs.
	replyEv, err1 := windows.CreateEvent(nil, 1, 0, nil)
	cancelEv, err2 := windows.CreateEvent(nil, 1, 0, nil)
	if err1 != nil || err2 != nil {
		if replyEv != 0 {
			_ = windows.CloseHandle(replyEv)
		}
		if cancelEv != 0 {
			_ = windows.CloseHandle(cancelEv)
		}
		return sendICMPSingleSync(handle, srcAddr, dstAddr, payload, replyBuf, timeoutMs)
	}
	defer windows.CloseHandle(replyEv)
	defer windows.CloseHandle(cancelEv)

	done := make(chan struct{})
	if ctx.Done() != nil {
		go func() {
			select {
			case <-ctx.Done():
				_ = windows.SetEvent(cancelEv)
			case <-done:
			}
		}()
	}
	defer close(done)

	clear(replyBuf)
	start := time.Now()
	r1, _, callErr := procIcmpSendEcho2Ex.Call(
		handle,
		uintptr(replyEv), // Async Event
		0,                // ApcRoutine
		0,                // ApcContext
		uintptr(srcAddr),
		uintptr(dstAddr),
		uintptr(unsafe.Pointer(&payload[0])),
		uintptr(len(payload)),
		0, // RequestOptions
		uintptr(unsafe.Pointer(&replyBuf[0])),
		uintptr(len(replyBuf)),
		uintptr(timeoutMs),
	)
	if r1 == 0 {
		if callErr != windows.ERROR_IO_PENDING {
			return 0, false
		}
		waitRes, wErr := windows.WaitForMultipleObjects([]windows.Handle{replyEv, cancelEv}, false, timeoutMs+100)
		if wErr != nil || waitRes != windows.WAIT_OBJECT_0 {
			return 0, false
		}
		parsed, _, _ := procIcmpParseReplies.Call(
			uintptr(unsafe.Pointer(&replyBuf[0])),
			uintptr(len(replyBuf)),
		)
		if parsed == 0 {
			return 0, false
		}
	}

	status := binary.LittleEndian.Uint32(replyBuf[4:8])
	if status != ipSuccessStatus {
		return 0, false
	}
	elapsedMs := float64(time.Since(start).Microseconds()) / 1000.0
	if elapsedMs <= 0 {
		rttField := binary.LittleEndian.Uint32(replyBuf[8:12])
		elapsedMs = math.Max(0.1, float64(rttField))
	}
	return math.Round(elapsedMs*100) / 100, true
}

func sendICMPSingleSync(
	handle uintptr,
	srcAddr uint32,
	dstAddr uint32,
	payload []byte,
	replyBuf []byte,
	timeoutMs uint32,
) (float64, bool) {
	clear(replyBuf)
	start := time.Now()
	r1, _, _ := procIcmpSendEcho2Ex.Call(
		handle,
		0, 0, 0,
		uintptr(srcAddr),
		uintptr(dstAddr),
		uintptr(unsafe.Pointer(&payload[0])),
		uintptr(len(payload)),
		0,
		uintptr(unsafe.Pointer(&replyBuf[0])),
		uintptr(len(replyBuf)),
		uintptr(timeoutMs),
	)
	if r1 == 0 {
		return 0, false
	}
	status := binary.LittleEndian.Uint32(replyBuf[4:8])
	if status != ipSuccessStatus {
		return 0, false
	}
	elapsedMs := float64(time.Since(start).Microseconds()) / 1000.0
	if elapsedMs <= 0 {
		rttField := binary.LittleEndian.Uint32(replyBuf[8:12])
		elapsedMs = math.Max(0.1, float64(rttField))
	}
	return math.Round(elapsedMs*100) / 100, true
}
