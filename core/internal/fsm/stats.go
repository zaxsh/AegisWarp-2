package fsm

import (
	"sync"
	"time"
)

const (
	SparklineCapacity = 120
	ewmaAlpha         = 0.4
	minDeltaSeconds   = 0.05
	maxDeltaSeconds   = 10.0
	staleDecayWindow  = 5 * time.Second
)

// SparklineSample stores one point in the fixed 120-sample throughput history.
type SparklineSample struct {
	RxBytesPerSec float64 `json:"rx_bps"`
	TxBytesPerSec float64 `json:"tx_bps"`
}

// TrafficSnapshot is the single-source-of-truth statistics payload served over IPC/SSE.
type TrafficSnapshot struct {
	BytesRx       uint64            `json:"bytes_rx"`
	BytesTx       uint64            `json:"bytes_tx"`
	RxBytesPerSec float64           `json:"rx_bps"`
	TxBytesPerSec float64           `json:"tx_bps"`
	Sparkline     []SparklineSample `json:"sparkline"`
}

// StatsTracker computes EWMA rates (alpha=0.4), dt clamped to [0.05s, 10.0s],
// 5s stale decay to 0 B/s, counter rebasing on restart, and a fixed 120-sample sparkline ring.
type StatsTracker struct {
	mu          sync.Mutex
	initialized bool
	lastRx      uint64
	lastTx      uint64
	lastSample  time.Time
	lastActive  time.Time
	rxRate      float64
	txRate      float64
	ring        [SparklineCapacity]SparklineSample
	ringHead    int
	ringCount   int
}

func NewStatsTracker() *StatsTracker {
	return &StatsTracker{}
}

// Record ingests monotonic cumulative byte counters at timestamp now.
func (s *StatsTracker) Record(bytesRx, bytesTx uint64, now time.Time) TrafficSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.initialized {
		s.initialized = true
		s.lastRx = bytesRx
		s.lastTx = bytesTx
		s.lastSample = now
		s.lastActive = now
		s.rxRate = 0
		s.txRate = 0
		s.pushRingLocked(SparklineSample{RxBytesPerSec: 0, TxBytesPerSec: 0})
		return s.snapshotLocked(bytesRx, bytesTx)
	}

	// Handle counter reset / service restart cleanly by rebasing without underflow.
	if bytesRx < s.lastRx || bytesTx < s.lastTx {
		s.lastRx = bytesRx
		s.lastTx = bytesTx
		s.lastSample = now
		s.rxRate = 0
		s.txRate = 0
		s.pushRingLocked(SparklineSample{RxBytesPerSec: 0, TxBytesPerSec: 0})
		return s.snapshotLocked(bytesRx, bytesTx)
	}

	dRx := bytesRx - s.lastRx
	dTx := bytesTx - s.lastTx
	dt := now.Sub(s.lastSample).Seconds()
	if dt < minDeltaSeconds {
		dt = minDeltaSeconds
	}
	if dt > maxDeltaSeconds {
		dt = maxDeltaSeconds
	}

	if dRx > 0 || dTx > 0 {
		instRx := float64(dRx) / dt
		instTx := float64(dTx) / dt
		s.rxRate = ewmaAlpha*instRx + (1.0-ewmaAlpha)*s.rxRate
		s.txRate = ewmaAlpha*instTx + (1.0-ewmaAlpha)*s.txRate
		s.lastActive = now
	} else if now.Sub(s.lastActive) >= staleDecayWindow {
		// Stale traffic decays cleanly to 0 B/s after 5s of zero delta.
		s.rxRate = 0
		s.txRate = 0
	} else {
		// Smooth decay toward zero during short idle ticks.
		s.rxRate = (1.0 - ewmaAlpha) * s.rxRate
		s.txRate = (1.0 - ewmaAlpha) * s.txRate
		if s.rxRate < 1.0 {
			s.rxRate = 0
		}
		if s.txRate < 1.0 {
			s.txRate = 0
		}
	}

	s.lastRx = bytesRx
	s.lastTx = bytesTx
	s.lastSample = now
	s.pushRingLocked(SparklineSample{RxBytesPerSec: s.rxRate, TxBytesPerSec: s.txRate})
	return s.snapshotLocked(bytesRx, bytesTx)
}

func (s *StatsTracker) Reset() {
	s.mu.Lock()
	s.initialized = false
	s.lastRx = 0
	s.lastTx = 0
	s.rxRate = 0
	s.txRate = 0
	s.ringHead = 0
	s.ringCount = 0
	s.mu.Unlock()
}

func (s *StatsTracker) Snapshot() TrafficSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.snapshotLocked(s.lastRx, s.lastTx)
}

func (s *StatsTracker) pushRingLocked(sample SparklineSample) {
	if s.ringCount < SparklineCapacity {
		idx := (s.ringHead + s.ringCount) % SparklineCapacity
		s.ring[idx] = sample
		s.ringCount++
		return
	}
	s.ring[s.ringHead] = sample
	s.ringHead = (s.ringHead + 1) % SparklineCapacity
}

func (s *StatsTracker) snapshotLocked(rx, tx uint64) TrafficSnapshot {
	samples := make([]SparklineSample, s.ringCount)
	for i := 0; i < s.ringCount; i++ {
		idx := (s.ringHead + i) % SparklineCapacity
		samples[i] = s.ring[idx]
	}
	return TrafficSnapshot{
		BytesRx:       rx,
		BytesTx:       tx,
		RxBytesPerSec: s.rxRate,
		TxBytesPerSec: s.txRate,
		Sparkline:     samples,
	}
}
