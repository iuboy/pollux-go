package handshake

// The previous key phase's receive keys are kept for 3 × the connection's PTO
// (RFC 9001 §6.1), which GMCryptoSetup gets from the connection's RTT stats.

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/utils"
)

// TestGMUpdatableAEAD_KeyDropTimerFollowsRTT: the retention window is derived
// from the RTT statistics, in both directions from the fixed 3s that used to
// stand in for it.
func TestGMUpdatableAEAD_KeyDropTimerFollowsRTT(t *testing.T) {
	now := monotime.Now()
	u := &gmUpdatableAEAD{}

	// Without statistics: the estimate upstream uses before any measurement.
	u.startKeyDropTimer(now)
	if got, want := u.prevRcvKMExpiry.Sub(now), 3*2*utils.DefaultInitialRTT; got != want {
		t.Fatalf("no RTT stats: keys dropped after %v, want %v", got, want)
	}

	// A slow path. One sample makes smoothed RTT = sample and mean deviation
	// = sample / 2, so PTO = 3 × sample and the window 9 × sample.
	slow := utils.NewRTTStats()
	slow.UpdateRTT(time.Second, 0)
	u.rttStats = slow
	u.startKeyDropTimer(now)
	got := u.prevRcvKMExpiry.Sub(now)
	if want := 3 * slow.PTO(true); got != want {
		t.Fatalf("1s RTT: keys dropped after %v, want 3 × PTO = %v", got, want)
	}
	if got <= 3*time.Second {
		t.Fatalf("1s RTT: keys dropped after %v, no later than the fixed 3s that was too short for this path", got)
	}

	// A fast path: the keys are let go sooner than the fixed 3s held them.
	fast := utils.NewRTTStats()
	fast.UpdateRTT(5*time.Millisecond, 0)
	u.rttStats = fast
	u.startKeyDropTimer(now)
	got = u.prevRcvKMExpiry.Sub(now)
	if want := 3 * fast.PTO(true); got != want {
		t.Fatalf("5ms RTT: keys dropped after %v, want 3 × PTO = %v", got, want)
	}
	if got >= 3*time.Second {
		t.Fatalf("5ms RTT: keys dropped after %v; the previous phase should not be kept that long", got)
	}
}

// TestGMCryptoSetup_SetRTTStats: the statistics reach the 1-RTT AEAD whether
// they are set before the handshake (carried into the AEAD when it is built)
// or after it.
func TestGMCryptoSetup_SetRTTStats(t *testing.T) {
	stats := utils.NewRTTStats()
	client, server := gmHandshakePairPrepared(t, nil, func(_, server *GMCryptoSetup) {
		server.SetRTTStats(stats)
	})
	if got := server.oneRTTAEAD.rttStats; got != stats {
		t.Fatalf("stats set before the handshake: the server's 1-RTT AEAD holds %p, want %p", got, stats)
	}
	if client.oneRTTAEAD.rttStats != nil {
		t.Fatal("the client's 1-RTT AEAD holds RTT statistics nobody supplied")
	}

	client.SetRTTStats(stats)
	if got := client.oneRTTAEAD.rttStats; got != stats {
		t.Fatalf("stats set after the handshake: the client's 1-RTT AEAD holds %p, want %p", got, stats)
	}

	server.SetRTTStats(nil)
	if server.rttStats != nil || server.oneRTTAEAD.rttStats != nil {
		t.Fatal("SetRTTStats(nil) left RTT statistics behind")
	}
}
