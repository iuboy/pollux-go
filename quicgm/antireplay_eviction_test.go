package quicgm

import (
	"fmt"
	"testing"
	"time"
)

// newTestCache returns a process-local cache with an injectable clock so the
// window boundary can be hit exactly.
func newTestCache(t *testing.T, window, maxAge time.Duration) (c *memoryAntiReplayCache, clock *time.Time) {
	t.Helper()
	cache := NewAntiReplayCacheWithCap(window, maxAge, 1<<20)
	c, ok := cache.(*memoryAntiReplayCache)
	if !ok {
		t.Fatalf("NewAntiReplayCacheWithCap(%v, %v) returned %T, want the in-memory cache", window, maxAge, cache)
	}
	start := time.Unix(1_700_000_000, 0)
	c.now = func() time.Time { return *clock }
	return c, &start
}

func digestOf(i int) []byte { return []byte(fmt.Sprintf("psk-digest-%08d", i)) }

// A full cache must shed its lapsed records on the next Check instead of
// carrying them (and rescanning them) until the end of the process.
func TestAntiReplayCache_EvictsLapsedEntries(t *testing.T) {
	const n = 5000
	c, clock := newTestCache(t, time.Minute, time.Hour)
	for i := range n {
		if !c.Check(digestOf(i), 0) {
			t.Fatalf("first attempt for digest %d was rejected", i)
		}
	}
	if len(c.seen) != n || len(c.expiry) != n {
		t.Fatalf("live set = %d records / %d queue entries, want %d / %d", len(c.seen), len(c.expiry), n, n)
	}

	// One nanosecond before the boundary nothing has lapsed, and a replay of
	// the very first digest is still caught.
	*clock = clock.Add(time.Minute - time.Nanosecond)
	if c.Check(digestOf(0), 0) {
		t.Fatal("replay inside the window was accepted")
	}
	if len(c.seen) != n {
		t.Fatalf("live set = %d before the window elapsed, want %d", len(c.seen), n)
	}

	// Two nanoseconds later the first n records have lapsed: a single Check
	// evicts all of them and leaves only the records still inside the window.
	*clock = clock.Add(2 * time.Nanosecond)
	if !c.Check(digestOf(n), 0) {
		t.Fatal("fresh attempt was rejected")
	}
	if len(c.seen) != 1 || len(c.expiry) != 1 {
		t.Fatalf("live set after the window = %d records / %d queue entries, want 1 / 1", len(c.seen), len(c.expiry))
	}
}

// A digest is single-use only for as long as its record lives: once the
// window has passed (but the ticket is still within maxAge) it can fund
// another attempt — which is why window must cover the ticket lifetime.
func TestAntiReplayCache_ReinsertAfterLapse(t *testing.T) {
	c, clock := newTestCache(t, time.Minute, time.Hour)
	d := digestOf(7)

	if !c.Check(d, 0) {
		t.Fatal("first attempt was rejected")
	}
	if c.Check(d, 0) {
		t.Fatal("replay was accepted inside the window")
	}

	*clock = clock.Add(time.Minute + time.Second)
	if !c.Check(d, 30*time.Second) {
		t.Fatal("attempt after the record lapsed was rejected")
	}
	if c.Check(d, 30*time.Second) {
		t.Fatal("replay of the re-inserted record was accepted")
	}
}

// BenchmarkAntiReplayCheck measures a Check against a cache holding `live`
// unexpired records. Cost must grow with log(live), not with live.
//
// The clock advances by a microsecond per attempt, the way it does in
// production: every record gets its own expiry instant. With a frozen clock
// all records share one expiry and the measurement flatters any
// implementation that groups records by expiry.
func BenchmarkAntiReplayCheck(b *testing.B) {
	for _, live := range []int{1 << 12, 1 << 16, 1 << 18} {
		b.Run(fmt.Sprintf("live=%d", live), func(b *testing.B) {
			cache := NewAntiReplayCacheWithCap(time.Hour, 24*time.Hour, 1<<21)
			c := cache.(*memoryAntiReplayCache)
			now := time.Unix(1_700_000_000, 0)
			c.now = func() time.Time { return now }
			for i := range live {
				c.Check(digestOf(i), 0)
				now = now.Add(time.Microsecond)
			}
			b.ResetTimer()
			for i := range b.N {
				c.Check([]byte(fmt.Sprintf("fresh-%d", i)), 0)
				now = now.Add(time.Microsecond)
			}
		})
	}
}
