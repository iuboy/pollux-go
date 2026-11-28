package quicgm

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/iuboy/pollux-go/tls13gm"
)

// withClock installs a controllable clock and returns a setter for it.
func withClock(r *ticketKeyRotator, start time.Time) func(time.Time) {
	now := start
	r.now = func() time.Time { return now }
	return func(t time.Time) { now = t }
}

// TestTicketKeyRotator_ShortSeedRejected verifies that a non-empty but
// too-short seed is rejected with an error, instead of being silently
// replaced by a random key. The silent replacement was an availability hazard
// in multi-replica deployments: every replica passing the same short seed
// would end up with different random TEKs, so a ticket issued by one replica
// could not be decrypted by another.
func TestTicketKeyRotator_ShortSeedRejected(t *testing.T) {
	short := bytes.Repeat([]byte{0x01}, tls13gm.SessionTicketKeyLen-1) // 15 bytes
	if _, err := newTicketKeyRotator(short, time.Hour); err == nil {
		t.Fatal("expected error for short seed, got nil")
	} else if !strings.Contains(err.Error(), "session-ticket key seed") {
		t.Errorf("error should point at the short seed, got: %v", err)
	}
}

// TestTicketKeyRotator_EmptySeedOK confirms the empty-seed path still works
// (single-process default: fresh random key).
func TestTicketKeyRotator_EmptySeedOK(t *testing.T) {
	r, err := newTicketKeyRotator(nil, time.Hour)
	if err != nil {
		t.Fatalf("empty seed should succeed: %v", err)
	}
	keys := r.keys()
	if len(keys) != 1 || len(keys[0]) != tls13gm.SessionTicketKeyLen {
		t.Errorf("random mode must start with one %d-byte key, got %d keys (first %d bytes)",
			tls13gm.SessionTicketKeyLen, len(keys), len(keys[0]))
	}
}

// TestTicketKeyRotator_SeedDeterminesKeys: every replica that shares a seed
// derives the same keys, the seed is never used as a key itself, and a
// different seed yields different keys.
func TestTicketKeyRotator_SeedDeterminesKeys(t *testing.T) {
	seed := bytes.Repeat([]byte{0xA5}, tls13gm.SessionTicketKeyLen)
	r1, err := newTicketKeyRotator(seed, time.Hour)
	if err != nil {
		t.Fatalf("full seed: %v", err)
	}
	r2, err := newTicketKeyRotator(seed, time.Hour)
	if err != nil {
		t.Fatalf("full seed: %v", err)
	}
	other, err := newTicketKeyRotator(bytes.Repeat([]byte{0x5A}, tls13gm.SessionTicketKeyLen), time.Hour)
	if err != nil {
		t.Fatalf("other seed: %v", err)
	}

	k1, k2, ko := r1.keys(), r2.keys(), other.keys()
	if len(k1) != ticketKeyRetainEpochs {
		t.Fatalf("seeded mode keeps %d epochs, want %d", len(k1), ticketKeyRetainEpochs)
	}
	for i := range k1 {
		if len(k1[i]) != tls13gm.SessionTicketKeyLen {
			t.Errorf("key %d has %d bytes, want %d", i, len(k1[i]), tls13gm.SessionTicketKeyLen)
		}
		if !bytes.Equal(k1[i], k2[i]) {
			t.Errorf("key %d differs between replicas sharing the seed", i)
		}
		if bytes.Equal(k1[i], ko[i]) {
			t.Errorf("key %d is identical for two different seeds", i)
		}
		if bytes.Equal(k1[i], seed) {
			t.Errorf("key %d is the raw seed; it must be HKDF-derived", i)
		}
	}
	for i := 1; i < len(k1); i++ {
		for j := range i {
			if bytes.Equal(k1[i], k1[j]) {
				t.Errorf("epochs %d and %d derived the same key", i, j)
			}
		}
	}
}

// TestTicketKeyRotator_ReplicasAgreeRegardlessOfStart: two replicas booted
// at different times hold the same key list at any common instant. (The
// previous design rotated to a fresh RANDOM key per process, so replicas
// diverged after the first rotation period.)
func TestTicketKeyRotator_ReplicasAgreeRegardlessOfStart(t *testing.T) {
	seed := bytes.Repeat([]byte{0x77}, tls13gm.SessionTicketKeyLen)
	r1, err := newTicketKeyRotator(seed, time.Hour)
	if err != nil {
		t.Fatalf("newTicketKeyRotator: %v", err)
	}
	r2, err := newTicketKeyRotator(seed, time.Hour)
	if err != nil {
		t.Fatalf("newTicketKeyRotator: %v", err)
	}
	t0 := time.Date(2026, 1, 1, 9, 0, 0, 0, time.UTC)
	set1 := withClock(r1, t0)
	set2 := withClock(r2, t0.Add(37*time.Minute)) // booted 37 minutes later

	for _, probe := range []time.Duration{0, 20 * time.Minute, 59 * time.Minute, 61 * time.Minute, 3 * time.Hour} {
		set1(t0.Add(probe))
		set2(t0.Add(probe))
		a, b := r1.keys(), r2.keys()
		for i := range a {
			if !bytes.Equal(a[i], b[i]) {
				t.Fatalf("at +%v: replicas disagree on key %d", probe, i)
			}
		}
	}
}

// TestTicketKeyRotator_EpochBoundary: keys roll exactly on the epoch
// boundary; the newest key of the new epoch was not in use before, and the
// previous newest key moves one slot down.
func TestTicketKeyRotator_EpochBoundary(t *testing.T) {
	seed := bytes.Repeat([]byte{0x33}, tls13gm.SessionTicketKeyLen)
	r, err := newTicketKeyRotator(seed, time.Hour)
	if err != nil {
		t.Fatalf("newTicketKeyRotator: %v", err)
	}
	before := time.Date(2026, 1, 1, 9, 59, 59, 0, time.UTC) // one second before 10:00:00
	set := withClock(r, before)

	set(before)
	justBefore := r.keys()
	set(before.Add(time.Second - time.Nanosecond)) // the last nanosecond of the epoch
	inside := r.keys()
	set(before.Add(time.Second)) // 10:00:00: the boundary
	after := r.keys()

	for i := range justBefore {
		if !bytes.Equal(justBefore[i], inside[i]) {
			t.Fatalf("key %d changed 1 ns before the epoch boundary", i)
		}
	}
	if bytes.Equal(after[0], justBefore[0]) {
		t.Fatal("the newest key did not change at the epoch boundary")
	}
	for i := 1; i < len(after); i++ {
		if !bytes.Equal(after[i], justBefore[i-1]) {
			t.Errorf("after the boundary key %d must be the previous key %d", i, i-1)
		}
	}
}

// TestTicketKeyRotator_TicketOutlivesTwoRotations: a ticket lives 2 h and may
// be issued at the end of an epoch, so it must still decrypt two rotation
// periods later.
func TestTicketKeyRotator_TicketOutlivesTwoRotations(t *testing.T) {
	seed := bytes.Repeat([]byte{0x44}, tls13gm.SessionTicketKeyLen)
	r, err := newTicketKeyRotator(seed, time.Hour)
	if err != nil {
		t.Fatalf("newTicketKeyRotator: %v", err)
	}
	t0 := time.Date(2026, 1, 1, 9, 59, 59, 0, time.UTC) // the last second of an epoch
	set := withClock(r, t0)

	issued := r.keys()
	psk := bytes.Repeat([]byte{0xEE}, 32)
	const lifetime = 2 * time.Hour
	ticket, err := tls13gm.EncryptSessionTicket(issued[0], psk, 0x01020304, uint32(lifetime/time.Second))
	if err != nil {
		t.Fatalf("encrypt ticket: %v", err)
	}

	// Up to the last nanosecond of its lifetime the ticket is two epochs old.
	for _, elapsed := range []time.Duration{time.Hour, lifetime - time.Nanosecond} {
		set(t0.Add(elapsed))
		keys := r.keys()
		got, _, err := tls13gm.DecryptSessionTicket(keys, ticket)
		if err != nil {
			t.Fatalf("ticket issued at the end of an epoch fails to decrypt +%v later: %v", elapsed, err)
		}
		if !bytes.Equal(got, psk) {
			t.Fatalf("decrypted PSK mismatch +%v", elapsed)
		}
	}
	// (With only the current and the previous key retained, this ticket would
	// have become undecryptable one period early, at +2h.)
}

// TestTicketKeyRotator_FirstCallDoesNotRotate is the focused regression guard
// for a rotatedAt of zero time: in the random mode the first keys() call
// (well within rotationPeriod of construction) must NOT rotate. We inject a
// controllable clock so the test is deterministic regardless of when it runs.
func TestTicketKeyRotator_FirstCallDoesNotRotate(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	r, err := newTicketKeyRotator(nil, time.Hour)
	if err != nil {
		t.Fatalf("newTicketKeyRotator: %v", err)
	}
	set := withClock(r, start)
	original := r.keyList[0]
	// Advance only 1 minute — far less than the 1-hour rotationPeriod.
	set(start.Add(time.Minute))
	got := r.keys()
	if len(got) != 1 || !bytes.Equal(got[0], original) {
		t.Fatalf("keys() at +%v should return the original key without rotating; got %d keys", time.Minute, len(got))
	}
	if !bytes.Equal(r.keyList[0], original) {
		t.Fatal("keys() rotated the key within the rotation period")
	}
}

// TestTicketKeyRotator_RandomModeRetainsThree: forced rotations in the random
// mode keep the current and the two previous keys, then drop the oldest.
func TestTicketKeyRotator_RandomModeRetainsThree(t *testing.T) {
	r, err := newTicketKeyRotator(nil, time.Hour)
	if err != nil {
		t.Fatalf("newTicketKeyRotator: %v", err)
	}
	k0 := r.keys()[0]
	r.rotate()
	k1 := r.keys()
	if len(k1) != 2 || !bytes.Equal(k1[1], k0) {
		t.Fatalf("after one rotation: %d keys, want [new, old]", len(k1))
	}
	r.rotate()
	k2 := r.keys()
	if len(k2) != 3 || !bytes.Equal(k2[2], k0) || !bytes.Equal(k2[1], k1[0]) {
		t.Fatal("after two rotations the two retired keys must both be retained, oldest last")
	}
	r.rotate()
	k3 := r.keys()
	if len(k3) != 3 || bytes.Equal(k3[2], k0) || !bytes.Equal(k3[2], k1[0]) {
		t.Fatal("after three rotations only the two most recent retired keys may remain")
	}
}

// TestTicketKeyRotator_KeysAreDefensiveCopies: a caller wiping or overwriting
// a returned key must not affect the rotator or other callers.
func TestTicketKeyRotator_KeysAreDefensiveCopies(t *testing.T) {
	r, err := newTicketKeyRotator(bytes.Repeat([]byte{0x11}, tls13gm.SessionTicketKeyLen), time.Hour)
	if err != nil {
		t.Fatalf("newTicketKeyRotator: %v", err)
	}
	first := r.keys()
	want := append([]byte(nil), first[0]...)
	for i := range first {
		for j := range first[i] {
			first[i][j] = 0
		}
	}
	again := r.keys()
	if !bytes.Equal(again[0], want) {
		t.Fatal("overwriting a returned key changed the rotator's key material")
	}
}

// TestTicketKeyRotator_LongSeedAccepted confirms a seed longer than the key
// length is accepted. The whole seed feeds HKDF, so a longer seed derives a
// different key than its own SessionTicketKeyLen-byte prefix would.
func TestTicketKeyRotator_LongSeedAccepted(t *testing.T) {
	prefix := bytes.Repeat([]byte{0xB9}, tls13gm.SessionTicketKeyLen)
	long := append(append([]byte(nil), prefix...), 1, 2, 3, 4, 5)
	rLong, err := newTicketKeyRotator(long, time.Hour)
	if err != nil {
		t.Fatalf("long seed should succeed: %v", err)
	}
	rPrefix, err := newTicketKeyRotator(prefix, time.Hour)
	if err != nil {
		t.Fatalf("prefix seed should succeed: %v", err)
	}
	kLong, kPrefix := rLong.keys(), rPrefix.keys()
	if len(kLong[0]) != tls13gm.SessionTicketKeyLen {
		t.Errorf("derived key has %d bytes, want %d", len(kLong[0]), tls13gm.SessionTicketKeyLen)
	}
	if bytes.Equal(kLong[0], kPrefix[0]) {
		t.Error("a longer seed derived the same key as its prefix; only part of the seed was used")
	}
}

// TestTicketKeyRotator_RejectsBadPeriod guards the epoch arithmetic: a
// sub-second period cannot be expressed in whole seconds.
func TestTicketKeyRotator_RejectsBadPeriod(t *testing.T) {
	for _, period := range []time.Duration{0, -time.Hour, 500 * time.Millisecond} {
		if _, err := newTicketKeyRotator(nil, period); err == nil {
			t.Errorf("rotation period %v was accepted, want an error", period)
		}
	}
}
