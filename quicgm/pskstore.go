package quicgm

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/iuboy/pollux-go/internal/memsecure"
	"github.com/iuboy/pollux-go/sm3"
	"github.com/iuboy/pollux-go/tls13gm"
)

// ticketKeyEpochInfo is the HKDF info prefix that ties a derived TEK to its
// purpose; the epoch number is appended to it big-endian.
var ticketKeyEpochInfo = []byte("pollux-go/quicgm/ticket-key/")

// ticketKeyRetainEpochs is how many rotation epochs stay decryptable.
//
// A ticket lives for its ticket_lifetime (2 h with the QUIC transport's
// NewSessionTicket) and may be issued at the very end of an epoch, so the key
// of epoch e must remain available until the end of epoch
// e + lifetime/period — that is e + 2 with the 1 h default period. The key
// list therefore covers epochs n, n-1 and n-2. (Retaining only the current
// and the previous key, as before, retired every ticket issued in the second
// half of an epoch one period before its lifetime was up.)
const ticketKeyRetainEpochs = 3

// ticketKeyRotator is a process-local manager for the stateless session-ticket
// encryption keys (TEKs). It hands out the usable keys, newest first, and
// rotates on a fixed cadence (RFC 8446 §4.6.1 recommends rotating at
// ticket_lifetime/2).
//
// It runs in one of two modes:
//
//   - Seeded (ServerConfig.SessionTicketKey set): every key is derived from
//     the seed and a wall-clock epoch number, HKDF(seed, "…ticket-key/" ||
//     epoch). All replicas sharing the seed therefore hold the same key
//     sequence at every instant, no matter when each one started — a ticket
//     issued by one replica is decryptable by all of them for its whole
//     lifetime.
//   - Unseeded: a random key at start and a fresh random key per rotation,
//     kept for the current and the two previous periods. Process-local: such
//     tickets cannot be resumed by another replica.
type ticketKeyRotator struct {
	mu sync.Mutex
	// seedPRK is HKDF-Extract(nil, SessionTicketKey) in the seeded mode and
	// nil in the random mode.
	seedPRK []byte
	// keyList holds the usable TEKs, newest first: at most
	// ticketKeyRetainEpochs of them.
	keyList [][]byte
	// epoch is the wall-clock epoch keyList[0] belongs to (seeded mode).
	epoch int64
	// epochBias offsets the wall-clock epoch; rotate() bumps it. Test and
	// diagnostics only.
	epochBias int64
	// rotatedAt is when keyList[0] was drawn (random mode).
	rotatedAt      time.Time
	rotationPeriod time.Duration
	now            func() time.Time
}

// newTicketKeyRotator seeds the rotator. A non-empty seed MUST be at least
// SessionTicketKeyLen bytes and carry at least 128 bits of entropy; it is
// never used as a key directly, only as HKDF input. A seed that is too short
// is rejected rather than silently replaced: in a multi-replica deployment
// every replica must derive the same keys from the same seed, so quietly
// substituting a random key would make tickets issued by one replica
// undecryptable by another. An empty seed selects the random mode.
// rotationPeriod is production-constant (defaultTicketKeyRotation) but kept
// parameterized so tests can exercise the rotation window.
//
//nolint:unparam // rotationPeriod is parameterized for tests; see above
func newTicketKeyRotator(seed []byte, rotationPeriod time.Duration) (*ticketKeyRotator, error) {
	if rotationPeriod <= 0 {
		return nil, errors.New("quicgm: ticket-key rotation period must be positive")
	}
	if rotationPeriod < time.Second {
		return nil, errors.New("quicgm: ticket-key rotation period must be at least one second")
	}
	nowFn := time.Now
	r := &ticketKeyRotator{rotationPeriod: rotationPeriod, now: nowFn}
	if len(seed) > 0 {
		if len(seed) < tls13gm.SessionTicketKeyLen {
			return nil, fmt.Errorf("quicgm: session-ticket key seed must be at least %d bytes, got %d",
				tls13gm.SessionTicketKeyLen, len(seed))
		}
		prk, err := sm3.HKDFExtract(nil, seed)
		if err != nil {
			return nil, fmt.Errorf("quicgm: derive session-ticket key PRK: %w", err)
		}
		r.seedPRK = prk
		if err := r.loadEpoch(r.epochAt(nowFn())); err != nil {
			memsecure.ZeroBytes(prk)
			return nil, err
		}
		return r, nil
	}
	cur := make([]byte, tls13gm.SessionTicketKeyLen)
	if _, err := rand.Read(cur); err != nil {
		return nil, err
	}
	r.keyList = [][]byte{cur}
	r.rotatedAt = nowFn()
	return r, nil
}

// epochAt returns the epoch in effect at t (seeded mode).
func (r *ticketKeyRotator) epochAt(t time.Time) int64 {
	return t.Unix()/int64(r.rotationPeriod/time.Second) + r.epochBias
}

// epochKey derives the TEK of an epoch (seeded mode).
func (r *ticketKeyRotator) epochKey(epoch int64) ([]byte, error) {
	info := make([]byte, 0, len(ticketKeyEpochInfo)+8)
	info = append(info, ticketKeyEpochInfo...)
	info = binary.BigEndian.AppendUint64(info, uint64(epoch))
	return sm3.HKDFExpand(r.seedPRK, info, tls13gm.SessionTicketKeyLen)
}

// loadEpoch installs the keys of an epoch: the epoch itself and the
// ticketKeyRetainEpochs-1 before it. On a derivation failure the keys already
// installed stay in place and the error is returned. Caller MUST hold r.mu.
func (r *ticketKeyRotator) loadEpoch(epoch int64) error {
	derived := make([][]byte, 0, ticketKeyRetainEpochs)
	for back := range int64(ticketKeyRetainEpochs) {
		key, err := r.epochKey(epoch - back)
		if err != nil {
			for _, k := range derived {
				memsecure.ZeroBytes(k)
			}
			return fmt.Errorf("quicgm: derive session-ticket key for epoch %d: %w", epoch-back, err)
		}
		derived = append(derived, key)
	}
	r.replaceKeys(derived)
	r.epoch = epoch
	return nil
}

// drawRandom rotates in the random mode: a fresh newest key, the oldest
// retained key dropped. On a randomness failure the keys stay as they are
// and the next keys() call retries. Caller MUST hold r.mu.
func (r *ticketKeyRotator) drawRandom(now time.Time) {
	next := make([]byte, tls13gm.SessionTicketKeyLen)
	if _, err := rand.Read(next); err != nil {
		return
	}
	updated := make([][]byte, 0, ticketKeyRetainEpochs)
	updated = append(updated, next)
	updated = append(updated, r.keyList...)
	if len(updated) > ticketKeyRetainEpochs {
		for _, k := range updated[ticketKeyRetainEpochs:] {
			memsecure.ZeroBytes(k)
		}
		updated = updated[:ticketKeyRetainEpochs]
	}
	r.keyList = updated
	r.rotatedAt = now
}

// replaceKeys swaps in newKeys and wipes the ones they replace.
// Caller MUST hold r.mu.
func (r *ticketKeyRotator) replaceKeys(newKeys [][]byte) {
	for _, k := range r.keyList {
		memsecure.ZeroBytes(k)
	}
	r.keyList = newKeys
}

// keys returns the usable TEKs, newest first. Rotation is lazy: the wall-clock
// epoch decides in the seeded mode, the elapsed time in the random mode.
//
// The returned slices are defensive copies; callers cannot mutate the
// rotator's key material through them, and wiping them does not affect the
// keys handed out elsewhere.
func (r *ticketKeyRotator) keys() [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	if r.seedPRK != nil {
		if epoch := r.epochAt(now); epoch != r.epoch {
			_ = r.loadEpoch(epoch) // on failure the previous epochs stay usable
		}
	} else if now.Sub(r.rotatedAt) >= r.rotationPeriod {
		r.drawRandom(now)
	}
	out := make([][]byte, len(r.keyList))
	for i, k := range r.keyList {
		out[i] = append([]byte(nil), k...)
	}
	return out
}

// rotate forces a rotation right now, bypassing the cadence: the random mode
// draws a fresh key, the seeded mode moves to the next epoch. Test and
// diagnostics helper.
func (r *ticketKeyRotator) rotate() {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	if r.seedPRK != nil {
		r.epochBias++
		_ = r.loadEpoch(r.epochAt(now))
		return
	}
	r.drawRandom(now)
}
