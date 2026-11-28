package tls13gm

import (
	"errors"
	"fmt"

	"github.com/iuboy/pollux-go/internal/memsecure"
	"github.com/iuboy/pollux-go/sm3"
)

// TrafficKeys holds the key and IV derived from a traffic secret.
type TrafficKeys struct {
	Key []byte
	IV  []byte
}

// Zero securely zeroes the Key and IV material via memsecure.ZeroBytes
// (constant-time XOR + unsafe write + runtime.KeepAlive). Call when the
// traffic keys are no longer needed (e.g. after a key update replaces them)
// so the material does not linger on the heap. Mirrors QUICPacketKeys.Zero
// for API consistency across the package's key-bearing types.
func (t *TrafficKeys) Zero() {
	if t == nil {
		return
	}
	memsecure.ZeroBytes(t.Key)
	memsecure.ZeroBytes(t.IV)
}

// deriveEarlySecret computes the early secret from the IKM (PSK or zeros).
// salt is all zeros for the initial extract.
//
// When ikm is empty (nil or zero-length) it is replaced with a zero string of
// HashLen — this is the RFC 8446 §7.1 behavior for "no PSK" (the early secret
// is derived from a known all-zero IKM, which is cryptographically safe because
// the early secret only feeds into the "derived" label, not directly into
// traffic keys). This is INTENTIONAL and not a security weakness: the
// zero-IKM path is the standard full-handshake (non-resumption) path.
//
// Callers that DO have a PSK MUST pass it explicitly — relying on the
// zero-default would silently produce a full-handshake early secret instead
// of a PSK-bound one, defeating resumption. The HandshakeSecrets /
// NewClientHandshakerWithConfig / NewServerHandshakerWithConfig constructors
// route the PSK correctly; direct callers of deriveEarlySecret should check
// len(ikm) > 0 before calling if they intend PSK mode.
func deriveEarlySecret(ikm []byte) ([]byte, error) {
	if len(ikm) == 0 {
		ikm = make([]byte, sm3.Size)
	}
	return sm3.HKDFExtract(nil, ikm)
}

// deriveHandshakeSecret derives the handshake secret from the early secret
// and the shared secret from ECDHE key exchange.
func deriveHandshakeSecret(earlySecret, sharedSecret []byte) ([]byte, error) {
	// The "derived" label uses an empty transcript (RFC 8446 §7.1), i.e. the
	// SM3 hash of the empty string.
	emptyHash := sm3.Sum(nil)
	derivedSecret, err := deriveSecret(earlySecret, labelDerived, emptyHash[:])
	if err != nil {
		return nil, fmt.Errorf("tls13gm: derive handshake derived secret: %w", err)
	}
	// Per RFC 8446 §7.1, when (EC)DHE is not in use (PSK-only key exchange),
	// the IKM for the handshake secret is a string of Hash.length zero bytes,
	// not an empty string.
	if len(sharedSecret) == 0 {
		sharedSecret = make([]byte, sm3.Size)
	}
	return sm3.HKDFExtract(derivedSecret, sharedSecret)
}

// deriveMasterSecret derives the master secret from the handshake secret.
func deriveMasterSecret(handshakeSecret []byte) ([]byte, error) {
	emptyHash := sm3.Sum(nil)
	derivedSecret, err := deriveSecret(handshakeSecret, labelDerived, emptyHash[:])
	if err != nil {
		return nil, fmt.Errorf("tls13gm: derive master derived secret: %w", err)
	}
	// IKM is all zeros for master secret.
	ikm := make([]byte, sm3.Size)
	return sm3.HKDFExtract(derivedSecret, ikm)
}

// DeriveTrafficKeys derives the key and IV from a traffic secret.
// keyLen is the AEAD key length in bytes (16 for SM4-GCM).
// ivLen is the AEAD nonce length in bytes (12 for TLS 1.3).
//
// It is the TLS record layer's counterpart of DeriveQUICPacketKeys: a
// consumer that protects TLS records instead of QUIC packets calls it on a
// traffic secret from HandshakeSecrets and feeds the result to NewAEAD. QUIC
// transports have no use for it.
func DeriveTrafficKeys(trafficSecret []byte, keyLen, ivLen int) (TrafficKeys, error) {
	key, err := hkdfExpandLabel(trafficSecret, labelKey, nil, keyLen)
	if err != nil {
		return TrafficKeys{}, fmt.Errorf("tls13gm: derive traffic key: %w", err)
	}
	iv, err := hkdfExpandLabel(trafficSecret, labelIV, nil, ivLen)
	if err != nil {
		// Zero the already-derived key on the IV error path so it does not
		// linger on the heap. Mirrors DeriveQUICPacketKeys (quic_keys.go).
		memsecure.ZeroBytes(key)
		return TrafficKeys{}, fmt.Errorf("tls13gm: derive traffic IV: %w", err)
	}
	return TrafficKeys{Key: key, IV: iv}, nil
}

// deriveFinishedKey computes the finished_key used for the Finished message.
func deriveFinishedKey(trafficSecret []byte) ([]byte, error) {
	return hkdfExpandLabel(trafficSecret, labelFinished, nil, sm3.Size)
}

// computeFinishedVerifyData computes the verify_data for a Finished message.
// finishedKey is from deriveFinishedKey, transcriptHash is the hash of the
// handshake transcript.
//
// Per RFC 8446 §4.4.4: verify_data = HMAC(finished_key, transcript_hash).
// This uses HMAC-SM3, NOT HKDF-Expand-Label.
func computeFinishedVerifyData(finishedKey, transcriptHash []byte) ([]byte, error) {
	if len(finishedKey) == 0 {
		return nil, errors.New("tls13gm: finishedKey is empty")
	}
	mac := sm3.NewHMAC(finishedKey)
	mac.Write(transcriptHash)
	return mac.Sum(nil), nil
}

// ResumptionPSKMode selects the label that derives a resumption PSK from the
// resumption master secret (RFC 8446 §4.6.1 with §7.1).
//
// Both ends of a resumption must agree on it: the server when it issues
// tickets, the client when it turns a NewSessionTicket into a PSK. If they
// disagree the client derives a different PSK, its binder fails, and the
// server aborts the handshake with a binder error (it cannot tell a label
// mismatch from a forged ticket).
type ResumptionPSKMode int

const (
	// ResumptionPSKTongsuo derives the PSK with the label "resumption", the
	// value Tongsuo/BabaSSL use instead of the RFC's "res psk". It is the zero
	// value, hence the default: pollux-go interoperates with Tongsuo out of
	// the box, and pollux ↔ pollux is unaffected either way.
	ResumptionPSKTongsuo ResumptionPSKMode = iota
	// ResumptionPSKRFC8446 derives the PSK with the RFC 8446 §7.1 label
	// "res psk". Select it to resume against an RFC 8446-conformant peer —
	// any RFC 8998 implementation other than Tongsuo/BabaSSL.
	ResumptionPSKRFC8446
)

// label returns the HKDF-Expand-Label label of the mode. An unknown mode
// falls back to the default rather than failing a handshake at derivation
// time.
func (m ResumptionPSKMode) label() string {
	if m == ResumptionPSKRFC8446 {
		return labelResumptionRFC8446
	}
	return labelResumption
}

// deriveResumptionPSK derives the PSK from the resumption master secret
// and the NewSessionTicket.ticket_nonce, with the default label
// (ResumptionPSKTongsuo). See deriveResumptionPSKWithMode for the RFC 8446
// label.
func deriveResumptionPSK(resumptionMasterSecret, ticketNonce []byte) ([]byte, error) {
	return deriveResumptionPSKWithMode(resumptionMasterSecret, ticketNonce, ResumptionPSKTongsuo)
}

// deriveResumptionPSKWithMode is deriveResumptionPSK with an explicit
// ResumptionPSKMode.
func deriveResumptionPSKWithMode(resumptionMasterSecret, ticketNonce []byte, mode ResumptionPSKMode) ([]byte, error) {
	return hkdfExpandLabel(resumptionMasterSecret, mode.label(), ticketNonce, sm3.Size)
}

// deriveResumptionMasterSecret derives the resumption master secret.
func deriveResumptionMasterSecret(masterSecret []byte, transcriptHash []byte) ([]byte, error) {
	return deriveSecret(masterSecret, labelResumptionMaster, transcriptHash)
}

// deriveExporterMasterSecret derives the exporter master secret.
func deriveExporterMasterSecret(masterSecret []byte, transcriptHash []byte) ([]byte, error) {
	return deriveSecret(masterSecret, labelExporterMaster, transcriptHash)
}

// deriveEarlyTrafficKeys derives the 0-RTT QUIC packet keys and the client
// early traffic secret they come from, from a resumption PSK (RFC 8446 §7.1:
// client_early_traffic_secret = Derive-Secret(Early Secret, "c e traffic",
// transcript)). transcriptHash is Hash(ClientHello) — the ClientHello carrying
// the early_data + pre_shared_key extensions. The client uses these keys to
// encrypt early data before the server responds; the server derives the same
// keys from the PSK to decrypt it.
//
// The returned secret is handed over to the caller: it goes into
// HandshakeSecrets.ClientEarlyTrafficSecret for a consumer that needs the
// secret itself (a TLS record layer deriving 0-RTT record keys), and is
// zeroed together with the early keys.
func deriveEarlyTrafficKeys(psk, transcriptHash []byte) (*QUICPacketKeys, []byte, error) {
	earlySecret, err := deriveEarlySecret(psk)
	if err != nil {
		return nil, nil, fmt.Errorf("tls13gm: derive early secret for 0-RTT keys: %w", err)
	}
	defer memsecure.ZeroBytes(earlySecret)
	earlyTraffic, err := deriveSecret(earlySecret, labelClientEarlyTraffic, transcriptHash)
	if err != nil {
		return nil, nil, fmt.Errorf("tls13gm: derive client early traffic secret: %w", err)
	}
	keys, err := DeriveQUICPacketKeys(earlyTraffic) // QUICPacketKeys 持有独立的派生副本
	if err != nil {
		memsecure.ZeroBytes(earlyTraffic)
		return nil, nil, err
	}
	return keys, earlyTraffic, nil
}

// ZeroBytes overwrites b with zeros. Exported thin wrapper over the internal
// memsecure helper so the vendored quic-go fork — a separate module that
// cannot import this module's internal/ packages — can zero key material it
// holds (0-RTT PSK copies, rolling traffic secrets).
func ZeroBytes(b []byte) { memsecure.ZeroBytes(b) }
