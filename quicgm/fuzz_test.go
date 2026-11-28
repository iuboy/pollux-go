package quicgm

// Fuzz targets for the packet-level parsers. They run as ordinary tests over
// the seed corpus in every `go test`; the nightly workflow
// (.github/workflows/fuzz.yml) fuzzes them for real.

import (
	"bytes"
	"testing"

	"github.com/iuboy/pollux-go/sm3"
	"github.com/iuboy/pollux-go/tls13gm"
)

var (
	fuzzDCID   = []byte("fuzz-dcid-16byte")
	fuzzSCID   = []byte("fuzz-scid-08")
	fuzzSecret = sm3.Sum([]byte("quicgm fuzz traffic secret"))
)

func fuzzKeys(t testing.TB, secret [32]byte) *tls13gm.QUICPacketKeys {
	t.Helper()
	keys, err := tls13gm.DeriveQUICPacketKeys(secret[:])
	if err != nil {
		t.Fatalf("DeriveQUICPacketKeys: %v", err)
	}
	return keys
}

// FuzzReadVarint: a varint that parses must re-encode to the same bytes and
// value.
func FuzzReadVarint(f *testing.F) {
	for _, v := range []uint64{0, 1, 63, 64, 16383, 16384, 1 << 30, 1 << 61, 1<<62 - 1} {
		enc, err := AppendVarint(nil, v)
		if err != nil {
			f.Fatalf("AppendVarint(%d): %v", v, err)
		}
		f.Add(enc)
	}
	f.Add([]byte{0x40})
	f.Add([]byte{0x80})
	f.Add([]byte{0xC0, 0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		value, n, err := ReadVarint(data)
		if err != nil {
			return
		}
		if n != VarintLen(value) || n > len(data) {
			t.Fatalf("value %d consumed %d bytes, VarintLen = %d, input %d", value, n, VarintLen(value), len(data))
		}
		reenc, err := AppendVarint(nil, value)
		if err != nil || !bytes.Equal(reenc, data[:n]) {
			t.Fatalf("value %d re-encodes to %x (%v), parsed from %x", value, reenc, err, data[:n])
		}
	})
}

// FuzzDecodePacketNumber: the reconstructed packet number must keep the wire's
// low bits and stay inside the 62-bit packet-number space.
func FuzzDecodePacketNumber(f *testing.F) {
	f.Add(uint64(0), uint64(0), byte(1))
	f.Add(uint64(1200), uint64(0x34), byte(2))
	f.Add(uint64(1<<32-1), uint64(0x01), byte(4))
	f.Fuzz(func(t *testing.T, largestAcked, truncatedPN uint64, nByte byte) {
		n := PacketNumberLen(1 + nByte%4)
		if largestAcked >= 1<<62 {
			t.Skip()
		}
		pn := DecodePacketNumber(largestAcked, truncatedPN, n)
		mask := uint64(1)<<(8*uint(n)) - 1
		if pn&mask != truncatedPN&mask {
			t.Fatalf("packet number %d does not preserve the wire bits %#x (n=%d)", pn, truncatedPN&mask, n)
		}
		if pn >= 1<<62 {
			t.Fatalf("packet number %d is outside the 62-bit space", pn)
		}
		// RFC 9001 §A.3: the result lies within half a window of the expected
		// value, on one side or the other of the truncation window.
		expected := int64(largestAcked) + 1
		win := int64(1) << (8 * uint(n))
		if d := int64(pn) - expected; d >= win || d < -win/2 {
			t.Fatalf("packet number %d is outside [-win/2, +win) of expected %d", pn, expected)
		}
	})
}

// FuzzOpenHandshakePacket feeds arbitrary long-header packets to the
// handshake-packet opener. Seeds are well-formed packets.
func FuzzOpenHandshakePacket(f *testing.F) {
	keys := fuzzKeys(f, fuzzSecret)
	for _, payload := range [][]byte{{}, []byte("crypto data"), bytes.Repeat([]byte{0xA5}, 400)} {
		packet, err := SealHandshakePacket(keys, fuzzDCID, fuzzSCID, 7, payload)
		if err != nil {
			f.Fatalf("SealHandshakePacket: %v", err)
		}
		f.Add(packet)
		corrupt := bytes.Clone(packet)
		corrupt[len(corrupt)-1] ^= 0x01
		f.Add(corrupt)
	}
	f.Add([]byte{})
	f.Add(bytes.Repeat([]byte{0xFF}, 64))
	f.Fuzz(func(t *testing.T, packet []byte) {
		_, scid, pn, payload, err := OpenHandshakePacket(keys, fuzzDCID, packet)
		if err != nil {
			return
		}
		if len(scid) > 20 || pn > 0xFFFFFFFF || len(payload) > len(packet) {
			t.Fatalf("opened a %d-byte packet to scid %d bytes, pn %d, payload %d bytes", len(packet), len(scid), pn, len(payload))
		}
	})
}

// FuzzOpen1RTTPacket feeds arbitrary short-header packets to the 1-RTT opener.
func FuzzOpen1RTTPacket(f *testing.F) {
	keys := fuzzKeys(f, fuzzSecret)
	largestAcked := uint64(100)
	for _, pn := range []uint64{0, 100, 101, 5000} {
		packet, err := Seal1RTTPacket(keys, fuzzDCID, pn, PacketNumberLen(2), false, []byte("1-rtt data"))
		if err != nil {
			f.Fatalf("Seal1RTTPacket: %v", err)
		}
		f.Add(packet)
		corrupt := bytes.Clone(packet)
		corrupt[len(corrupt)-1] ^= 0x01
		f.Add(corrupt)
	}
	f.Add([]byte{})
	f.Add(bytes.Repeat([]byte{0x40}, 32))
	f.Fuzz(func(t *testing.T, packet []byte) {
		pn, payload, err := Open1RTTPacket(keys, fuzzDCID, &largestAcked, packet)
		if err != nil {
			return
		}
		if pn >= 1<<62 || len(payload) > len(packet) {
			t.Fatalf("opened a %d-byte packet to pn %d, payload %d bytes", len(packet), pn, len(payload))
		}
	})
}

// FuzzReadCryptoFrame drives the CRYPTO frame reader.
func FuzzReadCryptoFrame(f *testing.F) {
	frame, err := AppendCryptoFrame(nil, 0, []byte("handshake bytes"))
	if err != nil {
		f.Fatalf("AppendCryptoFrame: %v", err)
	}
	f.Add(frame)
	f.Add([]byte{0x06})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, payload, n, err := ReadCryptoFrame(data)
		if err != nil {
			return
		}
		if n <= 0 || n > len(data) || len(payload) > n {
			t.Fatalf("CRYPTO frame consumed %d of %d bytes with a %d-byte payload", n, len(data), len(payload))
		}
	})
}

// FuzzRemoveHeaderProtection feeds arbitrary buffers and offsets to the header
// protector; valid calls must be reversible by re-applying the mask.
func FuzzRemoveHeaderProtection(f *testing.F) {
	keys := fuzzKeys(f, fuzzSecret)
	protector, err := NewQUICPacketProtectorFromKeys(keys)
	if err != nil {
		f.Fatalf("NewQUICPacketProtectorFromKeys: %v", err)
	}
	packet, err := SealHandshakePacket(keys, fuzzDCID, fuzzSCID, 3, []byte("payload long enough for a sample"))
	if err != nil {
		f.Fatalf("SealHandshakePacket: %v", err)
	}
	f.Add(packet, byte(7+len(fuzzDCID)+len(fuzzSCID)))
	f.Add(bytes.Repeat([]byte{0x00}, 64), byte(0))
	f.Fuzz(func(t *testing.T, buffer []byte, pnOffset byte) {
		orig := bytes.Clone(buffer)
		pn, err := protector.RemoveHeaderProtection(buffer, int(pnOffset), true)
		if err != nil {
			return
		}
		// Removing the mask yields the packet number length in its low bits
		// for a long header: 1..4 bytes.
		pnLen := int(buffer[0]&0x03) + 1
		if pnLen < 1 || pnLen > 4 || pn >= 1<<32 {
			t.Fatalf("pnLen %d, pn %d", pnLen, pn)
		}
		if err := protector.ApplyHeaderProtection(buffer, int(pnOffset), pnLen, true); err == nil && !bytes.Equal(buffer, orig) {
			t.Fatal("header protection is not an involution")
		}
	})
}
