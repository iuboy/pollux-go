package tlcp

// Fuzz targets for the record-layer decryptors and the handshake message
// parsers. They run as ordinary tests over the seed corpus in every
// `go test`; the nightly workflow (.github/workflows/fuzz.yml) fuzzes them
// for real.

import (
	"bytes"
	"testing"
)

// fuzzTLCPUnmarshals are the per-type handshake body parsers.
var fuzzTLCPUnmarshals = []func([]byte) bool{
	func(d []byte) bool { return (&tlcpClientHelloMsg{}).unmarshal(d) },
	func(d []byte) bool { return (&tlcpServerHelloMsg{}).unmarshal(d) },
	func(d []byte) bool { return (&tlcpCertificateMsg{}).unmarshal(d) },
	func(d []byte) bool { return (&tlcpServerKeyExchangeMsg{}).unmarshal(d) },
	func(d []byte) bool { return (&tlcpCertificateRequestMsg{}).unmarshal(d) },
	func(d []byte) bool { return (&tlcpServerHelloDoneMsg{}).unmarshal(d) },
	func(d []byte) bool { return (&tlcpCertificateVerifyMsg{}).unmarshal(d) },
	func(d []byte) bool { return (&tlcpClientKeyExchangeMsg{}).unmarshal(d) },
	func(d []byte) bool { return (&tlcpFinishedMsg{}).unmarshal(d) },
}

// FuzzHandshakeUnmarshal drives every TLCP handshake message parser.
func FuzzHandshakeUnmarshal(f *testing.F) {
	f.Add(byte(0), []byte{0x03, 0x03})
	f.Add(byte(0), make([]byte, 64))
	f.Add(byte(8), make([]byte, 12))
	f.Fuzz(func(t *testing.T, kind byte, data []byte) {
		fuzzTLCPUnmarshals[int(kind)%len(fuzzTLCPUnmarshals)](data)
	})
}

// fuzzCBCHalfConn returns a halfConn keyed with fixed CBC + HMAC-SM3 material
// and its sequence number reset, ready to decrypt one record.
func fuzzCBCHalfConn() *tlcpHalfConn {
	hc := &tlcpHalfConn{}
	hc.prepareCipherSpec(bytes.Repeat([]byte{0x11}, 16), nil, hmacSM3Size{}, bytes.Repeat([]byte{0x22}, 32))
	_ = hc.changeCipherSpec()
	return hc
}

// fuzzAEADHalfConn is fuzzCBCHalfConn's SM4-GCM counterpart.
func fuzzAEADHalfConn() *tlcpHalfConn {
	aead, err := newTLCPAEADSM4GCM(bytes.Repeat([]byte{0x33}, 16), bytes.Repeat([]byte{0x44}, 4))
	if err != nil {
		panic(err) // fixed, valid material
	}
	hc := &tlcpHalfConn{}
	hc.prepareCipherSpec(nil, aead, nil, nil)
	_ = hc.changeCipherSpec()
	return hc
}

var fuzzRecordHeader = []byte{byte(tlcpRecordApplicationData), 0x01, 0x01, 0x00, 0x00}

// FuzzCBCRecordDecrypt feeds arbitrary records to the CBC decryptor (padding
// extraction, MAC check, sequence-number bookkeeping). Seeds are well-formed
// records, a record with corrupt padding, and one with a corrupt MAC.
func FuzzCBCRecordDecrypt(f *testing.F) {
	for _, payload := range [][]byte{{}, []byte("hello"), bytes.Repeat([]byte{0xAB}, 300)} {
		record, err := fuzzCBCHalfConn().encrypt(bytes.Clone(fuzzRecordHeader), payload)
		if err != nil {
			f.Fatalf("encrypt seed record: %v", err)
		}
		f.Add(record)
		badMAC := bytes.Clone(record)
		badMAC[len(badMAC)-1] ^= 0x01
		f.Add(badMAC)
	}
	f.Add([]byte{})
	f.Add(bytes.Repeat([]byte{0xFF}, 64))
	f.Fuzz(func(t *testing.T, record []byte) {
		pt, err := fuzzCBCHalfConn().decrypt(record)
		if err != nil {
			return
		}
		if !bytes.HasPrefix(record, fuzzRecordHeader[:3]) {
			t.Fatal("a record with a different type/version decrypted")
		}
		// A CBC record carries IV(16) + at least MAC(32) + padding(1); the
		// plaintext can never reach the record's own length.
		if len(pt) >= len(record) {
			t.Fatalf("plaintext %d bytes out of a %d-byte record", len(pt), len(record))
		}
	})
}

// FuzzAEADRecordDecrypt feeds arbitrary records to the SM4-GCM decryptor.
func FuzzAEADRecordDecrypt(f *testing.F) {
	for _, payload := range [][]byte{{}, []byte("hello"), bytes.Repeat([]byte{0xAB}, 300)} {
		record, err := fuzzAEADHalfConn().encrypt(bytes.Clone(fuzzRecordHeader), payload)
		if err != nil {
			f.Fatalf("encrypt seed record: %v", err)
		}
		f.Add(record)
		truncated := bytes.Clone(record)
		truncated[len(truncated)-1] ^= 0x01
		f.Add(truncated)
	}
	f.Add([]byte{})
	f.Add(bytes.Repeat([]byte{0x00}, 40))
	f.Fuzz(func(t *testing.T, record []byte) {
		pt, err := fuzzAEADHalfConn().decrypt(record)
		if err != nil {
			return
		}
		// Explicit nonce(8) + tag(16) are overhead.
		if len(pt) > len(record)-5-8-16 {
			t.Fatalf("plaintext %d bytes out of a %d-byte record", len(pt), len(record))
		}
	})
}

// FuzzExtractPadding: the constant-time padding check must always report a
// valid verdict and never a length beyond the plaintext.
func FuzzExtractPadding(f *testing.F) {
	f.Add([]byte{})
	f.Add(bytes.Repeat([]byte{0x0F}, 16))
	f.Add(bytes.Repeat([]byte{0x00}, 32))
	f.Add(bytes.Repeat([]byte{0xFF}, 48))
	f.Fuzz(func(t *testing.T, plaintext []byte) {
		toRemove, good := tlcpExtractPadding(plaintext)
		// The verdict is replicated across all bits: 0xFF for valid padding, 0
		// otherwise (the caller ANDs it into the MAC comparison).
		if good != 0 && good != 0xFF {
			t.Fatalf("paddingGood = %#x, want 0 or 0xff", good)
		}
		if good == 0 && len(plaintext) > 0 && toRemove != 1 {
			t.Fatalf("invalid padding reports toRemove = %d, want 1 (padding length zeroed)", toRemove)
		}
		if good != 0 && toRemove > len(plaintext) {
			t.Fatalf("toRemove = %d for %d bytes of plaintext", toRemove, len(plaintext))
		}
	})
}

// FuzzSM2ASN1SequenceLength drives the DER length-prefix parser for SM2
// ClientKeyExchange ciphertexts.
func FuzzSM2ASN1SequenceLength(f *testing.F) {
	f.Add([]byte{0x30, 0x02, 0x00, 0x00})
	f.Add([]byte{0x30, 0x81, 0x80})
	f.Add([]byte{0x30, 0x82, 0x01, 0x00})
	f.Add([]byte{0x30, 0x80})
	f.Add([]byte{0x30})
	f.Fuzz(func(t *testing.T, data []byte) {
		n, err := decodeSM2ASN1SequenceLength(data)
		if err != nil {
			return
		}
		if n < 2 || n > len(data)+2*65535+4 {
			t.Fatalf("decoded sequence length %d for %d bytes", n, len(data))
		}
	})
}
