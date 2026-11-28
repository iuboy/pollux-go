package tls13gm

// M11/M12 regression tests: the session ticket's opaque application-data
// round-trip (server transport parameters for 0-RTT restore + ValidFor0RTT),
// and the v0x05 resumption binding (server_name + ALPN).

import (
	"bytes"
	"errors"
	"testing"
)

func TestSessionTicket_AppDataRoundTrip(t *testing.T) {
	tek := bytes.Repeat([]byte{0x71}, SessionTicketKeyLen)
	psk := bytes.Repeat([]byte{0xA7}, 32)
	appData := []byte("server-transport-parameters-blob")

	ticket, err := EncryptSessionTicketWithData(tek, psk, 0x11223344, testTicketLifetime, appData, TicketBinding{})
	if err != nil {
		t.Fatalf("EncryptSessionTicketWithData: %v", err)
	}
	gotPSK, gotData, gotAge, binding, err := DecryptSessionTicketWithData([][]byte{tek}, ticket)
	if err != nil {
		t.Fatalf("DecryptSessionTicketWithData: %v", err)
	}
	if !bytes.Equal(gotPSK, psk) {
		t.Fatalf("psk mismatch: %x != %x", gotPSK, psk)
	}
	if gotAge != 0x11223344 {
		t.Fatalf("ticketAgeAdd = %#x", gotAge)
	}
	if !bytes.Equal(gotData, appData) {
		t.Fatalf("appData mismatch: %q != %q", gotData, appData)
	}
	if binding != (TicketBinding{}) {
		t.Fatalf("binding = %+v, want the empty binding", binding)
	}

	// Tickets without appData decrypt with nil data (NewSessionTicket path).
	plain, err := EncryptSessionTicket(tek, psk, 7, testTicketLifetime)
	if err != nil {
		t.Fatalf("EncryptSessionTicket: %v", err)
	}
	_, noData, _, _, err := DecryptSessionTicketWithData([][]byte{tek}, plain)
	if err != nil {
		t.Fatalf("DecryptSessionTicketWithData (no data): %v", err)
	}
	if noData != nil {
		t.Fatalf("appData = %q, want nil", noData)
	}
}

func TestSessionTicket_AppDataSurvivesTEKRotation(t *testing.T) {
	// The ticket decrypts under EITHER key with its data intact — the rotation
	// window ([current, previous]) must keep the appData path working.
	cur := bytes.Repeat([]byte{0x81}, SessionTicketKeyLen)
	prev := bytes.Repeat([]byte{0x82}, SessionTicketKeyLen)
	psk := bytes.Repeat([]byte{0xB1}, 32)
	appData := []byte("params-v1")

	ticket, err := EncryptSessionTicketWithData(prev, psk, 1, testTicketLifetime, appData, TicketBinding{})
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	gotPSK, gotData, _, _, err := DecryptSessionTicketWithData([][]byte{cur, prev}, ticket)
	if err != nil {
		t.Fatalf("decrypt under rotation window: %v", err)
	}
	if !bytes.Equal(gotPSK, psk) || !bytes.Equal(gotData, appData) {
		t.Fatalf("rotation round-trip mismatch: psk=%t data=%t", bytes.Equal(gotPSK, psk), bytes.Equal(gotData, appData))
	}
}

// TestSessionTicket_BindingRoundTrip: server_name and ALPN travel inside the
// AEAD and come back verbatim, together with the appData they precede.
func TestSessionTicket_BindingRoundTrip(t *testing.T) {
	tek := bytes.Repeat([]byte{0x91}, SessionTicketKeyLen)
	psk := bytes.Repeat([]byte{0x5C}, 32)
	appData := []byte("transport-parameters")

	for _, b := range []TicketBinding{
		{ServerName: "example.com", ALPN: "h3"},
		{ServerName: "example.com"}, // session without ALPN
		{ALPN: "h3"},                // session without SNI
		{},
		{ServerName: "xn--fsq.xn--0zwm56d", ALPN: "gm/h3"}, // IDN A-label and a dotted ALPN id
	} {
		ticket, err := EncryptSessionTicketWithData(tek, psk, 3, testTicketLifetime, appData, b)
		if err != nil {
			t.Fatalf("encrypt %+v: %v", b, err)
		}
		gotPSK, gotData, _, gotBind, err := DecryptSessionTicketWithData([][]byte{tek}, ticket)
		if err != nil {
			t.Fatalf("decrypt %+v: %v", b, err)
		}
		if !bytes.Equal(gotPSK, psk) || !bytes.Equal(gotData, appData) || gotBind != b {
			t.Fatalf("round trip mismatch: psk=%t data=%t binding=%+v want %+v",
				bytes.Equal(gotPSK, psk), bytes.Equal(gotData, appData), gotBind, b)
		}
	}
}

// TestSessionTicket_BindingIsAuthenticated: the binding sits inside the AEAD,
// so flipping a byte of it is a decryption failure, not a different binding.
func TestSessionTicket_BindingIsAuthenticated(t *testing.T) {
	tek := bytes.Repeat([]byte{0x92}, SessionTicketKeyLen)
	ticket, err := EncryptSessionTicketWithData(tek, bytes.Repeat([]byte{0x6D}, 32), 0, testTicketLifetime, nil,
		TicketBinding{ServerName: "example.com", ALPN: "h3"})
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	// The last bytes of the ciphertext protect the end of the plaintext, i.e.
	// the binding trailer.
	ticket[len(ticket)-1] ^= 0x01
	if _, _, _, _, err := DecryptSessionTicketWithData([][]byte{tek}, ticket); !errors.Is(err, errTicketUndecryptable) {
		t.Fatalf("tampered ticket: err = %v, want errTicketUndecryptable", err)
	}
}

// TestSessionTicket_RejectsUnboundLayout: tickets of the previous layout
// (v0x04: validity but no binding) fail at the version byte. They must never
// be parsed as v0x05 — without a binding there is nothing to compare the
// resuming ClientHello against.
func TestSessionTicket_RejectsUnboundLayout(t *testing.T) {
	tek := bytes.Repeat([]byte{0x93}, SessionTicketKeyLen)
	ticket, err := EncryptSessionTicket(tek, bytes.Repeat([]byte{0x3A}, 32), 0, testTicketLifetime)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	ticket[0] = 0x04
	_, _, _, _, err = DecryptSessionTicketWithData([][]byte{tek}, ticket)
	if !errors.Is(err, errTicketVersion) {
		t.Fatalf("v0x04 ticket: err = %v, want errTicketVersion", err)
	}
}

// TestParseTicketBinding_Malformed: every truncation and any trailing byte of
// the binding trailer is rejected rather than half-parsed.
func TestParseTicketBinding_Malformed(t *testing.T) {
	valid, err := marshalTicketBinding(TicketBinding{ServerName: "a.example", ALPN: "h3"})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for n := range valid {
		if _, err := parseTicketBinding(valid[:n]); !errors.Is(err, errTicketBinding) {
			t.Errorf("binding truncated to %d bytes: err = %v, want errTicketBinding", n, err)
		}
	}
	if _, err := parseTicketBinding(append(append([]byte(nil), valid...), 0)); !errors.Is(err, errTicketBinding) {
		t.Errorf("binding with a trailing byte: err = %v, want errTicketBinding", err)
	}
	// A length that overruns its field.
	overrun := append([]byte(nil), valid...)
	overrun[1] = 0xFF
	if _, err := parseTicketBinding(overrun); !errors.Is(err, errTicketBinding) {
		t.Errorf("binding with an overrunning length: err = %v, want errTicketBinding", err)
	}
}

func TestMarshalTicketBinding_RejectsOversized(t *testing.T) {
	huge := string(bytes.Repeat([]byte{'x'}, 0x10000))
	if _, err := marshalTicketBinding(TicketBinding{ServerName: huge}); !errors.Is(err, errTicketBinding) {
		t.Errorf("oversized server_name: err = %v, want errTicketBinding", err)
	}
	if _, err := marshalTicketBinding(TicketBinding{ALPN: huge}); !errors.Is(err, errTicketBinding) {
		t.Errorf("oversized alpn: err = %v, want errTicketBinding", err)
	}
}
