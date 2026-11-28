package tls13gm

// HandshakeSecrets.ClientEarlyTrafficSecret: the raw 0-RTT traffic secret, for
// a consumer (a TLS record layer) that derives its early-data keys itself.

import (
	"bytes"
	"testing"

	"github.com/iuboy/pollux-go/sm3"
	"github.com/iuboy/pollux-go/smx509"
)

func newEarlyDataClient(t *testing.T, earlyData bool) (*ClientHandshaker, []byte) {
	t.Helper()
	psk := bytes.Repeat([]byte{0x7E}, sm3.Size)
	c, err := NewClientHandshakerWithConfig(ClientConfig{
		DCID:                          []byte{0xE1, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8},
		ServerName:                    "localhost",
		Roots:                         smx509.NewCertPool(),
		NextProtos:                    []string{"h3"},
		ResumptionPSK:                 psk,
		ResumptionIdentity:            []byte("identity"),
		ResumptionObfuscatedTicketAge: 1,
		EarlyData:                     earlyData,
	})
	if err != nil {
		t.Fatalf("NewClientHandshakerWithConfig: %v", err)
	}
	return c, psk
}

// TestHandshakeSecrets_ClientEarlyTrafficSecret: with early data offered, the
// client exposes client_early_traffic_secret next to the 0-RTT packet keys; it
// is the secret those keys were derived from, and DiscardEarlyKeys zeroes it.
func TestHandshakeSecrets_ClientEarlyTrafficSecret(t *testing.T) {
	client, psk := newEarlyDataClient(t, true)
	ch, err := client.ClientHello()
	if err != nil {
		t.Fatalf("ClientHello: %v", err)
	}

	// Secrets() hands out the bundle, so the record layer gets the slice the
	// handshaker itself holds — which is what lets DiscardEarlyKeys reach it.
	got := client.Secrets().ClientEarlyTrafficSecret
	if len(got) != sm3.Size {
		t.Fatalf("ClientEarlyTrafficSecret has %d bytes, want %d", len(got), sm3.Size)
	}

	// Independent computation of RFC 8446 §7.1:
	// client_early_traffic_secret = Derive-Secret(Early Secret, "c e traffic",
	// Hash(ClientHello)).
	earlySecret, err := deriveEarlySecret(psk)
	if err != nil {
		t.Fatal(err)
	}
	chHash := sm3.Sum(ch)
	want, err := deriveSecret(earlySecret, "c e traffic", chHash[:])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("ClientEarlyTrafficSecret = %x, want the RFC 8446 §7.1 derivation %x", got, want)
	}

	// The 0-RTT packet keys are the keys of that secret.
	keys, err := DeriveQUICPacketKeys(got)
	if err != nil {
		t.Fatal(err)
	}
	early := client.Secrets().ClientEarlyKeys
	if early == nil {
		t.Fatal("ClientEarlyKeys not set although early data is offered")
	}
	for name, pair := range map[string][2][]byte{
		"AEADKey":   {keys.AEADKey, early.AEADKey},
		"AEADIV":    {keys.AEADIV, early.AEADIV},
		"HeaderKey": {keys.HeaderKey, early.HeaderKey},
	} {
		if !bytes.Equal(pair[0], pair[1]) {
			t.Errorf("ClientEarlyKeys.%s is not derived from ClientEarlyTrafficSecret", name)
		}
	}

	// Discarding the early keys takes the secret with it — including the
	// caller's view of it.
	client.DiscardEarlyKeys()
	if client.Secrets().ClientEarlyTrafficSecret != nil || client.Secrets().ClientEarlyKeys != nil {
		t.Fatal("DiscardEarlyKeys left the 0-RTT level behind")
	}
	for i, b := range got {
		if b != 0 {
			t.Fatalf("byte %d of the early traffic secret survived DiscardEarlyKeys", i)
		}
	}
}

// Without early data on offer there is no early-data phase, and so no early
// traffic secret to expose.
func TestHandshakeSecrets_NoEarlyTrafficSecretWithoutEarlyData(t *testing.T) {
	client, _ := newEarlyDataClient(t, false)
	if _, err := client.ClientHello(); err != nil {
		t.Fatalf("ClientHello: %v", err)
	}
	s := client.Secrets()
	if s.ClientEarlyTrafficSecret != nil || s.ClientEarlyKeys != nil {
		t.Fatal("early-data material exposed although early data was not offered")
	}
}
