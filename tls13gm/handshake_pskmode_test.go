package tls13gm

// Resumption PSK label selection (ResumptionPSKMode): the default keeps the
// Tongsuo-compatible label, the RFC 8446 label is opt-in, and the two ends of
// a resumption must agree.

import (
	"bytes"
	"strings"
	"testing"

	"github.com/iuboy/pollux-go/sm3"
	"github.com/iuboy/pollux-go/smx509"
)

// TestDeriveResumptionPSK_Modes anchors both labels against an independent
// HKDF-Expand-Label computation.
func TestDeriveResumptionPSK_Modes(t *testing.T) {
	rms := bytes.Repeat([]byte{0x5D}, sm3.Size)
	nonce := []byte("ticket-nonce")

	def, err := deriveResumptionPSK(rms, nonce)
	if err != nil {
		t.Fatal(err)
	}
	rfc, err := deriveResumptionPSKWithMode(rms, nonce, ResumptionPSKRFC8446)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(def, rfc) {
		t.Fatal("the default and RFC 8446 labels derived the same PSK")
	}
	for name, c := range map[string]struct{ got, want []byte }{
		"default (Tongsuo)": {def, mustExpandLabel(t, rms, "resumption", nonce)},
		"RFC 8446":          {rfc, mustExpandLabel(t, rms, "res psk", nonce)},
	} {
		if !bytes.Equal(c.got, c.want) {
			t.Errorf("%s: PSK = %x, want the independent derivation %x", name, c.got, c.want)
		}
	}
	// The zero value IS the default, and an unknown mode falls back to it
	// instead of failing the handshake at derivation time.
	if got, _ := deriveResumptionPSKWithMode(rms, nonce, ResumptionPSKTongsuo); !bytes.Equal(got, def) {
		t.Error("ResumptionPSKTongsuo (the zero value) does not reproduce the default derivation")
	}
	if got, _ := deriveResumptionPSKWithMode(rms, nonce, ResumptionPSKMode(99)); !bytes.Equal(got, def) {
		t.Error("an unknown mode does not fall back to the default derivation")
	}
}

func mustExpandLabel(t *testing.T, secret []byte, label string, context []byte) []byte {
	t.Helper()
	out, err := hkdfExpandLabel(secret, label, context, sm3.Size)
	if err != nil {
		t.Fatalf("hkdfExpandLabel(%q): %v", label, err)
	}
	return out
}

// issueTicket runs a full handshake with the given modes and returns the
// ticket the client obtained, as (identity, psk, ticket_age_add).
func issueTicket(t *testing.T, clientMode, serverMode ResumptionPSKMode) (identity, psk []byte, ageAdd uint32) {
	t.Helper()
	dcid := []byte{0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98}
	cert, serverKey := generateTestSM2Cert(t)
	roots := smx509.NewCertPool()
	roots.AddCert(cert)
	tek := bytes.Repeat([]byte{0x6A}, SessionTicketKeyLen)

	client, err := NewClientHandshakerWithConfig(ClientConfig{
		DCID: dcid, ServerName: "localhost", Roots: roots, NextProtos: []string{"h3"},
		ResumptionPSKMode: clientMode,
	})
	if err != nil {
		t.Fatalf("NewClientHandshakerWithConfig: %v", err)
	}
	server, err := NewServerHandshakerWithConfig(ServerConfig{
		DCID: dcid, Certificate: cert, PrivateKey: serverKey, NextProtos: []string{"h3"},
		SessionTicketKeys: func() [][]byte { return [][]byte{tek} },
		ResumptionPSKMode: serverMode,
	})
	if err != nil {
		t.Fatalf("NewServerHandshakerWithConfig: %v", err)
	}
	ch, err := client.ClientHello()
	if err != nil {
		t.Fatalf("ClientHello: %v", err)
	}
	if err := server.HandleClientHello(ch); err != nil {
		t.Fatalf("HandleClientHello: %v", err)
	}
	sh, ee, certMsg, cv, fin, err := server.ServerFlight()
	if err != nil {
		t.Fatalf("ServerFlight: %v", err)
	}
	if err := client.HandleServerFlight(sh, ee, certMsg, cv, fin); err != nil {
		t.Fatalf("HandleServerFlight: %v", err)
	}
	cf, err := client.ClientFinished()
	if err != nil {
		t.Fatalf("ClientFinished: %v", err)
	}
	if err := server.HandleClientFinished(cf); err != nil {
		t.Fatalf("HandleClientFinished: %v", err)
	}
	nst, err := server.NewSessionTicket(testTicketLifetime)
	if err != nil {
		t.Fatalf("NewSessionTicket: %v", err)
	}
	identity, psk, ageAdd, err = client.HandleNewSessionTicket(nst[4:])
	if err != nil {
		t.Fatalf("HandleNewSessionTicket: %v", err)
	}
	return identity, psk, ageAdd
}

// offerPSK presents a ticket, with the PSK the client derived locally, to a
// fresh server and reports whether the server selected the PSK, along with
// any error. The resuming server's own mode plays no part: it recovers the
// PSK from the ticket instead of deriving it.
func offerPSK(t *testing.T, identity, psk []byte, ageAdd uint32) (selected bool, err error) {
	t.Helper()
	dcid := []byte{0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8}
	cert, serverKey := generateTestSM2Cert(t)
	tek := bytes.Repeat([]byte{0x6A}, SessionTicketKeyLen)

	client, err := NewClientHandshakerWithConfig(ClientConfig{
		DCID: dcid, ServerName: "localhost", Roots: smx509.NewCertPool(), NextProtos: []string{"h3"},
		ResumptionPSK: psk, ResumptionIdentity: identity, ResumptionObfuscatedTicketAge: ageAdd,
	})
	if err != nil {
		t.Fatalf("NewClientHandshakerWithConfig: %v", err)
	}
	server, err := NewServerHandshakerWithConfig(ServerConfig{
		DCID: dcid, Certificate: cert, PrivateKey: serverKey, NextProtos: []string{"h3"},
		SessionTicketKeys: func() [][]byte { return [][]byte{tek} },
	})
	if err != nil {
		t.Fatalf("NewServerHandshakerWithConfig: %v", err)
	}
	ch, err := client.ClientHello()
	if err != nil {
		t.Fatalf("ClientHello: %v", err)
	}
	if err := server.HandleClientHello(ch); err != nil {
		return false, err
	}
	return server.resumptionSelectedPSK != nil, nil
}

func TestResumptionPSKMode_Agreement(t *testing.T) {
	for _, mode := range []ResumptionPSKMode{ResumptionPSKTongsuo, ResumptionPSKRFC8446} {
		identity, psk, ageAdd := issueTicket(t, mode, mode)
		if selected, err := offerPSK(t, identity, psk, ageAdd); err != nil || !selected {
			t.Errorf("mode %d on both ends: PSK selected = %t, err = %v; want a resumed handshake", mode, selected, err)
		}
	}
}

func TestResumptionPSKMode_MismatchIsABinderFailure(t *testing.T) {
	// The client re-derives the PSK from the ticket nonce with its own label
	// while the issuing server derived the one inside the ticket with its: a
	// different label yields a different PSK, so the binder cannot match. The
	// server has no way to tell this from a forged ticket.
	for name, c := range map[string]struct{ client, server ResumptionPSKMode }{
		"RFC 8446 client, Tongsuo server": {ResumptionPSKRFC8446, ResumptionPSKTongsuo},
		"Tongsuo client, RFC 8446 server": {ResumptionPSKTongsuo, ResumptionPSKRFC8446},
	} {
		identity, psk, ageAdd := issueTicket(t, c.client, c.server)
		selected, err := offerPSK(t, identity, psk, ageAdd)
		if err == nil || !strings.Contains(err.Error(), "binder") || selected {
			t.Errorf("%s: PSK selected = %t, err = %v; want a binder failure", name, selected, err)
		}
	}
}
