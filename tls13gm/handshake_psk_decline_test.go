package tls13gm

// The server's side of a pre_shared_key offer it cannot use: decline and go
// on with a full handshake, or reject the ClientHello when it is malformed.

import (
	"bytes"
	"testing"

	"github.com/iuboy/pollux-go/sm3"
	"github.com/iuboy/pollux-go/smx509"
)

// rewritePreSharedKey re-encodes a ClientHello with its pre_shared_key
// extension replaced by ext. With last=false the extension is moved to the
// front, i.e. it is no longer the last one.
func rewritePreSharedKey(t *testing.T, ch []byte, ext []byte, last bool) []byte {
	t.Helper()
	_, body, _, err := ReadHandshakeMessage(ch)
	if err != nil {
		t.Fatalf("read ClientHello: %v", err)
	}
	var msg clientHelloMsg
	if err := msg.unmarshalBody(body); err != nil {
		t.Fatalf("unmarshal ClientHello: %v", err)
	}
	var rest []extension
	for _, e := range msg.Extensions {
		if e.Type != extensionTypePreSharedKey {
			rest = append(rest, e)
		}
	}
	psk := extension{Type: extensionTypePreSharedKey, Data: ext}
	if last {
		msg.Extensions = append(rest, psk)
	} else {
		msg.Extensions = append([]extension{psk}, rest...)
	}
	out, err := marshalHandshakeMessage(&msg)
	if err != nil {
		t.Fatalf("marshal ClientHello: %v", err)
	}
	return out
}

// serverHelloSelectedPSK reports whether the ServerHello carries the
// pre_shared_key extension, i.e. whether the server selected a PSK.
func serverHelloSelectedPSK(t *testing.T, sh []byte) bool {
	t.Helper()
	_, body, _, err := ReadHandshakeMessage(sh)
	if err != nil {
		t.Fatalf("read ServerHello: %v", err)
	}
	var msg serverHelloMsg
	if err := msg.unmarshalBody(body); err != nil {
		t.Fatalf("unmarshal ServerHello: %v", err)
	}
	return findExtension(msg.Extensions, extensionTypePreSharedKey) != nil
}

// TestServerHandshake_UnusablePSKOffer: an offer the server cannot use is
// declined — the handshake goes on without the PSK — and only a malformed
// ClientHello is rejected.
func TestServerHandshake_UnusablePSKOffer(t *testing.T) {
	dcid := []byte{0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8}
	identity, psk, ageAdd := issueTicket(t, ResumptionPSKTongsuo, ResumptionPSKTongsuo)
	cert, serverKey := generateTestSM2Cert(t)
	roots := smx509.NewCertPool()
	roots.AddCert(cert)

	// resuming offers the ticket from a fresh ClientHello.
	resuming := func(t *testing.T) *ClientHandshaker {
		t.Helper()
		c, err := NewClientHandshakerWithConfig(ClientConfig{
			DCID: dcid, ServerName: "localhost", Roots: roots, NextProtos: []string{"h3"},
			ResumptionPSK: psk, ResumptionIdentity: identity, ResumptionObfuscatedTicketAge: ageAdd,
		})
		if err != nil {
			t.Fatalf("NewClientHandshakerWithConfig: %v", err)
		}
		return c
	}
	newServer := func(t *testing.T, withKeys bool) *ServerHandshaker {
		t.Helper()
		cfg := ServerConfig{
			DCID: dcid, Certificate: cert, PrivateKey: serverKey, NextProtos: []string{"h3"},
		}
		if withKeys {
			tek := bytes.Repeat([]byte{0x6A}, SessionTicketKeyLen)
			cfg.SessionTicketKeys = func() [][]byte { return [][]byte{tek} }
		}
		s, err := NewServerHandshakerWithConfig(cfg)
		if err != nil {
			t.Fatalf("NewServerHandshakerWithConfig: %v", err)
		}
		return s
	}
	clientHello := func(t *testing.T) []byte {
		t.Helper()
		ch, err := resuming(t).ClientHello()
		if err != nil {
			t.Fatalf("ClientHello: %v", err)
		}
		return ch
	}
	binder := make([]byte, sm3.Size)
	offer := func(t *testing.T, identities []pskIdentity, binders [][]byte) []byte {
		t.Helper()
		ext, err := marshalPreSharedKeyExtension(identities, binders)
		if err != nil {
			t.Fatalf("marshal pre_shared_key: %v", err)
		}
		return ext
	}

	t.Run("no ticket keys", func(t *testing.T) {
		server := newServer(t, false)
		client := resuming(t)
		ch, err := client.ClientHello()
		if err != nil {
			t.Fatalf("ClientHello: %v", err)
		}
		if err := server.HandleClientHello(ch); err != nil {
			t.Fatalf("HandleClientHello with a PSK offered and no ticket keys: %v; want the offer declined", err)
		}
		if server.resumptionSelectedPSK != nil {
			t.Fatal("a PSK was selected although the server has no ticket keys")
		}
		// The handshake completes, as a full one.
		sh, ee, certMsg, cv, fin, err := server.ServerFlight()
		if err != nil {
			t.Fatalf("ServerFlight: %v", err)
		}
		if serverHelloSelectedPSK(t, sh) {
			t.Fatal("ServerHello selected a PSK that was declined")
		}
		if err := client.HandleServerFlight(sh, ee, certMsg, cv, fin); err != nil {
			t.Fatalf("HandleServerFlight after the decline: %v", err)
		}
		cf, err := client.ClientFinished()
		if err != nil {
			t.Fatalf("ClientFinished: %v", err)
		}
		if err := server.HandleClientFinished(cf); err != nil {
			t.Fatalf("HandleClientFinished: %v", err)
		}
	})

	t.Run("several identities, second one usable", func(t *testing.T) {
		// RFC 8446 §4.2.11 selection loop: identities are tried in turn; the
		// first decryptable identity with a valid binder is selected, and the
		// ServerHello echoes ITS index — not 0.
		server := newServer(t, true)
		identities := []pskIdentity{
			{Identity: []byte("rotated-away ticket"), ObfuscatedTicketAge: ageAdd},
			{Identity: identity, ObfuscatedTicketAge: ageAdd},
		}
		// Binders must be computed over the truncated transcript of the FINAL
		// two-identity ClientHello. Placeholder binders have the same size as
		// real ones, so the truncation point is stable across the rewrite.
		placeholders := make([][]byte, len(identities))
		for i := range placeholders {
			placeholders[i] = make([]byte, sm3.Size)
		}
		ch := clientHello(t)
		ch2 := rewritePreSharedKey(t, ch, offer(t, identities, placeholders), true)
		var msg clientHelloMsg
		if _, body, _, err := ReadHandshakeMessage(ch2); err != nil {
			t.Fatalf("read two-identity ClientHello: %v", err)
		} else if err := msg.unmarshalBody(body); err != nil {
			t.Fatalf("unmarshal two-identity ClientHello: %v", err)
		}
		transcript, err := pskBinderTranscript(&msg, identities)
		if err != nil {
			t.Fatalf("binder transcript: %v", err)
		}
		binder1, err := computeResumptionBinder(psk, transcript)
		if err != nil {
			t.Fatalf("compute binder: %v", err)
		}
		ext := offer(t, identities, [][]byte{make([]byte, sm3.Size), binder1})
		if err := server.HandleClientHello(rewritePreSharedKey(t, ch, ext, true)); err != nil {
			t.Fatalf("HandleClientHello with the second identity resumable: %v", err)
		}
		if server.resumptionSelectedPSK == nil {
			t.Fatal("no PSK selected although the second identity is resumable")
		}
		if server.resumptionSelectedIndex != 1 {
			t.Fatalf("selected index %d, want 1 (the second identity)", server.resumptionSelectedIndex)
		}
		sh, _, _, _, _, err := server.ServerFlight()
		if err != nil {
			t.Fatalf("ServerFlight: %v", err)
		}
		_, shBody, _, err := ReadHandshakeMessage(sh)
		if err != nil {
			t.Fatalf("read ServerHello: %v", err)
		}
		var shMsg serverHelloMsg
		if err := shMsg.unmarshalBody(shBody); err != nil {
			t.Fatalf("unmarshal ServerHello: %v", err)
		}
		pskExt := findExtension(shMsg.Extensions, extensionTypePreSharedKey)
		if pskExt == nil {
			t.Fatal("ServerHello carries no selected_identity although a PSK was selected")
		}
		if !bytes.Equal(pskExt, []byte{0x00, 0x01}) {
			t.Fatalf("selected_identity = %x, want 0001 (index 1)", pskExt)
		}
	})

	t.Run("several identities, none usable", func(t *testing.T) {
		server := newServer(t, true)
		ext := offer(t,
			[]pskIdentity{{Identity: []byte("unknown-1"), ObfuscatedTicketAge: ageAdd}, {Identity: []byte("unknown-2"), ObfuscatedTicketAge: ageAdd}},
			[][]byte{binder, binder},
		)
		if err := server.HandleClientHello(rewritePreSharedKey(t, clientHello(t), ext, true)); err != nil {
			t.Fatalf("HandleClientHello with two unusable identities offered: %v; want the offer declined", err)
		}
		if server.resumptionSelectedPSK != nil {
			t.Fatal("a PSK was selected although no identity decrypted")
		}
		sh, _, _, _, _, err := server.ServerFlight()
		if err != nil {
			t.Fatalf("ServerFlight: %v", err)
		}
		if serverHelloSelectedPSK(t, sh) {
			t.Fatal("ServerHello selected a PSK that was declined")
		}
	})

	t.Run("several identities, known ticket with wrong binder", func(t *testing.T) {
		// A decryptable identity whose binder does not verify is a forged or
		// corrupted offer for a KNOWN PSK — that aborts, unlike unknown
		// identities, which are ignored (RFC 8446 §4.2.11).
		server := newServer(t, true)
		ext := offer(t,
			[]pskIdentity{{Identity: identity, ObfuscatedTicketAge: ageAdd}, {Identity: []byte("second"), ObfuscatedTicketAge: ageAdd}},
			[][]byte{binder, binder},
		)
		err := server.HandleClientHello(rewritePreSharedKey(t, clientHello(t), ext, true))
		if err == nil {
			t.Fatal("HandleClientHello accepted a known ticket with a stale binder; want an abort")
		}
		if server.resumptionSelectedPSK != nil {
			t.Fatal("a PSK was selected from an offer whose binder failed")
		}
	})

	t.Run("binder count differs from identity count", func(t *testing.T) {
		server := newServer(t, true)
		ext := offer(t,
			[]pskIdentity{{Identity: identity, ObfuscatedTicketAge: ageAdd}},
			[][]byte{binder, binder},
		)
		if err := server.HandleClientHello(rewritePreSharedKey(t, clientHello(t), ext, true)); err == nil {
			t.Fatal("HandleClientHello accepted one identity with two binders; want a malformed ClientHello")
		}
	})

	t.Run("pre_shared_key is not the last extension", func(t *testing.T) {
		server := newServer(t, true)
		ch := clientHello(t)
		ext := findExtension(clientHelloExtensions(t, ch), extensionTypePreSharedKey)
		if ext == nil {
			t.Fatal("the resuming ClientHello carries no pre_shared_key extension")
		}
		if err := server.HandleClientHello(rewritePreSharedKey(t, ch, ext, false)); err == nil {
			t.Fatal("HandleClientHello accepted pre_shared_key ahead of another extension; want it rejected (RFC 8446 §4.2.11)")
		}
		if server.resumptionSelectedPSK != nil {
			t.Fatal("a PSK was selected from a rejected ClientHello")
		}
	})
}
