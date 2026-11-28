package tls13gm

// 2026-11 补审（T40）：握手状态机的几处收口，每一条都对应一个修复前的
// 实测行为。
//
//   - 服务端 HandleClientHello 失败后是终态（此前 phase 不变，接着调
//     ServerFlight 仍然成功——binder 校验失败的连接也能走完）。
//   - 服务端回显客户端的 legacy_session_id（此前恒为空，标准客户端会以
//     "server did not echo the legacy session id" 中止）。
//   - 空 PSK：签发端拒绝，解析端拒绝，服务端拒绝据此恢复。
//   - 客户端校验 HelloRetryRequest 的内容与长度。
//   - ClientFinished 可以重复调用，返回同一条消息。
//   - HandleCertificate 校验消息类型。
//   - 过多的 pre_shared_key 身份整体拒绝。

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
	"time"

	"github.com/iuboy/pollux-go/sm3"
	"github.com/iuboy/pollux-go/smx509"
)

// stateTestTEK is the ticket key issueTicket's tickets are sealed under.
var stateTestTEK = bytes.Repeat([]byte{0x6A}, SessionTicketKeyLen)

// newStateTestServer returns a server whose ticket key matches issueTicket's.
func newStateTestServer(t *testing.T) (*ServerHandshaker, *ClientHandshaker) {
	t.Helper()
	dcid := []byte{0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8}
	cert, serverKey := generateTestSM2Cert(t)
	roots := smx509.NewCertPool()
	roots.AddCert(cert)
	identity, psk, ageAdd := issueTicket(t, ResumptionPSKTongsuo, ResumptionPSKTongsuo)
	client, err := NewClientHandshakerWithConfig(ClientConfig{
		DCID: dcid, ServerName: "localhost", Roots: roots, NextProtos: []string{"h3"},
		ResumptionPSK: psk, ResumptionIdentity: identity, ResumptionObfuscatedTicketAge: ageAdd,
	})
	if err != nil {
		t.Fatalf("NewClientHandshakerWithConfig: %v", err)
	}
	server, err := NewServerHandshakerWithConfig(ServerConfig{
		DCID: dcid, Certificate: cert, PrivateKey: serverKey, NextProtos: []string{"h3"},
		SessionTicketKeys: func() [][]byte { return [][]byte{stateTestTEK} },
	})
	if err != nil {
		t.Fatalf("NewServerHandshakerWithConfig: %v", err)
	}
	return server, client
}

// TestServerHandshake_FailedClientHelloIsTerminal：HandleClientHello 在
// ClientHello 进入 transcript 之后失败，握手器进入终态——之后既不能继续
// ServerFlight，也不能再喂一个 ClientHello。
func TestServerHandshake_FailedClientHelloIsTerminal(t *testing.T) {
	identity, _, ageAdd := issueTicket(t, ResumptionPSKTongsuo, ResumptionPSKTongsuo)

	marshal := func(t *testing.T, identities []pskIdentity, binders [][]byte) []byte {
		t.Helper()
		ext, err := marshalPreSharedKeyExtension(identities, binders)
		if err != nil {
			t.Fatal(err)
		}
		return ext
	}
	zeroBinder := make([]byte, sm3.Size)

	for name, tc := range map[string]struct {
		ext      []byte
		wantText string
	}{
		"known ticket, wrong binder": {
			ext:      marshal(t, []pskIdentity{{Identity: identity, ObfuscatedTicketAge: ageAdd}}, [][]byte{zeroBinder}),
			wantText: "binder verification failed",
		},
		"pre_shared_key is not the last extension": {
			ext:      marshal(t, []pskIdentity{{Identity: identity, ObfuscatedTicketAge: ageAdd}}, [][]byte{zeroBinder}),
			wantText: "not the last ClientHello extension",
		},
		"binder count differs from identity count": {
			ext:      marshal(t, []pskIdentity{{Identity: identity, ObfuscatedTicketAge: ageAdd}}, [][]byte{zeroBinder, zeroBinder}),
			wantText: "identities and",
		},
	} {
		t.Run(name, func(t *testing.T) {
			server, client := newStateTestServer(t)
			ch, err := client.ClientHello()
			if err != nil {
				t.Fatal(err)
			}
			last := !strings.Contains(name, "not the last")
			err = server.HandleClientHello(rewritePreSharedKey(t, ch, tc.ext, last))
			if err == nil || !strings.Contains(err.Error(), tc.wantText) {
				t.Fatalf("HandleClientHello = %v, want an error mentioning %q", err, tc.wantText)
			}
			if got := server.phase; got != serverFailed {
				t.Errorf("phase after the failed HandleClientHello = %d, want serverFailed (%d)", got, serverFailed)
			}
			if _, _, _, _, _, err := server.ServerFlight(); err == nil {
				t.Error("ServerFlight succeeded after HandleClientHello failed")
			}
			if err := server.HandleClientHello(ch); err == nil {
				t.Error("a second ClientHello was accepted after the handshake had failed")
			}
		})
	}
}

// TestServerFlight_EchoesLegacySessionID：RFC 8446 §4.1.3——客户端发了非空
// legacy_session_id 时，服务端必须原样回显；客户端没发时回显为空。
func TestServerFlight_EchoesLegacySessionID(t *testing.T) {
	for name, sid := range map[string][]byte{
		"compatibility mode (32 random bytes)": bytes.Repeat([]byte{0xAB}, 32),
		"no legacy session id":                 nil,
	} {
		t.Run(name, func(t *testing.T) {
			// A plain handshake: rewriting the session id changes the
			// ClientHello, and with it any binder computed over it.
			dcid := []byte{0x53, 0x54}
			cert, serverKey := generateTestSM2Cert(t)
			server, err := NewServerHandshakerWithConfig(ServerConfig{DCID: dcid, Certificate: cert, PrivateKey: serverKey})
			if err != nil {
				t.Fatal(err)
			}
			client, err := NewClientHandshakerWithConfig(ClientConfig{DCID: dcid, InsecureSkipVerify: true})
			if err != nil {
				t.Fatal(err)
			}
			ch, err := client.ClientHello()
			if err != nil {
				t.Fatal(err)
			}
			if len(sid) > 0 {
				_, body, _, err := ReadHandshakeMessage(ch)
				if err != nil {
					t.Fatal(err)
				}
				var msg clientHelloMsg
				if err := msg.unmarshalBody(body); err != nil {
					t.Fatal(err)
				}
				msg.LegacySessionID = sid
				if ch, err = marshalHandshakeMessage(&msg); err != nil {
					t.Fatal(err)
				}
			}
			if err := server.HandleClientHello(ch); err != nil {
				t.Fatal(err)
			}
			sh, _, _, _, _, err := server.ServerFlight()
			if err != nil {
				t.Fatal(err)
			}
			_, shBody, _, err := ReadHandshakeMessage(sh)
			if err != nil {
				t.Fatal(err)
			}
			var shMsg serverHelloMsg
			if err := shMsg.unmarshalBody(shBody); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(shMsg.LegacySessionID, sid) {
				t.Errorf("ServerHello legacy_session_id_echo = %x, want %x", shMsg.LegacySessionID, sid)
			}
		})
	}
}

// legacyEmptyPSKTicket seals a ticket the way EncryptSessionTicketWithData does
// but with an empty PSK — what an issuer that passed a nil PSK produced before
// the check existed.
func legacyEmptyPSKTicket(t *testing.T) []byte {
	t.Helper()
	plaintext := []byte{}
	var be [8]byte
	binary.BigEndian.PutUint32(be[:4], 7)
	plaintext = append(plaintext, be[:4]...) // ageAdd
	binary.BigEndian.PutUint64(be[:], uint64(time.Now().Unix()))
	plaintext = append(plaintext, be[:]...) // issuedAt
	binary.BigEndian.PutUint32(be[:4], 3600)
	plaintext = append(plaintext, be[:4]...)  // lifetime
	plaintext = append(plaintext, 0, 0, 0, 0) // appData length
	bind, err := marshalTicketBinding(TicketBinding{ServerName: "localhost", ALPN: "h3"})
	if err != nil {
		t.Fatal(err)
	}
	plaintext = append(plaintext, bind...)
	binary.BigEndian.PutUint16(be[:2], uint16(len(bind)))
	plaintext = append(plaintext, be[:2]...)

	nonce := bytes.Repeat([]byte{0x9C}, 12)
	aead, err := NewAEAD(stateTestTEK, nonce)
	if err != nil {
		t.Fatal(err)
	}
	ct, err := aead.Seal(0, plaintext, []byte{sessionTicketVersion})
	if err != nil {
		t.Fatal(err)
	}
	return append(append([]byte{sessionTicketVersion}, nonce...), ct...)
}

// TestSessionTicket_EmptyPSKRefused：空 PSK 的票据在任何一端都不被接受。
func TestSessionTicket_EmptyPSKRefused(t *testing.T) {
	if _, err := EncryptSessionTicket(stateTestTEK, nil, 1, 3600); err == nil {
		t.Error("EncryptSessionTicket accepted an empty PSK")
	}
	if _, err := EncryptSessionTicketWithData(stateTestTEK, nil, 1, 3600, nil, TicketBinding{}); err == nil {
		t.Error("EncryptSessionTicketWithData accepted an empty PSK")
	}

	ticket := legacyEmptyPSKTicket(t)
	if _, _, _, _, err := DecryptSessionTicketWithData([][]byte{stateTestTEK}, ticket); err == nil {
		t.Fatal("a ticket carrying an empty PSK was decrypted and returned")
	} else if !strings.Contains(err.Error(), "failed to decrypt") {
		t.Fatalf("an empty-PSK ticket should be declined like an undecryptable one, got: %v", err)
	}

	// The server: a ClientHello resuming with that ticket, binder computed over
	// the empty PSK (public data — anyone holding the ticket can compute it).
	server, client := newStateTestServer(t)
	ch, err := client.ClientHello()
	if err != nil {
		t.Fatal(err)
	}
	identities := []pskIdentity{{Identity: ticket, ObfuscatedTicketAge: 7}}
	transcript, err := pskBinderTranscript(mustClientHelloMsg(t, ch), identities)
	if err != nil {
		t.Fatal(err)
	}
	binder, err := computeResumptionBinder(nil, transcript)
	if err != nil {
		t.Fatal(err)
	}
	ext, err := marshalPreSharedKeyExtension(identities, [][]byte{binder})
	if err != nil {
		t.Fatal(err)
	}
	if err := server.HandleClientHello(rewritePreSharedKey(t, ch, ext, true)); err != nil {
		t.Fatalf("HandleClientHello: %v (the offer should be declined, not rejected)", err)
	}
	if server.resumptionSelectedPSK != nil {
		t.Fatal("a PSK was selected from a ticket that carries no PSK")
	}
	if server.Secrets().ClientEarlyKeys != nil {
		t.Fatal("0-RTT keys were derived from a ticket that carries no PSK")
	}
}

func mustClientHelloMsg(t *testing.T, ch []byte) *clientHelloMsg {
	t.Helper()
	_, body, _, err := ReadHandshakeMessage(ch)
	if err != nil {
		t.Fatal(err)
	}
	var msg clientHelloMsg
	if err := msg.unmarshalBody(body); err != nil {
		t.Fatal(err)
	}
	return &msg
}

// buildTestHRRWith returns a HelloRetryRequest carrying the given extensions
// and no cookie.
func buildTestHRRWith(t *testing.T, exts ...extension) []byte {
	t.Helper()
	hrr := &serverHelloMsg{
		LegacyVersion: uint16(versionTLS13),
		Random:        helloRetryRequestRandom,
		CipherSuite:   TLS_SM4_GCM_SM3,
		Extensions: append([]extension{
			{Type: extensionTypeSupportedVersions, Data: []byte{0x03, 0x03}},
		}, exts...),
	}
	out, err := marshalHandshakeMessage(hrr)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestHandleHelloRetryRequest_ValidatesContent：RFC 8446 §4.1.4。HRR 的
// key_share 必须是客户端提供过的组；既无 key_share 又无 cookie 的 HRR 什么
// 都没要求；消息之后的尾随字节不是消息的一部分。
func TestHandleHelloRetryRequest_ValidatesContent(t *testing.T) {
	curveSM2Share := []byte{byte(curveSM2 >> 8), byte(curveSM2)}
	x25519 := []byte{0x00, 0x1d}

	for name, tc := range map[string]struct {
		hrr  []byte
		want bool // accepted
	}{
		"cookie":                   {hrr: buildTestHRR(t, []byte("cookie")), want: true},
		"key_share curveSM2":       {hrr: buildTestHRRWith(t, extension{Type: extensionTypeKeyShare, Data: curveSM2Share}), want: true},
		"key_share x25519":         {hrr: buildTestHRRWith(t, extension{Type: extensionTypeKeyShare, Data: x25519}), want: false},
		"neither share nor cookie": {hrr: buildTestHRRWith(t), want: false},
		"trailing bytes": {
			hrr:  append(append([]byte{}, buildTestHRR(t, []byte("cookie"))...), 0xDE, 0xAD, 0xBE, 0xEF),
			want: false,
		},
	} {
		t.Run(name, func(t *testing.T) {
			client, err := NewClientHandshakerWithConfig(ClientConfig{DCID: []byte{0x51, 0x52}, InsecureSkipVerify: true})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := client.ClientHello(); err != nil {
				t.Fatal(err)
			}
			ch2, err := client.HandleHelloRetryRequest(tc.hrr)
			if (err == nil) != tc.want {
				t.Fatalf("HandleHelloRetryRequest err = %v, want accepted=%v", err, tc.want)
			}
			if tc.want && len(ch2) == 0 {
				t.Fatal("no ClientHello2 returned")
			}
		})
	}
}

// TestClientFinished_IsIdempotent：一次握手只有一条 Finished。重复调用返回
// 同一条消息，transcript 不再变化——重算会对着已经含有第一条 Finished 的
// transcript 再算一遍，算出另一条消息，恢复主密钥也就此与服务端对不上。
func TestClientFinished_IsIdempotent(t *testing.T) {
	dcid := []byte{0x61, 0x62}
	cert, serverKey := generateTestSM2Cert(t)
	server, err := NewServerHandshakerWithConfig(ServerConfig{DCID: dcid, Certificate: cert, PrivateKey: serverKey})
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewClientHandshakerWithConfig(ClientConfig{DCID: dcid, InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	ch, err := client.ClientHello()
	if err != nil {
		t.Fatal(err)
	}
	if err := server.HandleClientHello(ch); err != nil {
		t.Fatal(err)
	}
	sh, ee, certMsg, cv, fin, err := server.ServerFlight()
	if err != nil {
		t.Fatal(err)
	}
	if err := client.HandleServerFlight(sh, ee, certMsg, cv, fin); err != nil {
		t.Fatal(err)
	}

	first, err := client.ClientFinished()
	if err != nil {
		t.Fatal(err)
	}
	after := client.TranscriptBytes()
	second, err := client.ClientFinished()
	if err != nil {
		t.Fatalf("second ClientFinished: %v", err)
	}
	if !bytes.Equal(first, second) {
		t.Errorf("a repeated ClientFinished returned a different Finished message")
	}
	if !bytes.Equal(client.TranscriptBytes(), after) {
		t.Error("the repeated ClientFinished changed the transcript")
	}
	// The returned bytes are the caller's: writing to them must not touch the
	// message a later call returns.
	second[0] ^= 0xFF
	third, _ := client.ClientFinished()
	if !bytes.Equal(first, third) {
		t.Error("altering a returned Finished changed the message itself")
	}
	// And the handshake still completes on the server with the first message.
	if err := server.HandleClientFinished(first); err != nil {
		t.Fatalf("HandleClientFinished: %v", err)
	}
}

// TestHandleCertificate_RejectsWrongType：分步处理器只接受自己那一种消息。
func TestHandleCertificate_RejectsWrongType(t *testing.T) {
	dcid := []byte{0x71, 0x72}
	cert, serverKey := generateTestSM2Cert(t)
	server, err := NewServerHandshakerWithConfig(ServerConfig{DCID: dcid, Certificate: cert, PrivateKey: serverKey})
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewClientHandshakerWithConfig(ClientConfig{DCID: dcid, InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	ch, err := client.ClientHello()
	if err != nil {
		t.Fatal(err)
	}
	if err := server.HandleClientHello(ch); err != nil {
		t.Fatal(err)
	}
	sh, ee, certMsg, cv, fin, err := server.ServerFlight()
	if err != nil {
		t.Fatal(err)
	}
	if err := client.HandleServerFlight(sh, ee, certMsg, cv, fin); err != nil {
		t.Fatalf("the genuine flight must verify: %v", err)
	}

	// Replay the same flight, but with the Certificate message typed 0x63.
	client2, err := NewClientHandshakerWithConfig(ClientConfig{DCID: dcid, InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	ch2, err := client2.ClientHello()
	if err != nil {
		t.Fatal(err)
	}
	server2, err := NewServerHandshakerWithConfig(ServerConfig{DCID: dcid, Certificate: cert, PrivateKey: serverKey})
	if err != nil {
		t.Fatal(err)
	}
	if err := server2.HandleClientHello(ch2); err != nil {
		t.Fatal(err)
	}
	sh2, ee2, certMsg2, _, _, err := server2.ServerFlight()
	if err != nil {
		t.Fatal(err)
	}
	if err := client2.HandleServerHello(sh2); err != nil {
		t.Fatal(err)
	}
	if err := client2.HandleEncryptedExtensions(ee2); err != nil {
		t.Fatal(err)
	}
	mistyped := append([]byte{}, certMsg2...)
	mistyped[0] = 0x63
	if err := client2.HandleCertificate(mistyped); err == nil {
		t.Fatal("HandleCertificate accepted a message typed 0x63")
	}
	// With the genuine message the same step passes.
	if err := client2.HandleCertificate(certMsg2); err != nil {
		t.Fatalf("HandleCertificate rejected the genuine Certificate: %v", err)
	}
}

// TestServerHandshake_PSKIdentityCap：超过上限的身份列表整体拒绝（退回
// 完整握手），上限之内的照常处理。
func TestServerHandshake_PSKIdentityCap(t *testing.T) {
	identity, psk, ageAdd := issueTicket(t, ResumptionPSKTongsuo, ResumptionPSKTongsuo)

	run := func(t *testing.T, extra int) *ServerHandshaker {
		t.Helper()
		server, client := newStateTestServer(t)
		ch, err := client.ClientHello()
		if err != nil {
			t.Fatal(err)
		}
		identities := []pskIdentity{{Identity: []byte("unknown"), ObfuscatedTicketAge: ageAdd}}
		for range extra {
			identities = append(identities, pskIdentity{Identity: []byte("unknown"), ObfuscatedTicketAge: ageAdd})
		}
		binders := make([][]byte, len(identities))
		for i := range binders {
			binders[i] = make([]byte, sm3.Size)
		}
		// The known ticket goes last: within the cap it is reached and
		// selected; past the cap the whole offer is declined first.
		identities[len(identities)-1].Identity = identity
		transcript, err := pskBinderTranscript(mustClientHelloMsg(t, ch), identities)
		if err != nil {
			t.Fatal(err)
		}
		binder, err := computeResumptionBinder(psk, transcript)
		if err != nil {
			t.Fatal(err)
		}
		binders[len(binders)-1] = binder
		ext, err := marshalPreSharedKeyExtension(identities, binders)
		if err != nil {
			t.Fatal(err)
		}
		if err := server.HandleClientHello(rewritePreSharedKey(t, ch, ext, true)); err != nil {
			t.Fatalf("HandleClientHello with %d identities: %v", len(identities), err)
		}
		return server
	}

	if s := run(t, maxPSKIdentities-1); s.resumptionSelectedPSK == nil {
		t.Errorf("an offer of %d identities (within the cap) was not worked through", maxPSKIdentities)
	}
	if s := run(t, maxPSKIdentities); s.resumptionSelectedPSK != nil {
		t.Errorf("an offer of %d identities (over the cap) was worked through", maxPSKIdentities+1)
	}
}
