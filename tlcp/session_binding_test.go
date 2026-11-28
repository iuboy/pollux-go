package tlcp

// 2026-11 补审（T40）：恢复的会话保持它被创建时的应用协议，且要求客户端证书
// 的配置只恢复带客户端身份的会话。

import (
	crand "crypto/rand"
	"net"
	"testing"
	"time"
)

// resumePair runs a server offering serverProtos over TCP with a session
// cache it shares with its clients, and returns a dialer.
func resumePair(t *testing.T, serverProtos []string) func(protos []string) *Conn {
	t.Helper()
	serverConfig, clientConfig := testConfig(t, []uint16{SuiteECC_SM2_SM4_GCM_SM3})
	serverConfig.NextProtos = serverProtos
	sharedCache := NewLRUSessionCache(8)
	serverConfig.SessionCache = sharedCache
	clientConfig.SessionCache = sharedCache

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			rawConn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				rawConn.SetDeadline(time.Now().Add(10 * time.Second))
				_ = Server(rawConn, serverConfig).Handshake()
			}()
		}
	}()
	return func(protos []string) *Conn {
		cfg := *clientConfig
		cfg.NextProtos = protos
		rawConn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { rawConn.Close() })
		rawConn.SetDeadline(time.Now().Add(10 * time.Second))
		return Client(rawConn, &cfg)
	}
}

// TestResume_KeepsSessionProtocol：两次连接协商同一协议时恢复；服务端的协议
// 列表变了、会选出另一个协议时不再恢复，改走全握手。
func TestResume_KeepsSessionProtocol(t *testing.T) {
	dial := resumePair(t, []string{"gm/1.0"})

	c1 := dial([]string{"gm/1.0"})
	if err := c1.Handshake(); err != nil {
		t.Fatal(err)
	}
	if c1.ConnectionState().DidResume || c1.NegotiatedProtocol() != "gm/1.0" {
		t.Fatalf("first connection: resumed=%v proto=%q", c1.ConnectionState().DidResume, c1.NegotiatedProtocol())
	}
	c1.Close()

	c2 := dial([]string{"gm/1.0"})
	if err := c2.Handshake(); err != nil {
		t.Fatal(err)
	}
	if !c2.ConnectionState().DidResume || c2.NegotiatedProtocol() != "gm/1.0" {
		t.Fatalf("second connection: resumed=%v proto=%q, want a resume with gm/1.0", c2.ConnectionState().DidResume, c2.NegotiatedProtocol())
	}
	c2.Close()
}

// TestResume_ServerDoesNotResumeUnderAnotherProtocol：服务端只在该
// ClientHello 上的 ALPN 选择与会话创建时一致时恢复，否则走全握手。
func TestResume_ServerDoesNotResumeUnderAnotherProtocol(t *testing.T) {
	x := make([]byte, 32)
	if _, err := crand.Read(x); err != nil {
		t.Fatal(err)
	}
	cache := NewLRUSessionCache(8)
	cache.Put(serverSessionKey(x), &SessionState{
		sessionID: x, version: tlcpVersionTLCP, cipherSuite: SuiteECC_SM2_SM4_GCM_SM3,
		masterSecret: make([]byte, 48), alpnProtocol: "gm/1.0", createdAt: time.Now(),
	})
	suite := tlcpLookupCipherSuite(SuiteECC_SM2_SM4_GCM_SM3)
	ch := &tlcpClientHelloMsg{version: tlcpVersionTLCP, sessionID: x, cipherSuites: []uint16{SuiteECC_SM2_SM4_GCM_SM3}}
	serverConn := newTLCPConn(nil, &tlcpEngineConfig{sessionCache: cache}, false)
	serverConn.vers = tlcpVersionTLCP
	if got := serverConn.lookupResumedSession(ch, suite, "gm/2.0"); got != nil {
		t.Fatal("the session was resumed under a protocol other than the one it was created with")
	}
	if got := serverConn.lookupResumedSession(ch, suite, "gm/1.0"); got == nil {
		t.Fatal("the session was not resumed under its own protocol")
	}
}

// TestResume_ClientRefusesAnotherProtocol：服务端回显了会话 ID 却报了另一个
// 协议时，客户端识别为违规并中止。
func TestResume_ClientRefusesAnotherProtocol(t *testing.T) {
	id := []byte("0123456789abcdef0123456789abcdef")
	c := &tlcpConn{session: &SessionState{sessionID: id, alpnProtocol: "gm/1.0"}}

	if !c.resumedSessionProtocolMismatch(&tlcpServerHelloMsg{sessionID: id, alpnProtocol: "gm/2.0"}) {
		t.Fatal("a resumed session under another protocol went unnoticed")
	}
	if c.resumedSessionProtocolMismatch(&tlcpServerHelloMsg{sessionID: id, alpnProtocol: "gm/1.0"}) {
		t.Fatal("a resumed session under its own protocol was reported as a mismatch")
	}
	// Not a resume at all: the server did not echo the session id.
	if c.resumedSessionProtocolMismatch(&tlcpServerHelloMsg{sessionID: []byte("another-session"), alpnProtocol: "gm/2.0"}) {
		t.Fatal("a ServerHello that echoed no session of ours was reported as a resumed session")
	}
	c.session = nil
	if c.resumedSessionProtocolMismatch(&tlcpServerHelloMsg{sessionID: id, alpnProtocol: "gm/2.0"}) {
		t.Fatal("without a cached session there is nothing to mismatch")
	}
}

// TestSessionState_CloneKeepsProtocol：LRU 缓存存取都经 clone；漏复制字段会让
// 恢复静默失效（加 alpnProtocol 时正是这样被 TestALPN_ResumeEchoesSelection
// 抓到的）。
func TestSessionState_CloneKeepsProtocol(t *testing.T) {
	s := &SessionState{sessionID: []byte("id"), version: tlcpVersionTLCP, cipherSuite: SuiteECC_SM2_SM4_GCM_SM3,
		masterSecret: []byte("ms"), alpnProtocol: "gm/1.0", peerCertificates: [][]byte{{1, 2}}, createdAt: time.Unix(1, 0)}
	got := s.clone()
	if got == s || got.alpnProtocol != "gm/1.0" || got.version != s.version || got.cipherSuite != s.cipherSuite ||
		!got.createdAt.Equal(s.createdAt) || string(got.sessionID) != "id" || string(got.masterSecret) != "ms" || len(got.peerCertificates) != 1 {
		t.Fatalf("clone lost a field: %+v", got)
	}
}

// TestResume_RequireAnyClientCertNeedsIdentity：要求客户端证书（不验链）的
// 配置只恢复带客户端身份的会话。
func TestResume_RequireAnyClientCertNeedsIdentity(t *testing.T) {
	x := make([]byte, 32)
	crand.Read(x)
	cache := NewLRUSessionCache(8)
	cache.Put(serverSessionKey(x), &SessionState{
		sessionID: x, version: tlcpVersionTLCP, cipherSuite: SuiteECC_SM2_SM4_GCM_SM3,
		masterSecret: make([]byte, 48), createdAt: time.Now(),
	})
	suite := tlcpLookupCipherSuite(SuiteECC_SM2_SM4_GCM_SM3)
	ch := &tlcpClientHelloMsg{version: tlcpVersionTLCP, sessionID: x, cipherSuites: []uint16{SuiteECC_SM2_SM4_GCM_SM3}}
	serverConn := newTLCPConn(nil, &tlcpEngineConfig{sessionCache: cache, clientAuth: RequireAnyClientCert}, false)
	serverConn.vers = tlcpVersionTLCP
	if got := serverConn.lookupResumedSession(ch, suite, ""); got != nil {
		t.Fatal("RequireAnyClientCert resumed a session that carries no client identity")
	}
}
