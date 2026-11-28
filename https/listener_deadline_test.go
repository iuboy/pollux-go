package https

// 2026-11 补审（T40）：握手不得清除调用方的期限。
//
// net/http 在读请求头之前设读期限，而混合监听上握手恰恰发生在那次读里。
// 握手成功后把期限清零，服务端配置的 ReadHeaderTimeout 对每个连接的第一个
// 请求就失效了：完成握手后什么都不发的客户端可以无限期占着连接。

import (
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"testing"
	"time"
)

// timedOut reports whether err is a network timeout, wrapped or not.
func timedOut(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// startHybridServer serves handler on a HybridListener (TLS branch only) with
// the given http.Server timeouts, and returns its address.
func startHybridServer(t *testing.T, hln *HybridListener, readHeaderTimeout time.Duration) string {
	t.Helper()
	srv := &http.Server{
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}),
		ReadHeaderTimeout: readHeaderTimeout,
	}
	go func() { _ = srv.Serve(hln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return hln.Addr().String()
}

// TestHybridListener_ReadHeaderTimeoutSurvivesHandshake：完成 TLS 握手后不再
// 发数据的客户端，必须在 ReadHeaderTimeout 内被服务端关闭。
func TestHybridListener_ReadHeaderTimeoutSurvivesHandshake(t *testing.T) {
	const readHeaderTimeout = 300 * time.Millisecond
	baseLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer baseLn.Close()
	hln := NewHybridListener(baseLn, nil, &tls.Config{Certificates: []tls.Certificate{selfSignedTLSCert(t)}})
	defer hln.Close()
	addr := startHybridServer(t, hln, readHeaderTimeout)

	// A normal request still works.
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	resp, err := client.Get("https://" + addr)
	if err != nil {
		t.Fatalf("GET over the hybrid listener: %v", err)
	}
	resp.Body.Close()

	// Handshake, then send nothing.
	conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("TLS handshake: %v", err)
	}
	defer conn.Close()
	start := time.Now()
	conn.SetReadDeadline(time.Now().Add(10 * readHeaderTimeout))
	buf := make([]byte, 1)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("the stalled connection was still open and readable")
	} else if timedOut(err) {
		t.Fatalf("the server kept a connection that finished the handshake and sent nothing open for %v; ReadHeaderTimeout is %v", time.Since(start).Round(100*time.Millisecond), readHeaderTimeout)
	}
	if took := time.Since(start); took > 3*readHeaderTimeout {
		t.Errorf("the stalled connection was closed after %v, want about %v", took.Round(100*time.Millisecond), readHeaderTimeout)
	}
}

// TestHybridConn_NeverRelaxesCallerDeadline：握手期限只在没有更早的调用方期限
// 时生效，也从不把调用方的期限往后推。
func TestHybridConn_NeverRelaxesCallerDeadline(t *testing.T) {
	for name, tc := range map[string]struct {
		callerDeadline time.Duration // 0: none
		handshake      time.Duration // 0: none
		wantAbout      time.Duration
	}{
		"handshake timeout only":   {handshake: 200 * time.Millisecond, wantAbout: 200 * time.Millisecond},
		"caller deadline only":     {callerDeadline: 200 * time.Millisecond, wantAbout: 200 * time.Millisecond},
		"caller deadline sooner":   {callerDeadline: 200 * time.Millisecond, handshake: 30 * time.Second, wantAbout: 200 * time.Millisecond},
		"handshake timeout sooner": {callerDeadline: 30 * time.Second, handshake: 200 * time.Millisecond, wantAbout: 200 * time.Millisecond},
	} {
		t.Run(name, func(t *testing.T) {
			baseLn, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer baseLn.Close()
			hln := NewHybridListener(baseLn, nil, &tls.Config{Certificates: []tls.Certificate{selfSignedTLSCert(t)}})
			defer hln.Close()
			if tc.handshake > 0 {
				hln.SetHandshakeTimeout(tc.handshake)
			}

			// A client that connects and never sends a ClientHello.
			clientRaw, err := net.Dial("tcp", baseLn.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer clientRaw.Close()
			serverConn, err := hln.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer serverConn.Close()
			if tc.callerDeadline > 0 {
				if err := serverConn.SetReadDeadline(time.Now().Add(tc.callerDeadline)); err != nil {
					t.Fatal(err)
				}
			}

			start := time.Now()
			done := make(chan error, 1)
			go func() {
				_, err := serverConn.Read(make([]byte, 1))
				done <- err
			}()
			select {
			case err := <-done:
				if !timedOut(err) {
					t.Fatalf("Read = %v, want a timeout", err)
				}
			case <-time.After(tc.wantAbout * 4):
				t.Fatalf("Read still blocked %v after the deadline", time.Since(start).Round(100*time.Millisecond))
			}
			if took := time.Since(start); took > tc.wantAbout*3 {
				t.Errorf("Read returned after %v, want about %v", took.Round(100*time.Millisecond), tc.wantAbout)
			}
		})
	}
}

// TestHybridConn_CallersDeadlineStillAppliesAfterHandshake：握手成功之后，
// 调用方在握手前设的读期限仍然有效——过期后的读必须超时，而不是无限阻塞。
func TestHybridConn_CallersDeadlineStillAppliesAfterHandshake(t *testing.T) {
	baseLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer baseLn.Close()
	hln := NewHybridListener(baseLn, nil, &tls.Config{Certificates: []tls.Certificate{selfSignedTLSCert(t)}})
	defer hln.Close()

	clientRaw, err := net.Dial("tcp", baseLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer clientRaw.Close()
	client := tls.Client(clientRaw, &tls.Config{InsecureSkipVerify: true})
	serverConn, err := hln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer serverConn.Close()

	const budget = 2 * time.Second
	if err := serverConn.SetReadDeadline(time.Now().Add(budget)); err != nil {
		t.Fatal(err)
	}
	// The handshake happens inside Write's first use on one side and Read's
	// on the other.
	handshaken := make(chan error, 1)
	go func() {
		buf := make([]byte, 1)
		_, err := serverConn.Read(buf) // runs the handshake, then waits
		handshaken <- err
	}()
	if err := client.Handshake(); err != nil {
		t.Fatalf("client handshake: %v", err)
	}

	select {
	case err := <-handshaken:
		if !timedOut(err) {
			t.Fatalf("Read after the handshake = %v, want the caller's deadline to fire", err)
		}
	case <-time.After(budget * 4):
		t.Fatal("Read after the handshake never returned: the caller's deadline was dropped")
	}
}
