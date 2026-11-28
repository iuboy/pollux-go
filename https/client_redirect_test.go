package https

// 2026-11 补审（T40）：客户端默认不跟随离开 https 的重定向。

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// plaintextTarget is a plain-http server that records every request it gets.
type plaintextTarget struct {
	srv   *httptest.Server
	hits  atomic.Int32
	keyIn atomic.Value // value of the X-Api-Key header last received
}

func newPlaintextTarget(t *testing.T) *plaintextTarget {
	t.Helper()
	p := &plaintextTarget{}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.hits.Add(1)
		p.keyIn.Store(r.Header.Get("X-Api-Key"))
		io.WriteString(w, "downgraded")
	}))
	t.Cleanup(p.srv.Close)
	return p
}

// secureRedirector is an https server that redirects every request to target.
func newSecureRedirector(t *testing.T, target string) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target, http.StatusFound)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{selfSignedTLSCert(t)}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func newTLSClient(t *testing.T, mutate func(*ClientOptions)) *http.Client {
	t.Helper()
	opts := &ClientOptions{
		Mode:                  ModeTLS,
		TLSInsecureSkipVerify: true,
	}
	if mutate != nil {
		mutate(opts)
	}
	client, err := NewClient(opts)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

// TestNewClient_RefusesPlaintextRedirect：https 端点把请求 302 到明文 http 端点
// 时，默认不跟随——明文服务器收不到任何请求，调用方拿到重定向响应和错误。
func TestNewClient_RefusesPlaintextRedirect(t *testing.T) {
	plain := newPlaintextTarget(t)
	secure := newSecureRedirector(t, plain.srv.URL+"/downgraded")
	client := newTLSClient(t, nil)

	req, err := http.NewRequest(http.MethodGet, secure.URL+"/start", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Api-Key", "caller-supplied-key")
	resp, err := client.Do(req)
	if err == nil {
		resp.Body.Close()
		t.Fatal("the redirect to plaintext http was followed")
	}
	if !strings.Contains(err.Error(), "refusing redirect from https") {
		t.Fatalf("err = %v, want the downgrade refusal", err)
	}
	if resp == nil || resp.StatusCode != http.StatusFound {
		t.Fatalf("response = %v, want the 302 itself", resp)
	}
	resp.Body.Close()
	if n := plain.hits.Load(); n != 0 {
		t.Fatalf("the plaintext server received %d request(s); the downgrade must not be followed", n)
	}

	// Opting in follows it.
	plain2 := newPlaintextTarget(t)
	secure2 := newSecureRedirector(t, plain2.srv.URL+"/downgraded")
	lenient := newTLSClient(t, func(o *ClientOptions) { o.AllowPlaintextRedirect = true })
	resp2, err := lenient.Get(secure2.URL + "/start")
	if err != nil {
		t.Fatalf("with AllowPlaintextRedirect: %v", err)
	}
	resp2.Body.Close()
	if n := plain2.hits.Load(); n != 1 {
		t.Fatalf("with AllowPlaintextRedirect the plaintext server got %d requests, want 1", n)
	}

	// A control: an https -> https redirect is unaffected.
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "still tls")
	}))
	defer target.Close()
	secure3 := newSecureRedirector(t, target.URL+"/hop")
	client3 := newTLSClient(t, nil)
	resp3, err := client3.Get(secure3.URL + "/start")
	if err != nil {
		t.Fatalf("https -> https redirect: %v", err)
	}
	resp3.Body.Close()
	if resp3.StatusCode != http.StatusOK {
		t.Fatalf("https -> https redirect: status %d", resp3.StatusCode)
	}

	// http -> http is not a downgrade either.
	plain4 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/next", http.StatusFound)
			return
		}
		io.WriteString(w, "next")
	}))
	defer plain4.Close()
	client4 := newTLSClient(t, nil)
	resp4, err := client4.Get(plain4.URL + "/start")
	if err != nil {
		t.Fatalf("http -> http redirect: %v", err)
	}
	resp4.Body.Close()
}
