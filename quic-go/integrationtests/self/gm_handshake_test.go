package self_test

// gm_handshake_test.go (fork-only) runs GM handshakes whose messages do not
// arrive in one piece.
//
// QUIC may cut a handshake message between any two bytes of a CRYPTO frame, and
// the client does it on purpose: when the ClientHello carries an SNI, quic-go
// splits it there (crypto_stream.go, ClientHello scrambling) so that the server
// name does not travel in one piece. The server's flight is cut as well once it
// outgrows a packet, which a certificate of about 1 KiB or more makes it do.
// GMCryptoSetup used to pass every chunk straight to tls13gm and fail on the
// first incomplete message, so a client with a server name — the only kind
// tls13gm admits when certificates are verified — could never connect, and no
// client could once the server's certificate passed that size.
//
// Both tests verify the server certificate; that is what makes the client send
// an SNI at all. This file also holds the helpers the GM socket tests share.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/iuboy/pollux-go/sm2"
	"github.com/iuboy/pollux-go/smx509"
	"github.com/iuboy/pollux-go/tls13gm"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/qlog"
	"github.com/quic-go/quic-go/qlogwriter"
	"github.com/quic-go/quic-go/testutils/events"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// gmSelfSignedCert issues the self-signed SM2 leaf the GM server presents. It
// is valid for localhost and for the extra DNS names given.
func gmSelfSignedCert(t *testing.T, extraDNSNames ...string) (*x509.Certificate, *sm2.PrivateKey) {
	t.Helper()
	priv, err := sm2.GenerateKey(rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     append([]string{"localhost"}, extraDNSNames...),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := smx509.CreateCertificate(template, template, &priv.PublicKey, priv)
	require.NoError(t, err)
	cert, err := smx509.ParseCertificate(der)
	require.NoError(t, err)
	return cert, priv
}

// gmConnect starts a GM server presenting cert and dials it with a client that
// verifies the certificate under the name serverName, trusting cert itself as
// the root. It returns both connections and the qlog recorders of both sides.
func gmConnect(t *testing.T, cert *x509.Certificate, key *sm2.PrivateKey, serverName string) (server, client *quic.Conn, serverEvents, clientEvents *events.Recorder) {
	t.Helper()
	serverEvents, clientEvents = &events.Recorder{}, &events.Recorder{}

	listener, err := quic.Listen(newUDPConnLocalhost(t), &tls.Config{}, &quic.Config{
		GMSM4GCM: true,
		GMHandshakeConfig: &quic.GMHandshakeConfig{Server: &tls13gm.ServerConfig{
			Certificate: cert,
			PrivateKey:  key,
			// The server issues NewSessionTickets once the handshake is done,
			// and needs a key for that.
			SessionTicketKeys: func() [][]byte {
				return [][]byte{bytes.Repeat([]byte{0x42}, tls13gm.SessionTicketKeyLen)}
			},
			NextProtos: []string{alpn},
		}},
		Tracer: newTracer(serverEvents),
	})
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })

	roots := smx509.NewCertPool()
	roots.AddCert(cert)
	dialCtx, cancelDial := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelDial()
	client, err = quic.Dial(dialCtx, newUDPConnLocalhost(t), listener.Addr(), &tls.Config{}, &quic.Config{
		GMSM4GCM: true,
		GMHandshakeConfig: &quic.GMHandshakeConfig{Client: &tls13gm.ClientConfig{
			ServerName: serverName,
			Roots:      roots,
			NextProtos: []string{alpn},
		}},
		Tracer: newTracer(clientEvents),
	})
	require.NoError(t, err)
	t.Cleanup(func() { client.CloseWithError(0, "") })

	acceptCtx, cancelAccept := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelAccept()
	server, err = listener.Accept(acceptCtx)
	require.NoError(t, err)
	t.Cleanup(func() { server.CloseWithError(0, "") })
	return server, client, serverEvents, clientEvents
}

// gmEcho writes data from one side on a unidirectional stream and reads it back
// on the other.
func gmEcho(t *testing.T, from, to *quic.Conn, data []byte) {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		str, err := from.OpenUniStream()
		if err != nil {
			done <- err
			return
		}
		if _, err := str.Write(data); err != nil {
			done <- err
			return
		}
		done <- str.Close()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	str, err := to.AcceptUniStream(ctx)
	require.NoError(t, err)
	got, err := io.ReadAll(str)
	require.NoError(t, err)
	require.Equal(t, data, got)
	require.NoError(t, <-done)
}

// gmCryptoFrameCount counts the CRYPTO frames in the received packets of the
// given type.
func gmCryptoFrameCount(evs []qlogwriter.Event, typ qlog.PacketType) (cryptoFrames int) {
	for _, ev := range evs {
		pkt, ok := ev.(qlog.PacketReceived)
		if !ok || pkt.Header.PacketType != typ {
			continue
		}
		for _, f := range pkt.Frames {
			if _, ok := f.Frame.(*qlog.CryptoFrame); ok {
				cryptoFrames++
			}
		}
	}
	return cryptoFrames
}

// TestGMHandshakeServerName: the ClientHello is scrambled, so the server has to
// reassemble it before it can even see which protocol is being offered.
func TestGMHandshakeServerName(t *testing.T) {
	cert, key := gmSelfSignedCert(t)
	server, client, serverEvents, _ := gmConnect(t, cert, key, "localhost")
	gmEcho(t, client, server, PRData[:4096])

	// The premise of the test: the ClientHello is the only message the server
	// reads at the Initial level, and it reached the server in several frames.
	frames := gmCryptoFrameCount(serverEvents.Events(), qlog.PacketTypeInitial)
	assert.Greater(t, frames, 1, "CRYPTO frames that carried the ClientHello (ClientHello scrambling disabled?)")
}

// TestGMHandshakeLargeServerFlight: the server's flight no longer fits in one
// Handshake packet and arrives cut wherever the packets happen to end.
func TestGMHandshakeLargeServerFlight(t *testing.T) {
	// A leaf of about 10 KiB, enough to spread the server's flight over about
	// ten Handshake packets. A real deployment gets here with a chain of a
	// dozen certificates. It cannot go much further: a crypto stream holds at
	// most 16 KiB (protocol.MaxCryptoStreamOffset), and the connection fails
	// with CRYPTO_BUFFER_EXCEEDED beyond that.
	names := make([]string, 120)
	for i := range names {
		names[i] = fmt.Sprintf("host-%03d.%s.example.invalid", i, strings.Repeat("padding-subdomain-", 3))
	}
	cert, key := gmSelfSignedCert(t, names...)
	server, client, _, clientEvents := gmConnect(t, cert, key, "localhost")
	gmEcho(t, server, client, PRData[:4096])

	// The premise of the test: the flight took more than one packet to arrive.
	handshakePackets := 0
	for _, ev := range clientEvents.Events() {
		if pkt, ok := ev.(qlog.PacketReceived); ok && pkt.Header.PacketType == qlog.PacketTypeHandshake {
			handshakePackets++
		}
	}
	t.Logf("certificate %d bytes, server's flight in %d Handshake packets", len(cert.Raw), handshakePackets)
	assert.Greater(t, handshakePackets, 1, "Handshake packets that carried the server's flight")
}
