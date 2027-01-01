package self_test

// gm_key_update_test.go (fork-only) runs a GM (RFC 8998) connection over real
// UDP across many key updates. Together with gm_handshake_test.go it is the
// only test in this module that runs a GM connection on a socket: the other GM
// tests drive GMCryptoSetup with the handshake messages fed in directly.
//
// Regression test for the 2026-12 review finding. gmUpdatableAEAD derived its
// header protection key from the rolling traffic secret, so once an endpoint
// updated its keys it masked headers with a key its peer did not hold. The
// peer could neither read the key phase bit to follow the update nor parse the
// packet number, and the connection went silent in both directions until the
// idle timeout. The endpoint sending the bulk of the traffic reaches the update
// threshold first, so each direction of the test has one dedicated sender.

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/handshake"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/qlog"
	"github.com/quic-go/quic-go/qlogwriter"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// gmCountKeyPhases counts the key phases seen on the wire: how often the key
// phase of sent, and of received, packets changed. The first packet counts, so
// the result is one more than the number of key updates.
func gmCountKeyPhases(evs []qlogwriter.Event) (sent, received int) {
	lastSent, lastReceived := protocol.KeyPhaseOne, protocol.KeyPhaseOne
	for _, ev := range evs {
		switch ev := ev.(type) {
		case qlog.PacketSent:
			if ev.Header.KeyPhaseBit != lastSent {
				sent++
				lastSent = ev.Header.KeyPhaseBit
			}
		case qlog.PacketReceived:
			if ev.Header.KeyPhaseBit != lastReceived {
				received++
				lastReceived = ev.Header.KeyPhaseBit
			}
		}
	}
	return sent, received
}

// TestGMKeyUpdates drives enough traffic past the key update threshold that
// each endpoint initiates updates as well as follows the peer's.
func TestGMKeyUpdates(t *testing.T) {
	reset := handshake.SetKeyUpdateInterval(1) // update keys as frequently as possible
	t.Cleanup(reset)

	cert, key := gmSelfSignedCert(t)
	serverConn, conn, serverEvents, clientEvents := gmConnect(t, cert, key, "localhost")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// 1. Server to client. The server is the only side sending stream data,
	//    so every update in this stretch is initiated by the server.
	serverErr := make(chan error, 1)
	go func() {
		str, err := serverConn.OpenUniStream()
		if err != nil {
			serverErr <- err
			return
		}
		if _, err := str.Write(PRData); err != nil {
			serverErr <- err
			return
		}
		serverErr <- str.Close()
	}()
	str, err := conn.AcceptUniStream(ctx)
	require.NoError(t, err)
	data, err := io.ReadAll(str)
	require.NoError(t, err)
	require.Equal(t, PRData, data)
	require.NoError(t, <-serverErr)

	// 2. Client to server: now the client initiates the updates.
	clientErr := make(chan error, 1)
	go func() {
		str, err := conn.OpenUniStream()
		if err != nil {
			clientErr <- err
			return
		}
		if _, err := str.Write(PRData); err != nil {
			clientErr <- err
			return
		}
		clientErr <- str.Close()
	}()
	str, err = serverConn.AcceptUniStream(ctx)
	require.NoError(t, err)
	data, err = io.ReadAll(str)
	require.NoError(t, err)
	require.Equal(t, PRData, data)
	require.NoError(t, <-clientErr)

	sentByServer, receivedByServer := gmCountKeyPhases(serverEvents.Events())
	sentByClient, receivedByClient := gmCountKeyPhases(clientEvents.Events())
	t.Logf("Key phases seen: server sent %d / received %d, client sent %d / received %d.",
		sentByServer, receivedByServer, sentByClient, receivedByClient)
	// Both sides have to send and to receive in many phases: sending proves the
	// endpoint initiated updates, receiving proves it followed the peer's.
	for _, tc := range []struct {
		what string
		got  int
	}{
		{"key phases the server sent in", sentByServer},
		{"key phases the server received in", receivedByServer},
		{"key phases the client sent in", sentByClient},
		{"key phases the client received in", receivedByClient},
	} {
		assert.Greater(t, tc.got, 10, tc.what)
	}
}
