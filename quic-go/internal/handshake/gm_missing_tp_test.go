package handshake

// A peer that leaves the transport_parameters extension out does not get a
// handshake (RFC 9001 §7.4).

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/iuboy/pollux-go/tls13gm"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/qerr"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/internal/wire"
)

// isTransportParameterError reports whether err is a TRANSPORT_PARAMETER_ERROR
// about the missing parameters.
func isTransportParameterError(err error) bool {
	var terr *qerr.TransportError
	return errors.As(err, &terr) &&
		terr.ErrorCode == qerr.TransportParameterError &&
		terr.ErrorMessage == "missing transport parameters"
}

// initialData starts the handshake on g and returns the bytes it wants on the
// Initial CRYPTO stream (the ClientHello).
func initialData(t *testing.T, g *GMCryptoSetup) []byte {
	t.Helper()
	if err := g.StartHandshake(context.Background()); err != nil {
		t.Fatalf("StartHandshake: %v", err)
	}
	for _, ev := range drainGMEvents(g) {
		if ev.Kind == EventWriteInitialData {
			return ev.Data
		}
	}
	t.Fatal("no Initial data emitted")
	return nil
}

// TestGMCryptoSetup_MissingTransportParameters: the handshake fails when the
// peer sends no transport parameters, on the client (none in
// EncryptedExtensions) and on the server (none in the ClientHello). It used to
// complete, leaving the connection with nil peer parameters.
func TestGMCryptoSetup_MissingTransportParameters(t *testing.T) {
	connID := protocol.ParseConnectionID([]byte{0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11})
	cert, serverKey := gmTestServerCert(t)
	params := &wire.TransportParameters{MaxIdleTimeout: 10 * time.Second, ActiveConnectionIDLimit: 2}

	t.Run("client", func(t *testing.T) {
		// A server that advertises no transport parameters.
		server, err := NewGMCryptoSetupServer(connID, &tls13gm.ServerConfig{
			Certificate: cert, PrivateKey: serverKey,
		}, nil, utils.DefaultLogger, protocol.Version1, false)
		if err != nil {
			t.Fatalf("NewGMCryptoSetupServer: %v", err)
		}
		client, err := NewGMCryptoSetupClient(connID, &tls13gm.ClientConfig{
			InsecureSkipVerify: true,
		}, params, utils.DefaultLogger, protocol.Version1, nil)
		if err != nil {
			t.Fatalf("NewGMCryptoSetupClient: %v", err)
		}

		if err := server.HandleMessage(initialData(t, client), protocol.EncryptionInitial); err != nil {
			t.Fatalf("server HandleMessage(ClientHello): %v", err)
		}
		var serverHello, serverFlight []byte
		for _, ev := range drainGMEvents(server) {
			switch ev.Kind {
			case EventWriteInitialData:
				serverHello = ev.Data
			case EventWriteHandshakeData:
				serverFlight = ev.Data
			}
		}
		if serverHello == nil || serverFlight == nil {
			t.Fatalf("server flight incomplete")
		}
		if err := client.HandleMessage(serverHello, protocol.EncryptionInitial); err != nil {
			t.Fatalf("client HandleMessage(ServerHello): %v", err)
		}
		drainGMEvents(client)

		err = client.HandleMessage(serverFlight, protocol.EncryptionHandshake)
		if !isTransportParameterError(err) {
			t.Fatalf("client HandleMessage(server flight without transport parameters) = %v; want a TRANSPORT_PARAMETER_ERROR", err)
		}
		for _, ev := range drainGMEvents(client) {
			if ev.Kind == EventHandshakeComplete || ev.Kind == EventReceivedTransportParameters {
				t.Fatalf("after the failed handshake the client still emitted %v", ev.Kind)
			}
		}
	})

	t.Run("server", func(t *testing.T) {
		server, err := NewGMCryptoSetupServer(connID, &tls13gm.ServerConfig{
			Certificate: cert, PrivateKey: serverKey,
		}, params, utils.DefaultLogger, protocol.Version1, false)
		if err != nil {
			t.Fatalf("NewGMCryptoSetupServer: %v", err)
		}
		// A client that sends no transport parameters.
		client, err := NewGMCryptoSetupClient(connID, &tls13gm.ClientConfig{
			InsecureSkipVerify: true,
		}, nil, utils.DefaultLogger, protocol.Version1, nil)
		if err != nil {
			t.Fatalf("NewGMCryptoSetupClient: %v", err)
		}

		err = server.HandleMessage(initialData(t, client), protocol.EncryptionInitial)
		if !isTransportParameterError(err) {
			t.Fatalf("server HandleMessage(ClientHello without transport parameters) = %v; want a TRANSPORT_PARAMETER_ERROR", err)
		}
		if evs := drainGMEvents(server); len(evs) != 0 {
			kinds := eventKindSeq(evs)
			t.Fatalf("after the failed handshake the server still emitted %v", kinds)
		}
	})
}
