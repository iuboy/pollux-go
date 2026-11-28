package handshake

// gm_0rtt_order_test.go locks the 0-RTT admission ORDER: the transport
// parameters saved in the ticket are checked before the caller's
// EarlyDataAcceptor (anti-replay) runs, so an attempt refused on parameters
// does not spend the ticket's single use.

import (
	"context"
	"testing"
	"time"

	"github.com/iuboy/pollux-go/tls13gm"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/internal/wire"
)

// TestGMCryptoSetup_Server0RTTParamsCheckedBeforeAcceptor: with transport
// parameters that no longer admit 0-RTT the acceptor is never consulted; with
// unchanged parameters it is consulted exactly once and receives the ticket's
// saved parameters as appData.
func TestGMCryptoSetup_Server0RTTParamsCheckedBeforeAcceptor(t *testing.T) {
	cert, serverKey := gmTestServerCert(t)
	tek := bytes16(0xD1)
	psk := bytes32(0xC4)

	oldParams := &wire.TransportParameters{MaxIdleTimeout: 20 * time.Second, ActiveConnectionIDLimit: 2, InitialMaxData: 1 << 20}
	lowered := &wire.TransportParameters{MaxIdleTimeout: 20 * time.Second, ActiveConnectionIDLimit: 2, InitialMaxData: 64 << 10}
	savedRaw := oldParams.Marshal(protocol.PerspectiveServer)

	identity, err := tls13gm.EncryptSessionTicketWithData(tek, psk, 0, 7200, savedRaw, tls13gm.TicketBinding{ALPN: "echo"})
	if err != nil {
		t.Fatalf("EncryptSessionTicketWithData: %v", err)
	}
	client := gmRestoreClient(t, oldParams, &tls13gm.ClientConfig{
		ResumptionPSK:                 psk,
		ResumptionIdentity:            identity,
		ResumptionObfuscatedTicketAge: 1,
		ResumptionAppData:             savedRaw,
	})
	if err := client.StartHandshake(context.Background()); err != nil {
		t.Fatalf("client StartHandshake: %v", err)
	}
	var ch []byte
	for _, ev := range drainGMEvents(client) {
		if ev.Kind == EventWriteInitialData {
			ch = ev.Data
		}
	}

	connID := protocol.ParseConnectionID([]byte{0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78})
	serve := func(serverParams *wire.TransportParameters) (acceptorCalls int, gotAppData []byte, accepted bool) {
		server, err := NewGMCryptoSetupServer(connID, &tls13gm.ServerConfig{
			Certificate:       cert,
			PrivateKey:        serverKey,
			NextProtos:        []string{"echo"},
			SessionTicketKeys: func() [][]byte { return [][]byte{tek} },
			AllowEarlyData:    true,
			EarlyDataAcceptor: func(psk, appData []byte, realAge time.Duration) bool {
				acceptorCalls++
				gotAppData = append([]byte(nil), appData...)
				return true
			},
		}, serverParams, utils.DefaultLogger, protocol.Version1, true)
		if err != nil {
			t.Fatalf("NewGMCryptoSetupServer: %v", err)
		}
		if err := server.HandleMessage(ch, protocol.EncryptionInitial); err != nil {
			t.Fatalf("server HandleMessage(ClientHello): %v", err)
		}
		_, openErr := server.Get0RTTOpener()
		return acceptorCalls, gotAppData, openErr == nil
	}

	calls, _, accepted := serve(lowered)
	if accepted {
		t.Fatal("0-RTT accepted although the saved parameters no longer admit it")
	}
	if calls != 0 {
		t.Fatalf("acceptor consulted %d time(s) for an attempt refused on transport parameters; the ticket's single use must not be spent", calls)
	}

	calls, gotAppData, accepted := serve(oldParams)
	if !accepted {
		t.Fatal("control: unchanged parameters must keep the 0-RTT")
	}
	if calls != 1 {
		t.Fatalf("control: acceptor consulted %d time(s), want exactly 1", calls)
	}
	if string(gotAppData) != string(savedRaw) {
		t.Fatalf("control: acceptor appData = %q, want the ticket's saved transport parameters", gotAppData)
	}
}
