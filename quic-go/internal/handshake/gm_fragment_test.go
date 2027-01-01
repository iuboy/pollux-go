package handshake

// gm_fragment_test.go covers GMCryptoSetup's reassembly of handshake messages
// that arrive split across several HandleMessage calls (2026-12 review).
//
// QUIC may cut a handshake message between any two bytes: the connection hands
// HandleMessage whatever the CRYPTO stream has contiguous at the read offset,
// once per CRYPTO frame, and upstream leaves it to crypto/tls to buffer until
// a message is complete (RFC 9001 §4.1). GMCryptoSetup replaced that layer and
// only handled the case of whole messages: the first incomplete one failed the
// handshake. In the field that meant a client sending an SNI (quic-go splits the
// ClientHello there on purpose) could never connect, and neither could any
// client once the server's flight outgrew a packet.

import (
	"math/rand/v2"
	"testing"
	"time"

	"github.com/iuboy/pollux-go/tls13gm"
	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/internal/wire"
)

// gmFragmentingEndpoint delivers every handshake message in pieces of 1 to 7
// bytes, so that the 4-byte message header itself gets cut and a message spans
// many calls. The pieces of several messages are mixed freely, as they are on
// the wire: one call can end in the middle of a message and the next can carry
// the rest of it plus a whole one.
type gmFragmentingEndpoint struct {
	*GMCryptoSetup
	rng *rand.Rand
}

func (f *gmFragmentingEndpoint) HandleMessage(data []byte, encLevel protocol.EncryptionLevel) error {
	for len(data) > 0 {
		n := min(1+f.rng.IntN(7), len(data))
		piece := data[:n]
		err := f.GMCryptoSetup.HandleMessage(piece, encLevel)
		// HandleMessage promises nothing about the caller's slice outliving
		// the call, so the test withdraws it: overwrite the piece once the
		// call returns. A reassembler that kept a reference instead of a copy
		// would feed tls13gm garbage.
		for i := range piece {
			piece[i] = 0xFF
		}
		if err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}

// TestGMCryptoSetup_FragmentedHandshake runs the full handshake with every
// message fragmented, in both directions and at all three encryption levels,
// and checks that it ends exactly like the unfragmented one.
func TestGMCryptoSetup_FragmentedHandshake(t *testing.T) {
	for _, seed := range []uint64{1, 2, 3} {
		var clientEnd gmHandshakeEndpoint
		client, server := gmHandshakePairWrapped(t, nil, nil, func(g *GMCryptoSetup) gmHandshakeEndpoint {
			e := &gmFragmentingEndpoint{GMCryptoSetup: g, rng: rand.New(rand.NewPCG(seed, seed))}
			if g.perspective == protocol.PerspectiveClient {
				clientEnd = e
			}
			return e
		})

		if !client.ConnectionState().HandshakeComplete || !server.ConnectionState().HandshakeComplete {
			t.Fatalf("seed %d: handshake incomplete (client %v, server %v)", seed,
				client.ConnectionState().HandshakeComplete, server.ConnectionState().HandshakeComplete)
		}

		// Both sides derived matching 1-RTT keys.
		clientSealer, err := client.Get1RTTSealer()
		if err != nil {
			t.Fatalf("seed %d: client Get1RTTSealer: %v", seed, err)
		}
		serverOpener, err := server.Get1RTTOpener()
		if err != nil {
			t.Fatalf("seed %d: server Get1RTTOpener: %v", seed, err)
		}
		header, payload := []byte{0x40, 0x01, 0x02, 0x03}, []byte("fragmented handshake 1-rtt")
		pt, err := serverOpener.Open(nil, clientSealer.Seal(nil, payload, 1, header), monotime.Now(), 1, protocol.KeyPhaseZero, header)
		if err != nil || string(pt) != string(payload) {
			t.Fatalf("seed %d: 1-RTT c→s open: %q, %v", seed, pt, err)
		}

		// Post-handshake messages take the same path: a NewSessionTicket
		// delivered in pieces still reaches the application.
		ticket, err := server.GetSessionTicket()
		if err != nil {
			t.Fatalf("seed %d: GetSessionTicket: %v", seed, err)
		}
		if err := clientEnd.HandleMessage(ticket, protocol.Encryption1RTT); err != nil {
			t.Fatalf("seed %d: fragmented NewSessionTicket: %v", seed, err)
		}
		identity, psk, _ := client.ClientSessionTicket()
		if len(identity) == 0 || len(psk) == 0 {
			t.Fatalf("seed %d: the fragmented NewSessionTicket was not processed", seed)
		}
	}
}

// newGMTestServer builds a server that has not seen a ClientHello yet.
func newGMTestServer(t *testing.T) *GMCryptoSetup {
	t.Helper()
	cert, serverKey := gmTestServerCert(t)
	server, err := NewGMCryptoSetupServer(
		protocol.ParseConnectionID([]byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x0A}),
		&tls13gm.ServerConfig{Certificate: cert, PrivateKey: serverKey},
		&wire.TransportParameters{MaxIdleTimeout: 20 * time.Second, ActiveConnectionIDLimit: 2},
		utils.DefaultLogger, protocol.Version1, false)
	if err != nil {
		t.Fatalf("NewGMCryptoSetupServer: %v", err)
	}
	return server
}

// TestGMCryptoSetup_ReassemblyIsBounded pins the memory side of reassembly.
// The buffer exists to hold the body of a message whose header has arrived, so
// it must never grow past what a header may legitimately declare, and it must
// not outlive the encryption level or the connection.
func TestGMCryptoSetup_ReassemblyIsBounded(t *testing.T) {
	header := func(msgType byte, length int) []byte {
		return []byte{msgType, byte(length >> 16), byte(length >> 8), byte(length)}
	}

	t.Run("oversized message is rejected on its header", func(t *testing.T) {
		server := newGMTestServer(t)
		// One byte over the 64 KiB limit tls13gm sets on a ClientHello. The
		// body is never sent: the check has to run on the declared length.
		err := server.HandleMessage(header(tls13gm.HandshakeTypeClientHello, 1<<16+1), protocol.EncryptionInitial)
		if err == nil {
			t.Fatal("an oversized ClientHello was accepted")
		}
		if n := len(server.partialHandshake[protocol.EncryptionInitial]); n != 0 {
			t.Fatalf("%d bytes buffered for a message that can never be valid", n)
		}
	})

	t.Run("oversized Certificate is rejected on its header", func(t *testing.T) {
		server := newGMTestServer(t)
		// Certificate is allowed 256 KiB; the server meets it at the Handshake
		// level, after the ClientHello.
		err := server.HandleMessage(header(tls13gm.HandshakeTypeCertificate, 1<<18+1), protocol.EncryptionHandshake)
		if err == nil {
			t.Fatal("an oversized Certificate was accepted")
		}
		if n := len(server.partialHandshake[protocol.EncryptionHandshake]); n != 0 {
			t.Fatalf("%d bytes buffered for a message that can never be valid", n)
		}
	})

	t.Run("incomplete message is held until its level goes away", func(t *testing.T) {
		server := newGMTestServer(t)
		// Three bytes: not even the header. Nothing to check yet, so it is kept.
		if err := server.HandleMessage([]byte{tls13gm.HandshakeTypeClientHello, 0x00}, protocol.EncryptionInitial); err != nil {
			t.Fatalf("partial header: %v", err)
		}
		if n := len(server.partialHandshake[protocol.EncryptionInitial]); n != 2 {
			t.Fatalf("buffered %d bytes, want 2", n)
		}
		server.DiscardInitialKeys()
		if n := len(server.partialHandshake[protocol.EncryptionInitial]); n != 0 {
			t.Fatalf("%d bytes still buffered after the Initial level was dropped", n)
		}
	})

	t.Run("incomplete message is released on Close", func(t *testing.T) {
		server := newGMTestServer(t)
		if err := server.HandleMessage([]byte{tls13gm.HandshakeTypeClientHello, 0x00}, protocol.EncryptionInitial); err != nil {
			t.Fatalf("partial header: %v", err)
		}
		if err := server.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if n := len(server.partialHandshake[protocol.EncryptionInitial]); n != 0 {
			t.Fatalf("%d bytes still buffered after Close", n)
		}
	})
}
