package tls13gm

// SendEndOfEarlyData: the TLS record layer's EndOfEarlyData hook (RFC 8446
// §4.2.10). QUIC transports never send the message (RFC 9001 §8.3), so the
// gates pin the only legal call shape — after EncryptedExtensions accepted the
// offered 0-RTT, before ClientFinished — and the Finished computation must
// cover the message at its RFC position (after the server's Finished).

import (
	"bytes"
	"testing"
	"time"

	"github.com/iuboy/pollux-go/sm3"
)

// newEOEPair returns a client offering 0-RTT on a PSK ticket and a server that
// accepts it.
func newEOEPair(t *testing.T) (*ClientHandshaker, *ServerHandshaker) {
	t.Helper()
	dcid := []byte{0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8}
	cert, serverKey := generateTestSM2Cert(t)
	psk := bytes.Repeat([]byte{0xE0}, sm3.Size)
	tek := bytes.Repeat([]byte{0x5C}, SessionTicketKeyLen)
	identity, err := EncryptSessionTicket(tek, psk, 0, testTicketLifetime)
	if err != nil {
		t.Fatalf("EncryptSessionTicket: %v", err)
	}
	client, err := NewClientHandshakerWithConfig(ClientConfig{
		DCID:                          dcid,
		InsecureSkipVerify:            true,
		ResumptionPSK:                 psk,
		ResumptionIdentity:            identity,
		ResumptionObfuscatedTicketAge: 1,
		EarlyData:                     true,
	})
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	server, err := NewServerHandshakerWithConfig(ServerConfig{
		DCID:              dcid,
		Certificate:       cert,
		PrivateKey:        serverKey,
		SessionTicketKeys: func() [][]byte { return [][]byte{tek} },
		AllowEarlyData:    true,
		EarlyDataAcceptor: func(psk, appData []byte, realAge time.Duration) bool { return true },
	})
	if err != nil {
		t.Fatalf("server: %v", err)
	}
	return client, server
}

// TestSendEndOfEarlyData_Gates pins the call-shape gates: the message exists
// only for a handshake that offered 0-RTT and had it accepted.
func TestSendEndOfEarlyData_Gates(t *testing.T) {
	t.Run("refused before the server flight is consumed", func(t *testing.T) {
		client, _ := newEOEPair(t)
		if _, err := client.ClientHello(); err != nil {
			t.Fatal(err)
		}
		if _, err := client.SendEndOfEarlyData(); err == nil {
			t.Fatal("SendEndOfEarlyData accepted before EncryptedExtensions accepted the 0-RTT")
		}
	})

	t.Run("refused when no early data was offered", func(t *testing.T) {
		cert, serverKey := generateTestSM2Cert(t)
		plain, err := NewClientHandshakerWithConfig(ClientConfig{DCID: []byte{0x1, 0x2}, InsecureSkipVerify: true})
		if err != nil {
			t.Fatal(err)
		}
		srv, err := NewServerHandshakerWithConfig(ServerConfig{DCID: []byte{0x1, 0x2}, Certificate: cert, PrivateKey: serverKey})
		if err != nil {
			t.Fatal(err)
		}
		ch, err := plain.ClientHello()
		if err != nil {
			t.Fatal(err)
		}
		if err := srv.HandleClientHello(ch); err != nil {
			t.Fatal(err)
		}
		sh, ee, _, _, _, err := srv.ServerFlight()
		if err != nil {
			t.Fatal(err)
		}
		if err := plain.HandleServerHello(sh); err != nil {
			t.Fatal(err)
		}
		if err := plain.HandleEncryptedExtensions(ee); err != nil {
			t.Fatal(err)
		}
		if _, err := plain.SendEndOfEarlyData(); err == nil {
			t.Fatal("SendEndOfEarlyData accepted on a handshake that offered no early data")
		}
	})

	// newAcceptedEOEPair drives the pair up to an accepted 0-RTT, with the
	// server flight produced but not yet consumed by the client.
	newAcceptedEOEPair := func(t *testing.T) (*ClientHandshaker, []byte, []byte, []byte) {
		t.Helper()
		client, server := newEOEPair(t)
		ch, err := client.ClientHello()
		if err != nil {
			t.Fatal(err)
		}
		if err := server.HandleClientHello(ch); err != nil {
			t.Fatal(err)
		}
		sh, ee, _, _, fin, err := server.ServerFlight()
		if err != nil {
			t.Fatal(err)
		}
		if err := client.HandleServerHello(sh); err != nil {
			t.Fatal(err)
		}
		if err := client.HandleEncryptedExtensions(ee); err != nil {
			t.Fatal(err)
		}
		if !client.EarlyDataAccepted() {
			t.Fatal("the server did not accept the 0-RTT; the test needs an accepted early_data offer")
		}
		return client, sh, ee, fin
	}

	t.Run("accepted 0-RTT: only between the two Finished", func(t *testing.T) {
		client, _, _, fin := newAcceptedEOEPair(t)

		// Right after EncryptedExtensions is where the first draft of this
		// API said to call it. It is wrong: the server's Finished does not
		// cover EndOfEarlyData, so recording it here breaks that check.
		before := client.TranscriptBytes()
		if _, err := client.SendEndOfEarlyData(); err == nil {
			t.Fatal("SendEndOfEarlyData accepted before the server's Finished")
		}
		if !bytes.Equal(client.TranscriptBytes(), before) {
			t.Fatal("the refused call still changed the transcript")
		}
		if err := client.HandleServerFinished(fin); err != nil {
			t.Fatalf("HandleServerFinished: %v", err)
		}

		eoe, err := client.SendEndOfEarlyData()
		if err != nil {
			t.Fatalf("SendEndOfEarlyData after an accepted 0-RTT: %v", err)
		}
		if !bytes.Equal(eoe, []byte{HandshakeTypeEndOfEarlyData, 0x00, 0x00, 0x00}) {
			t.Fatalf("EndOfEarlyData message = %x, want the empty body 05 00 00 00", eoe)
		}
		if _, err := client.SendEndOfEarlyData(); err == nil {
			t.Fatal("second SendEndOfEarlyData accepted — the transcript would double-count the message")
		}

		// After the client's Finished it is too late: the transcript feeds
		// the resumption master secret, and a late entry makes the next
		// resumption fail its binder on the server.
		if _, err := client.ClientFinished(); err != nil {
			t.Fatal(err)
		}
		before = client.TranscriptBytes()
		if _, err := client.SendEndOfEarlyData(); err == nil {
			t.Fatal("SendEndOfEarlyData accepted after ClientFinished")
		}
		if !bytes.Equal(client.TranscriptBytes(), before) {
			t.Fatal("the refused late call still changed the transcript")
		}
	})
}

// TestSendEndOfEarlyData_FinishedCoversIt pins the transcript position: after
// HandleServerFinished and SendEndOfEarlyData, the client's Finished
// verify_data must be the HMAC over CH..server Finished INCLUDING the
// EndOfEarlyData (RFC 8446 §4.4.4). A record layer that leaves the message out
// of the transcript fails the peer's digest check — that failure mode is what
// the Tongsuo interop gate exercises end to end.
func TestSendEndOfEarlyData_FinishedCoversIt(t *testing.T) {
	client, server := newEOEPair(t)
	ch, err := client.ClientHello()
	if err != nil {
		t.Fatal(err)
	}
	if err := server.HandleClientHello(ch); err != nil {
		t.Fatal(err)
	}
	sh, ee, _, _, fin, err := server.ServerFlight()
	if err != nil {
		t.Fatal(err)
	}
	if err := client.HandleServerHello(sh); err != nil {
		t.Fatal(err)
	}
	if err := client.HandleEncryptedExtensions(ee); err != nil {
		t.Fatal(err)
	}
	// Transcript order per RFC 8446 §4.4.4: the server's Finished is recorded
	// first; EndOfEarlyData sits between the two Finished messages.
	if err := client.HandleServerFinished(fin); err != nil {
		t.Fatalf("HandleServerFinished: %v", err)
	}
	if _, err := client.SendEndOfEarlyData(); err != nil {
		t.Fatal(err)
	}
	// Snapshot the transcript BEFORE ClientFinished: ClientFinished appends the
	// Finished message itself to the transcript, and the verify_data must be
	// recomputed over the state up to but not including it.
	tb := client.TranscriptBytes()
	finishedKey, err := deriveFinishedKey(client.Secrets().ClientHandshakeTrafficSecret)
	if err != nil {
		t.Fatal(err)
	}
	cf, err := client.ClientFinished()
	if err != nil {
		t.Fatal(err)
	}

	// Independent recomputation of RFC 8446 §4.4.4: finished_key =
	// HKDF-Expand-Label(client_hs_traffic, "finished", "", 32); verify_data =
	// HMAC-SM3(finished_key, Hash(CH..EOE..server Finished)). The snapshot
	// above contains exactly those messages in that order.
	transcriptHash := sm3.Sum(tb)
	want, err := computeFinishedVerifyData(finishedKey, transcriptHash[:])
	if err != nil {
		t.Fatal(err)
	}
	_, body, _, err := ReadHandshakeMessage(cf)
	if err != nil {
		t.Fatal(err)
	}
	var fm finishedMsg
	if err := fm.unmarshalBody(body); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(fm.VerifyData, want) {
		t.Fatalf("Finished verify_data %x does not cover the transcript including EndOfEarlyData (want %x)", fm.VerifyData, want)
	}

	// The control: without the EOE bytes the digest (and so verify_data)
	// differs — the coverage assertion above is meaningful, not vacuous.
	noEOE := sm3.Sum(bytes.TrimSuffix(tb, []byte{HandshakeTypeEndOfEarlyData, 0x00, 0x00, 0x00}))
	wantNo, err := computeFinishedVerifyData(finishedKey, noEOE[:])
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(wantNo, want) {
		t.Fatal("transcript hash with and without EndOfEarlyData agree — the coverage check proves nothing")
	}
}
