package tls13gm

// Resumption binding (RFC 8446 §4.6.1 with RFC 6066 §3, RFC 9001 §8.1): a
// session may only be resumed — and its 0-RTT accepted — for the same
// server_name and ALPN protocol it was established with.

import (
	"bytes"
	"testing"
	"time"

	"github.com/iuboy/pollux-go/sm3"
	"github.com/iuboy/pollux-go/smx509"
)

// clientHelloExtensions returns the parsed extensions of a ClientHello.
func clientHelloExtensions(t *testing.T, ch []byte) []extension {
	t.Helper()
	_, body, _, err := ReadHandshakeMessage(ch)
	if err != nil {
		t.Fatalf("read ClientHello: %v", err)
	}
	var msg clientHelloMsg
	if err := msg.unmarshalBody(body); err != nil {
		t.Fatalf("unmarshal ClientHello: %v", err)
	}
	return msg.Extensions
}

func serverNameOf(t *testing.T, exts []extension) (string, bool) {
	t.Helper()
	data := findExtension(exts, extensionTypeServerName)
	if data == nil {
		return "", false
	}
	name, err := parseServerNameExtension(data)
	if err != nil {
		t.Fatalf("parse server_name: %v", err)
	}
	return name, true
}

// TestClientHello_ServerNameExtension: a DNS ServerName is sent as SNI; an IP
// literal or an empty name is not (crypto/tls behaviour); CH2 after a
// HelloRetryRequest carries it too.
func TestClientHello_ServerNameExtension(t *testing.T) {
	dcid := []byte{0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48}
	for _, c := range []struct {
		serverName string
		want       string
	}{
		{"example.com", "example.com"},
		{"127.0.0.1", ""},
		{"", ""},
	} {
		client, err := NewClientHandshakerWithConfig(ClientConfig{
			DCID: dcid, ServerName: c.serverName, InsecureSkipVerify: true,
		})
		if err != nil {
			t.Fatalf("%q: NewClientHandshakerWithConfig: %v", c.serverName, err)
		}
		ch, err := client.ClientHello()
		if err != nil {
			t.Fatalf("%q: ClientHello: %v", c.serverName, err)
		}
		got, ok := serverNameOf(t, clientHelloExtensions(t, ch))
		if ok != (c.want != "") || got != c.want {
			t.Errorf("ServerName %q: ClientHello SNI = %q (present %t), want %q", c.serverName, got, ok, c.want)
		}

		ch2, err := client.HandleHelloRetryRequest(buildTestHRR(t, []byte("cookie")))
		if err != nil {
			t.Fatalf("%q: HandleHelloRetryRequest: %v", c.serverName, err)
		}
		got2, ok2 := serverNameOf(t, clientHelloExtensions(t, ch2))
		if ok2 != ok || got2 != got {
			t.Errorf("ServerName %q: CH2 SNI = %q (present %t), want CH1's %q (%t)", c.serverName, got2, ok2, got, ok)
		}
	}
}

// TestServerHandshake_RecordsServerName: the server keeps the ClientHello's
// host_name (one trailing dot removed) for the ticket binding, and rejects
// malformed server_name extensions instead of resuming against a name it did
// not understand.
func TestServerHandshake_RecordsServerName(t *testing.T) {
	dcid := []byte{0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58}
	cert, serverKey := generateTestSM2Cert(t)

	newServer := func() *ServerHandshaker {
		s, err := NewServerHandshakerWithConfig(ServerConfig{DCID: dcid, Certificate: cert, PrivateKey: serverKey})
		if err != nil {
			t.Fatalf("NewServerHandshakerWithConfig: %v", err)
		}
		return s
	}

	client, err := NewClientHandshakerWithConfig(ClientConfig{DCID: dcid, ServerName: "example.com", InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("NewClientHandshakerWithConfig: %v", err)
	}
	ch, err := client.ClientHello()
	if err != nil {
		t.Fatalf("ClientHello: %v", err)
	}
	server := newServer()
	if err := server.HandleClientHello(ch); err != nil {
		t.Fatalf("HandleClientHello: %v", err)
	}
	if got := server.ServerName(); got != "example.com" {
		t.Fatalf("ServerName = %q, want example.com", got)
	}

	// A single trailing dot is ignored, as in crypto/tls.
	dotted, err := marshalServerNameExtension("example.com.")
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	_, body, _, err := ReadHandshakeMessage(ch)
	if err != nil {
		t.Fatalf("read ClientHello: %v", err)
	}
	var msg clientHelloMsg
	if err := msg.unmarshalBody(body); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	msg.Extensions = append([]extension{{Type: extensionTypeServerName, Data: dotted}}, msg.Extensions...)
	dottedCH, err := marshalHandshakeMessage(&msg)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	server = newServer()
	if err := server.HandleClientHello(dottedCH); err != nil {
		t.Fatalf("HandleClientHello (trailing dot): %v", err)
	}
	if got := server.ServerName(); got != "example.com" {
		t.Fatalf("ServerName with trailing dot = %q, want example.com", got)
	}

	for name, data := range map[string][]byte{
		"two host_name entries": func() []byte {
			b, _ := marshalServerNameExtension("a.example")
			b2, _ := marshalServerNameExtension("b.example")
			// server_name_list with two entries: lengths re-computed.
			out := []byte{0, byte(len(b) + len(b2) - 2)}
			return append(append(out, b[2:]...), b2[2:]...)
		}(),
		"empty hostname":         {0x00, 0x03, 0x00, 0x00, 0x00},
		"unsupported type":       {0x00, 0x05, 0x01, 0x00, 0x02, 'x', 'y'},
		"length mismatch":        {0x00, 0x06, 0x00, 0x00, 0x02, 'x', 'y'},
		"truncated list":         {0x00},
		"truncates its name":     {0x00, 0x08, 0x00, 0x00, 0x05, 'x'},
		"list shorter than body": {0x00, 0x05, 0x00, 0x00, 0x02, 'x', 'y', 'z'},
	} {
		msg.Extensions = append([]extension{{Type: extensionTypeServerName, Data: data}}, clientHelloExtensions(t, ch)...)
		bad, err := marshalHandshakeMessage(&msg)
		if err != nil {
			t.Fatalf("%s: marshal: %v", name, err)
		}
		server := newServer()
		if err := server.HandleClientHello(bad); err == nil {
			t.Errorf("%s: HandleClientHello accepted a malformed server_name", name)
		}
	}
}

// TestResumption_BindingGuardsPSKSelection: the server selects the PSK only
// when the resuming ClientHello carries the ticket's server_name and ALPN.
func TestResumption_BindingGuardsPSKSelection(t *testing.T) {
	dcid := []byte{0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68}
	cert, serverKey := generateTestSM2Cert(t)
	psk := bytes.Repeat([]byte{0x7E}, sm3.Size)
	tek := bytes.Repeat([]byte{0x3D}, SessionTicketKeyLen)

	for _, c := range []struct {
		name       string
		ticket     TicketBinding
		clientSNI  string
		clientALPN []string
		serverALPN []string
		wantPSK    bool
	}{
		{"same SNI and ALPN", TicketBinding{ServerName: "a.example", ALPN: "h3"}, "a.example", []string{"h3"}, []string{"h3"}, true},
		{"session without SNI or ALPN", TicketBinding{}, "", nil, nil, true},
		{"other virtual host", TicketBinding{ServerName: "a.example", ALPN: "h3"}, "b.example", []string{"h3"}, []string{"h3"}, false},
		{"SNI added to an SNI-less session", TicketBinding{}, "a.example", nil, nil, false},
		{"SNI dropped from a bound session", TicketBinding{ServerName: "a.example"}, "", nil, nil, false},
		{"other ALPN protocol", TicketBinding{ServerName: "a.example", ALPN: "h3"}, "a.example", []string{"h2"}, []string{"h3", "h2"}, false},
		{"ALPN added to an ALPN-less session", TicketBinding{ServerName: "a.example"}, "a.example", []string{"h3"}, []string{"h3"}, false},
	} {
		identity, err := EncryptSessionTicketWithData(tek, psk, 0, testTicketLifetime, nil, c.ticket)
		if err != nil {
			t.Fatalf("%s: encrypt ticket: %v", c.name, err)
		}
		client, err := NewClientHandshakerWithConfig(ClientConfig{
			DCID: dcid, ServerName: c.clientSNI, InsecureSkipVerify: true, NextProtos: c.clientALPN,
			ResumptionPSK: psk, ResumptionIdentity: identity, ResumptionObfuscatedTicketAge: 1,
		})
		if err != nil {
			t.Fatalf("%s: NewClientHandshakerWithConfig: %v", c.name, err)
		}
		ch, err := client.ClientHello()
		if err != nil {
			t.Fatalf("%s: ClientHello: %v", c.name, err)
		}
		server, err := NewServerHandshakerWithConfig(ServerConfig{
			DCID: dcid, Certificate: cert, PrivateKey: serverKey, NextProtos: c.serverALPN,
			SessionTicketKeys: func() [][]byte { return [][]byte{tek} },
		})
		if err != nil {
			t.Fatalf("%s: NewServerHandshakerWithConfig: %v", c.name, err)
		}
		if err := server.HandleClientHello(ch); err != nil {
			t.Fatalf("%s: HandleClientHello: %v", c.name, err)
		}
		if got := server.resumptionSelectedPSK != nil; got != c.wantPSK {
			t.Errorf("%s: PSK selected = %t, want %t", c.name, got, c.wantPSK)
		}
	}
}

// TestResumption_IssuedTicketCarriesBinding: a ticket the server issues is
// bound to the SNI and ALPN of the session it was issued for, so it can be
// presented on the next connection and nowhere else.
func TestResumption_IssuedTicketCarriesBinding(t *testing.T) {
	dcid := []byte{0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78}
	cert, serverKey := generateTestSM2Cert(t)
	roots := smx509.NewCertPool()
	roots.AddCert(cert)
	tek := bytes.Repeat([]byte{0x5B}, SessionTicketKeyLen)

	client, err := NewClientHandshakerWithConfig(ClientConfig{
		DCID: dcid, ServerName: "localhost", Roots: roots, NextProtos: []string{"h3"},
	})
	if err != nil {
		t.Fatalf("NewClientHandshakerWithConfig: %v", err)
	}
	server, err := NewServerHandshakerWithConfig(ServerConfig{
		DCID: dcid, Certificate: cert, PrivateKey: serverKey, NextProtos: []string{"h3"},
		SessionTicketKeys: func() [][]byte { return [][]byte{tek} },
	})
	if err != nil {
		t.Fatalf("NewServerHandshakerWithConfig: %v", err)
	}

	ch, err := client.ClientHello()
	if err != nil {
		t.Fatalf("ClientHello: %v", err)
	}
	if err := server.HandleClientHello(ch); err != nil {
		t.Fatalf("HandleClientHello: %v", err)
	}
	sh, ee, certMsg, cv, fin, err := server.ServerFlight()
	if err != nil {
		t.Fatalf("ServerFlight: %v", err)
	}
	if err := client.HandleServerFlight(sh, ee, certMsg, cv, fin); err != nil {
		t.Fatalf("HandleServerFlight: %v", err)
	}
	cf, err := client.ClientFinished()
	if err != nil {
		t.Fatalf("ClientFinished: %v", err)
	}
	if err := server.HandleClientFinished(cf); err != nil {
		t.Fatalf("HandleClientFinished: %v", err)
	}

	nst, err := server.NewSessionTicketWithData(testTicketLifetime, []byte("params"))
	if err != nil {
		t.Fatalf("NewSessionTicketWithData: %v", err)
	}
	_, body, _, err := ReadHandshakeMessage(nst)
	if err != nil {
		t.Fatalf("read NewSessionTicket: %v", err)
	}
	var msg newSessionTicketMsg
	if err := msg.unmarshalBody(body); err != nil {
		t.Fatalf("unmarshal NewSessionTicket: %v", err)
	}
	_, appData, _, binding, err := DecryptSessionTicketWithData([][]byte{tek}, msg.Ticket)
	if err != nil {
		t.Fatalf("DecryptSessionTicketWithData: %v", err)
	}
	if binding != (TicketBinding{ServerName: "localhost", ALPN: "h3"}) {
		t.Fatalf("issued ticket binding = %+v, want {localhost h3}", binding)
	}
	if !bytes.Equal(appData, []byte("params")) {
		t.Fatalf("issued ticket appData = %q, want params", appData)
	}
}

// TestEarlyDataAcceptor_ReceivesTicketAppData: the acceptor is handed the
// ticket's application data so it can validate what the 0-RTT would run under.
func TestEarlyDataAcceptor_ReceivesTicketAppData(t *testing.T) {
	dcid := []byte{0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88}
	cert, serverKey := generateTestSM2Cert(t)
	psk := bytes.Repeat([]byte{0x4F}, sm3.Size)
	tek := bytes.Repeat([]byte{0x2C}, SessionTicketKeyLen)
	saved := []byte("saved-transport-parameters")

	identity, err := EncryptSessionTicketWithData(tek, psk, 0, testTicketLifetime, saved, TicketBinding{})
	if err != nil {
		t.Fatalf("encrypt ticket: %v", err)
	}
	client, err := NewClientHandshakerWithConfig(ClientConfig{
		DCID: dcid, InsecureSkipVerify: true,
		ResumptionPSK: psk, ResumptionIdentity: identity, ResumptionObfuscatedTicketAge: 1, EarlyData: true,
	})
	if err != nil {
		t.Fatalf("NewClientHandshakerWithConfig: %v", err)
	}
	ch, err := client.ClientHello()
	if err != nil {
		t.Fatalf("ClientHello: %v", err)
	}

	var gotPSK, gotAppData []byte
	var gotAge time.Duration
	server, err := NewServerHandshakerWithConfig(ServerConfig{
		DCID: dcid, Certificate: cert, PrivateKey: serverKey,
		SessionTicketKeys: func() [][]byte { return [][]byte{tek} },
		AllowEarlyData:    true,
		EarlyDataAcceptor: func(psk, appData []byte, realAge time.Duration) bool {
			gotPSK, gotAppData, gotAge = psk, appData, realAge
			return true
		},
	})
	if err != nil {
		t.Fatalf("NewServerHandshakerWithConfig: %v", err)
	}
	if err := server.HandleClientHello(ch); err != nil {
		t.Fatalf("HandleClientHello: %v", err)
	}
	if !bytes.Equal(gotPSK, psk) || !bytes.Equal(gotAppData, saved) {
		t.Fatalf("acceptor got psk=%t appData=%q, want the ticket's psk and %q", bytes.Equal(gotPSK, psk), gotAppData, saved)
	}
	if gotAge <= 0 {
		t.Fatalf("acceptor got realAge %v, want a positive age (obfuscated 1 − age_add 0)", gotAge)
	}
}
