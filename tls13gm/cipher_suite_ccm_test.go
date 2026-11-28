package tls13gm

// TLS_SM4_CCM_SM3 is a registered identifier only: the engine negotiates
// TLS_SM4_GCM_SM3 and refuses a peer that offers or selects anything else.

import (
	"strings"
	"testing"

	"github.com/iuboy/pollux-go/smx509"
)

func TestCCMSuiteIsNotNegotiable(t *testing.T) {
	dcid := []byte{0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8}
	cert, serverKey := generateTestSM2Cert(t)
	roots := smx509.NewCertPool()
	roots.AddCert(cert)
	newPair := func(t *testing.T) (*ClientHandshaker, *ServerHandshaker) {
		t.Helper()
		client, err := NewClientHandshakerWithConfig(ClientConfig{
			DCID: dcid, ServerName: "localhost", Roots: roots, NextProtos: []string{"h3"},
		})
		if err != nil {
			t.Fatalf("NewClientHandshakerWithConfig: %v", err)
		}
		server, err := NewServerHandshakerWithConfig(ServerConfig{
			DCID: dcid, Certificate: cert, PrivateKey: serverKey, NextProtos: []string{"h3"},
		})
		if err != nil {
			t.Fatalf("NewServerHandshakerWithConfig: %v", err)
		}
		return client, server
	}

	t.Run("server refuses a ClientHello offering only CCM", func(t *testing.T) {
		client, server := newPair(t)
		ch, err := client.ClientHello()
		if err != nil {
			t.Fatalf("ClientHello: %v", err)
		}
		_, body, _, err := ReadHandshakeMessage(ch)
		if err != nil {
			t.Fatal(err)
		}
		var msg clientHelloMsg
		if err := msg.unmarshalBody(body); err != nil {
			t.Fatal(err)
		}
		msg.CipherSuites = []uint16{TLS_SM4_CCM_SM3}
		offeringCCM, err := marshalHandshakeMessage(&msg)
		if err != nil {
			t.Fatal(err)
		}
		err = server.HandleClientHello(offeringCCM)
		if err == nil || !strings.Contains(err.Error(), "TLS_SM4_GCM_SM3") {
			t.Fatalf("HandleClientHello with only TLS_SM4_CCM_SM3 offered: %v; want a refusal naming TLS_SM4_GCM_SM3", err)
		}
	})

	t.Run("client refuses a ServerHello selecting CCM", func(t *testing.T) {
		client, server := newPair(t)
		ch, err := client.ClientHello()
		if err != nil {
			t.Fatalf("ClientHello: %v", err)
		}
		if err := server.HandleClientHello(ch); err != nil {
			t.Fatalf("server HandleClientHello: %v", err)
		}
		sh, _, _, _, _, err := server.ServerFlight()
		if err != nil {
			t.Fatalf("ServerFlight: %v", err)
		}
		_, body, _, err := ReadHandshakeMessage(sh)
		if err != nil {
			t.Fatal(err)
		}
		var msg serverHelloMsg
		if err := msg.unmarshalBody(body); err != nil {
			t.Fatal(err)
		}
		msg.CipherSuite = TLS_SM4_CCM_SM3
		selectingCCM, err := marshalHandshakeMessage(&msg)
		if err != nil {
			t.Fatal(err)
		}
		err = client.HandleServerHello(selectingCCM)
		if err == nil || !strings.Contains(err.Error(), "expected TLS_SM4_GCM_SM3") {
			t.Fatalf("HandleServerHello with TLS_SM4_CCM_SM3 selected: %v; want a refusal", err)
		}
	})
}
