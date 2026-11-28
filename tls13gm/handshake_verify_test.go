package tls13gm

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/iuboy/pollux-go/sm2"
	"github.com/iuboy/pollux-go/smx509"
)

// runServerFlight drives the client's ClientHello, feeds it to a fresh server,
// and returns the resulting server flight. Calling client.ClientHello() here
// records the message in the client's transcript, keeping both sides in lockstep
// so CertificateVerify verifies when the client later consumes the flight.
func runServerFlight(t *testing.T, dcid []byte, cert *x509.Certificate, serverKey *sm2.PrivateKey, client *ClientHandshaker) (sh, ee, certMsg, cv, fin []byte) {
	t.Helper()
	ch, err := client.ClientHello()
	if err != nil {
		t.Fatalf("client ClientHello: %v", err)
	}
	server, err := NewServerHandshakerWithConfig(ServerConfig{DCID: dcid, Certificate: cert, PrivateKey: serverKey})
	if err != nil {
		t.Fatalf("NewServerHandshakerWithConfig: %v", err)
	}
	if err := server.HandleClientHello(ch); err != nil {
		t.Fatalf("server HandleClientHello: %v", err)
	}
	sh, ee, certMsg, cv, fin, err = server.ServerFlight()
	if err != nil {
		t.Fatalf("ServerFlight: %v", err)
	}
	return sh, ee, certMsg, cv, fin
}

// TestClientHandshake_PKIVerification_Succeeds verifies that a client configured
// with a trusted root pool and matching hostname completes the handshake.
func TestClientHandshake_PKIVerification_Succeeds(t *testing.T) {
	dcid := []byte{0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8}
	cert, serverKey := generateTestSM2Cert(t)

	roots := smx509.NewCertPool()
	roots.AddCert(cert)

	client, err := NewClientHandshakerWithConfig(ClientConfig{
		DCID:       dcid,
		ServerName: "localhost",
		Roots:      roots,
	})
	if err != nil {
		t.Fatalf("NewClientHandshakerWithConfig: %v", err)
	}

	sh, ee, certMsg, cv, fin := runServerFlight(t, dcid, cert, serverKey, client)
	if err := client.HandleServerFlight(sh, ee, certMsg, cv, fin); err != nil {
		t.Fatalf("HandleServerFlight with valid PKI failed: %v", err)
	}
}

// TestClientHandshake_RejectsMissingRoots verifies the fail-closed guarantee:
// omitting Roots (without InsecureSkipVerify) is rejected at construction.
func TestClientHandshake_RejectsMissingRoots(t *testing.T) {
	_, err := NewClientHandshakerWithConfig(ClientConfig{
		DCID:       []byte{0x01, 0x02, 0x03, 0x04},
		ServerName: "localhost",
		// Roots intentionally nil, InsecureSkipVerify false
	})
	if err == nil {
		t.Fatal("expected error when Roots is nil and InsecureSkipVerify is false")
	}
}

// TestClientHandshake_RejectsHostnameMismatch verifies a hostname that does not
// match the leaf's SAN is rejected during HandleServerFlight.
func TestClientHandshake_RejectsHostnameMismatch(t *testing.T) {
	dcid := []byte{0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8}
	cert, serverKey := generateTestSM2Cert(t)

	roots := smx509.NewCertPool()
	roots.AddCert(cert)

	client, err := NewClientHandshakerWithConfig(ClientConfig{
		DCID:       dcid,
		ServerName: "evil.example.com",
		Roots:      roots,
	})
	if err != nil {
		t.Fatalf("NewClientHandshakerWithConfig: %v", err)
	}

	sh, ee, certMsg, cv, fin := runServerFlight(t, dcid, cert, serverKey, client)
	if err := client.HandleServerFlight(sh, ee, certMsg, cv, fin); err == nil {
		t.Fatal("client accepted a hostname mismatch")
	}
}

// TestClientHandshake_RejectsExpiredCert verifies an expired leaf is rejected.
func TestClientHandshake_RejectsExpiredCert(t *testing.T) {
	dcid := []byte{0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8}

	priv, err := sm2.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate SM2 key: %v", err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "expired pollux-go test"},
		NotBefore:    time.Now().Add(-48 * time.Hour),
		NotAfter:     time.Now().Add(-24 * time.Hour), // expired yesterday
		KeyUsage:     x509.KeyUsageDigitalSignature,
		DNSNames:     []string{"localhost"},
	}
	der, err := smx509.CreateCertificate(tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create expired certificate: %v", err)
	}
	cert, err := smx509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse expired certificate: %v", err)
	}

	roots := smx509.NewCertPool()
	roots.AddCert(cert)

	client, err := NewClientHandshakerWithConfig(ClientConfig{
		DCID:       dcid,
		ServerName: "localhost",
		Roots:      roots,
	})
	if err != nil {
		t.Fatalf("NewClientHandshakerWithConfig: %v", err)
	}

	sh, ee, certMsg, cv, fin := runServerFlight(t, dcid, cert, priv, client)
	if err := client.HandleServerFlight(sh, ee, certMsg, cv, fin); err == nil {
		t.Fatal("client accepted an expired certificate")
	}
}

// TestClientHandshake_RejectsUntrustedRoot verifies a self-signed leaf not in
// the Roots pool is rejected (defense against trusting arbitrary self-signed
// certs even when Roots is configured).
func TestClientHandshake_RejectsUntrustedRoot(t *testing.T) {
	dcid := []byte{0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8}
	cert, serverKey := generateTestSM2Cert(t)

	// Roots is non-empty but holds a DIFFERENT self-signed cert, not the peer's.
	decoy, _ := generateTestSM2Cert(t)
	roots := smx509.NewCertPool()
	roots.AddCert(decoy)

	client, err := NewClientHandshakerWithConfig(ClientConfig{
		DCID:       dcid,
		ServerName: "localhost",
		Roots:      roots,
	})
	if err != nil {
		t.Fatalf("NewClientHandshakerWithConfig: %v", err)
	}

	sh, ee, certMsg, cv, fin := runServerFlight(t, dcid, cert, serverKey, client)
	if err := client.HandleServerFlight(sh, ee, certMsg, cv, fin); err == nil {
		t.Fatal("client accepted a certificate with no chain to a trusted root")
	}
}

// TestClientHandshake_VerifyPeerCertificate verifies the pinning hook is
// invoked and can reject a peer even when chain verification would pass.
func TestClientHandshake_VerifyPeerCertificate(t *testing.T) {
	dcid := []byte{0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8}
	cert, serverKey := generateTestSM2Cert(t)

	roots := smx509.NewCertPool()
	roots.AddCert(cert)

	pinned := errors.New("pin mismatch")
	client, err := NewClientHandshakerWithConfig(ClientConfig{
		DCID:                  dcid,
		ServerName:            "localhost",
		Roots:                 roots,
		VerifyPeerCertificate: func(rawCerts [][]byte) error { return pinned },
	})
	if err != nil {
		t.Fatalf("NewClientHandshakerWithConfig: %v", err)
	}

	sh, ee, certMsg, cv, fin := runServerFlight(t, dcid, cert, serverKey, client)
	err = client.HandleServerFlight(sh, ee, certMsg, cv, fin)
	if !errors.Is(err, pinned) {
		t.Fatalf("expected pin mismatch error, got %v", err)
	}
}

// TestClientHandshake_VerifyPeerCertificateCannotReplaceRoots: a callback
// combined with nil Roots used to skip PKI verification entirely (an implicit
// "pinning mode"). The callback is additive, so that combination is rejected
// at construction.
func TestClientHandshake_VerifyPeerCertificateCannotReplaceRoots(t *testing.T) {
	_, err := NewClientHandshakerWithConfig(ClientConfig{
		DCID:       []byte{0x01, 0x02, 0x03, 0x04},
		ServerName: "localhost",
		// Roots intentionally nil, InsecureSkipVerify false
		VerifyPeerCertificate: func(rawCerts [][]byte) error { return nil },
	})
	if err == nil {
		t.Fatal("nil Roots with VerifyPeerCertificate was accepted without InsecureSkipVerify")
	}
}

// TestClientHandshake_PinningMode: InsecureSkipVerify plus a fail-closed
// VerifyPeerCertificate is how crypto/tls expresses pinning, and it is the
// only way to skip PKI here. The callback is then the sole trust decision: a
// rejecting callback fails the handshake, an accepting one completes it with
// no Roots configured.
func TestClientHandshake_PinningMode(t *testing.T) {
	dcid := []byte{0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8}
	cert, serverKey := generateTestSM2Cert(t)

	for _, c := range []struct {
		name   string
		pinErr error
		wantOK bool
	}{
		{"callback rejects", errors.New("pin mismatch"), false},
		{"callback accepts", nil, true},
	} {
		var seen []byte
		client, err := NewClientHandshakerWithConfig(ClientConfig{
			DCID:               dcid,
			ServerName:         "localhost",
			InsecureSkipVerify: true,
			VerifyPeerCertificate: func(rawCerts [][]byte) error {
				if len(rawCerts) != 1 {
					return errors.New("unexpected chain length")
				}
				seen = rawCerts[0]
				return c.pinErr
			},
		})
		if err != nil {
			t.Fatalf("%s: NewClientHandshakerWithConfig: %v", c.name, err)
		}

		sh, ee, certMsg, cv, fin := runServerFlight(t, dcid, cert, serverKey, client)
		err = client.HandleServerFlight(sh, ee, certMsg, cv, fin)
		if !bytes.Equal(seen, cert.Raw) {
			t.Errorf("%s: callback saw %d bytes of certificate, want the %d-byte leaf", c.name, len(seen), len(cert.Raw))
		}
		switch {
		case c.wantOK && err != nil:
			t.Errorf("%s: handshake failed although the pin accepted: %v", c.name, err)
		case !c.wantOK && !errors.Is(err, c.pinErr):
			t.Errorf("%s: handshake err = %v, want the pin error", c.name, err)
		}
	}
}

// TestClientHandshake_VerifyPeerCertificateNotCalledWhenChainFails: with
// Roots set the callback only ever adds restrictions — a chain that does not
// verify fails before the callback runs.
func TestClientHandshake_VerifyPeerCertificateNotCalledWhenChainFails(t *testing.T) {
	dcid := []byte{0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28}
	cert, serverKey := generateTestSM2Cert(t)
	decoy, _ := generateTestSM2Cert(t)
	roots := smx509.NewCertPool()
	roots.AddCert(decoy)

	called := false
	client, err := NewClientHandshakerWithConfig(ClientConfig{
		DCID:       dcid,
		ServerName: "localhost",
		Roots:      roots,
		VerifyPeerCertificate: func(rawCerts [][]byte) error {
			called = true
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewClientHandshakerWithConfig: %v", err)
	}

	sh, ee, certMsg, cv, fin := runServerFlight(t, dcid, cert, serverKey, client)
	if err := client.HandleServerFlight(sh, ee, certMsg, cv, fin); err == nil {
		t.Fatal("client accepted a chain that does not lead to a trusted root")
	}
	if called {
		t.Fatal("VerifyPeerCertificate ran although chain verification failed")
	}
}

// TestClientHandshake_RejectsNonSM2SignedChain: the client offers exactly one
// signature algorithm (sm2sigsm3), so a certificate signed with anything else
// is rejected at the Certificate step with an error naming the algorithm —
// not later at CertificateVerify with a misleading signature failure.
func TestClientHandshake_RejectsNonSM2SignedChain(t *testing.T) {
	dcid := []byte{0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38}

	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-256 key: %v", err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "non-SM2 leaf"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &p256Key.PublicKey, p256Key)
	if err != nil {
		t.Fatalf("create P-256 certificate: %v", err)
	}
	// The leaf anchors itself, so PKI verification would pass on its own: the
	// signature-algorithm check has to be what stops it.
	leaf, err := smx509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse P-256 certificate: %v", err)
	}
	roots := smx509.NewCertPool()
	roots.AddCert(leaf)

	client, err := NewClientHandshakerWithConfig(ClientConfig{DCID: dcid, ServerName: "localhost", Roots: roots})
	if err != nil {
		t.Fatalf("NewClientHandshakerWithConfig: %v", err)
	}
	if _, err := client.ClientHello(); err != nil {
		t.Fatalf("ClientHello: %v", err)
	}

	// Drive the client to the Certificate step by hand: the GM server handshaker
	// only signs with SM2, so the non-SM2 chain has to be fed in directly.
	serverKey, err := generateCurveSM2KeyPair()
	if err != nil {
		t.Fatalf("generate server key: %v", err)
	}
	serverPub, ok := serverKey.Public().(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("server public key type %T", serverKey.Public())
	}
	point := sm2.MarshalUncompressed(serverPub)
	keyShare := []byte{byte(curveSM2 >> 8), byte(curveSM2), byte(len(point) >> 8), byte(len(point))}
	keyShare = append(keyShare, point...)
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		t.Fatalf("random: %v", err)
	}
	shBytes, err := marshalHandshakeMessage(&serverHelloMsg{
		LegacyVersion: uint16(versionTLS12),
		Random:        random,
		CipherSuite:   TLS_SM4_GCM_SM3,
		Extensions: []extension{
			{Type: extensionTypeSupportedVersions, Data: []byte{0x03, 0x04}},
			{Type: extensionTypeKeyShare, Data: keyShare},
		},
	})
	if err != nil {
		t.Fatalf("marshal ServerHello: %v", err)
	}
	if err := client.HandleServerHello(shBytes); err != nil {
		t.Fatalf("HandleServerHello: %v", err)
	}
	eeBytes, err := marshalHandshakeMessage(&encryptedExtensionsMsg{})
	if err != nil {
		t.Fatalf("marshal EncryptedExtensions: %v", err)
	}
	if err := client.HandleEncryptedExtensions(eeBytes); err != nil {
		t.Fatalf("HandleEncryptedExtensions: %v", err)
	}
	certBytes, err := marshalHandshakeMessage(&certificateMsg{
		CertificateList: []certificateEntry{{Certificate: der}},
	})
	if err != nil {
		t.Fatalf("marshal Certificate: %v", err)
	}
	err = client.HandleCertificate(certBytes)
	if err == nil || !strings.Contains(err.Error(), "signed with") {
		t.Fatalf("HandleCertificate err = %v, want a signature-algorithm rejection", err)
	}
}
