package tls13gm

// Fuzz targets for the parsers that consume peer-controlled bytes. They run
// as ordinary tests over the seed corpus in every `go test`; the nightly
// workflow (.github/workflows/fuzz.yml) fuzzes them for real.

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/iuboy/pollux-go/sm2"
	"github.com/iuboy/pollux-go/sm3"
	"github.com/iuboy/pollux-go/smx509"
)

var fuzzMessageCtors = []func() handshakeMessage{
	func() handshakeMessage { return &clientHelloMsg{} },
	func() handshakeMessage { return &serverHelloMsg{} },
	func() handshakeMessage { return &encryptedExtensionsMsg{} },
	func() handshakeMessage { return &certificateMsg{} },
	func() handshakeMessage { return &certificateVerifyMsg{} },
	func() handshakeMessage { return &finishedMsg{} },
	func() handshakeMessage { return &newSessionTicketMsg{} },
}

// FuzzHandshakeMessageUnmarshal drives every handshake message body parser.
func FuzzHandshakeMessageUnmarshal(f *testing.F) {
	for i, ctor := range fuzzMessageCtors {
		if body, err := ctor().marshalBody(); err == nil {
			f.Add(byte(i), body)
		}
		f.Add(byte(i), []byte{})
	}
	f.Fuzz(func(t *testing.T, kind byte, data []byte) {
		_ = fuzzMessageCtors[int(kind)%len(fuzzMessageCtors)]().unmarshalBody(data)
	})
}

var (
	fuzzDCID       = []byte("fuzz-dcid-16byte")
	fuzzTicketKey  = bytes.Repeat([]byte{0xF3}, SessionTicketKeyLen)
	fuzzOtherKey   = bytes.Repeat([]byte{0xF4}, SessionTicketKeyLen)
	fuzzPSK        = bytes.Repeat([]byte{0xF2}, sm3.Size)
	fuzzALPN       = []string{"h3"}
	fuzzServerName = "example.com"
)

// fuzzResumption returns a PSK and a ticket for it, bound to fuzzServerName
// and fuzzALPN, carrying appData.
func fuzzResumption(f *testing.F, appData []byte) ([]byte, []byte) {
	f.Helper()
	identity, err := EncryptSessionTicketWithData(fuzzTicketKey, fuzzPSK, 7, 3600, appData,
		TicketBinding{ServerName: fuzzServerName, ALPN: fuzzALPN[0]})
	if err != nil {
		f.Fatalf("encrypt fuzz ticket: %v", err)
	}
	return fuzzPSK, identity
}

// addClientHelloSeeds registers real ClientHellos: plain, with SNI + ALPN, and
// a resumption/0-RTT one with every extension populated.
func addClientHelloSeeds(f *testing.F) {
	f.Helper()
	psk, identity := fuzzResumption(f, []byte("saved-parameters"))
	for _, cfg := range []ClientConfig{
		{DCID: fuzzDCID, InsecureSkipVerify: true},
		{DCID: fuzzDCID, ServerName: fuzzServerName, InsecureSkipVerify: true, NextProtos: fuzzALPN},
		{
			DCID: fuzzDCID, ServerName: fuzzServerName, InsecureSkipVerify: true, NextProtos: fuzzALPN,
			TransportParameters:           []byte{0x00, 0x04, 0x00, 0x01, 0x00, 0x02},
			ResumptionPSK:                 psk,
			ResumptionIdentity:            identity,
			ResumptionObfuscatedTicketAge: 5000,
			EarlyData:                     true,
		},
	} {
		client, err := NewClientHandshakerWithConfig(cfg)
		if err != nil {
			f.Fatalf("NewClientHandshakerWithConfig: %v", err)
		}
		ch, err := client.ClientHello()
		if err != nil {
			f.Fatalf("ClientHello: %v", err)
		}
		f.Add(ch)
	}
}

// FuzzClientHelloExtensions composes every ClientHello extension parser with
// the binder-transcript reconstruction on whatever parses as a ClientHello.
func FuzzClientHelloExtensions(f *testing.F) {
	addClientHelloSeeds(f)
	f.Fuzz(func(t *testing.T, ch []byte) {
		_, body, _, err := ReadHandshakeMessage(ch)
		if err != nil {
			t.Skip()
		}
		var msg clientHelloMsg
		if err := msg.unmarshalBody(body); err != nil {
			t.Skip()
		}
		if data := findExtension(msg.Extensions, extensionTypeServerName); data != nil {
			_, _ = parseServerNameExtension(data)
		}
		if data := findExtension(msg.Extensions, extensionTypeALPN); data != nil {
			_, _ = parseALPNExtension(data)
		}
		if data := findExtension(msg.Extensions, extensionTypeCookie); data != nil {
			_, _ = parseCookieExtension(data)
		}
		for typ, lenSize := range map[uint16]int{
			extensionTypeSupportedVersions:   1,
			extensionTypeSignatureAlgorithms: 2,
			extensionTypeSupportedGroups:     2,
		} {
			if data := findExtension(msg.Extensions, typ); data != nil {
				containsUint16List(data, lenSize, 0x0304)
			}
		}
		if data := findExtension(msg.Extensions, extensionTypePSKKeyExchangeModes); data != nil {
			offersPSKDHEKE(data)
		}
		if data := findExtension(msg.Extensions, extensionTypePreSharedKey); data != nil {
			if identities, _, err := parsePreSharedKeyExtension(data); err == nil {
				_, _ = pskBinderTranscript(&msg, identities)
			}
		}
	})
}

var (
	fuzzServerOnce sync.Once
	fuzzServerCert *x509.Certificate
	fuzzServerKey  *sm2.PrivateKey
	fuzzServerErr  error
)

// fuzzServerFixture builds one SM2 certificate for the server-side fuzz
// targets, once per process.
func fuzzServerFixture() (*x509.Certificate, *sm2.PrivateKey, error) {
	fuzzServerOnce.Do(func() {
		key, err := sm2.GenerateKey(rand.Reader)
		if err != nil {
			fuzzServerErr = err
			return
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: "tls13gm fuzz"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(365 * 24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			DNSNames:     []string{"localhost"},
		}
		der, err := smx509.CreateCertificate(tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			fuzzServerErr = err
			return
		}
		cert, err := smx509.ParseCertificate(der)
		if err != nil {
			fuzzServerErr = err
			return
		}
		fuzzServerCert, fuzzServerKey = cert, key
	})
	return fuzzServerCert, fuzzServerKey, fuzzServerErr
}

// FuzzServerHandleClientHello drives the whole server-side ClientHello path
// (capability gate, SNI, ALPN, key share, PSK binder, 0-RTT admission) and,
// for an accepted ClientHello, builds the server flight.
func FuzzServerHandleClientHello(f *testing.F) {
	addClientHelloSeeds(f)
	f.Fuzz(func(t *testing.T, ch []byte) {
		cert, key, err := fuzzServerFixture()
		if err != nil {
			t.Fatal(err)
		}
		server, err := NewServerHandshakerWithConfig(ServerConfig{
			DCID:              fuzzDCID,
			Certificate:       cert,
			PrivateKey:        key,
			NextProtos:        fuzzALPN,
			SessionTicketKeys: func() [][]byte { return [][]byte{fuzzTicketKey} },
			AllowEarlyData:    true,
			EarlyDataAcceptor: func(psk, appData []byte, realAge time.Duration) bool {
				return false
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := server.HandleClientHello(ch); err != nil {
			t.Skip()
		}
		sh, ee, certMsg, cv, fin, err := server.ServerFlight()
		if err != nil {
			t.Fatalf("ServerFlight on an accepted ClientHello: %v", err)
		}
		// ServerHello, EncryptedExtensions and Finished are always sent;
		// Certificate and CertificateVerify are omitted together in PSK mode.
		for i, m := range [][]byte{sh, ee, fin} {
			if len(m) < 4 {
				t.Fatalf("flight message %d is %d bytes", i, len(m))
			}
		}
		if (len(certMsg) == 0) != (len(cv) == 0) {
			t.Fatalf("Certificate (%d bytes) and CertificateVerify (%d bytes) must be sent or omitted together", len(certMsg), len(cv))
		}
	})
}

// FuzzDecryptSessionTicket drives the ticket AEAD and plaintext parser with
// attacker-chosen identities. A declined ticket must return no material.
func FuzzDecryptSessionTicket(f *testing.F) {
	psk, identity := fuzzResumption(f, []byte("saved-parameters"))
	f.Add(identity)
	f.Add(identity[:len(identity)/2])
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, ticket []byte) {
		gotPSK, appData, _, binding, err := DecryptSessionTicketWithData([][]byte{fuzzTicketKey, fuzzOtherKey}, ticket)
		if err != nil {
			if gotPSK != nil || appData != nil || binding != (TicketBinding{}) {
				t.Fatal("a declined ticket returned key material or a binding")
			}
			return
		}
		if !bytes.Equal(gotPSK, psk) || string(appData) != "saved-parameters" ||
			binding != (TicketBinding{ServerName: fuzzServerName, ALPN: fuzzALPN[0]}) {
			t.Fatal("a decryptable ticket yielded material other than the fixture's")
		}
	})
}

// FuzzParseTicketPlaintext: whatever parses as ticket plaintext must split
// into fields that account for every byte of the input.
func FuzzParseTicketPlaintext(f *testing.F) {
	// The AEAD seal hides the plaintext; build an equivalent one directly.
	pt := append([]byte{}, fuzzPSK...)
	pt = binary.BigEndian.AppendUint32(pt, 7)
	pt = binary.BigEndian.AppendUint64(pt, uint64(time.Now().Unix()))
	pt = binary.BigEndian.AppendUint32(pt, 3600)
	const savedParams = "saved-parameters"
	pt = append(pt, savedParams...)
	pt = binary.BigEndian.AppendUint32(pt, uint32(len(savedParams)))
	bind, err := marshalTicketBinding(TicketBinding{ServerName: fuzzServerName, ALPN: fuzzALPN[0]})
	if err != nil {
		f.Fatal(err)
	}
	pt = append(pt, bind...)
	pt = binary.BigEndian.AppendUint16(pt, uint16(len(bind)))
	f.Add(pt)
	f.Fuzz(func(t *testing.T, data []byte) {
		psk, _, _, _, appData, binding, err := parseTicketPlaintext(data)
		if err != nil {
			t.Skip()
		}
		if len(data) < 2 {
			t.Fatal("a 0- or 1-byte input parsed as ticket plaintext")
		}
		bindLen := int(binary.BigEndian.Uint16(data[len(data)-2:]))
		rebind, err := marshalTicketBinding(binding)
		if err != nil || len(rebind) != bindLen {
			t.Fatalf("binding re-encodes to %d bytes (%v), the trailer declares %d", len(rebind), err, bindLen)
		}
		body := data[:len(data)-2-bindLen]
		split := len(body) - 20 - len(appData) // ageAdd(4) + issuedAt(8) + lifetime(4) + appDataLen(4)
		if split != len(psk) {
			t.Fatalf("psk is %d bytes but the split point is %d", len(psk), split)
		}
		if len(appData) > 0 && !bytes.Equal(appData, body[split+16:len(body)-4]) {
			t.Fatal("appData does not match its slice of the input")
		}
	})
}
