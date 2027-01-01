package tls13gm

import (
	"bytes"
	"errors"
	"testing"
)

func TestExtensionVectorRoundTrip(t *testing.T) {
	exts := []extension{
		{Type: extensionTypeSupportedVersions, Data: []byte{0x02, 0x03, 0x03}},
		{Type: extensionTypeKeyShare, Data: bytes.Repeat([]byte{0x11}, 69)},
	}
	enc, err := marshalExtensions(exts)
	if err != nil {
		t.Fatal(err)
	}
	got, n, err := parseExtensions(enc)
	if err != nil {
		t.Fatal(err)
	}
	if n != len(enc) {
		t.Errorf("consumed %d, want %d", n, len(enc))
	}
	if len(got) != len(exts) {
		t.Fatalf("got %d extensions, want %d", len(got), len(exts))
	}
	for i := range exts {
		if got[i].Type != exts[i].Type || !bytes.Equal(got[i].Data, exts[i].Data) {
			t.Errorf("extension %d mismatch", i)
		}
	}
}

// supportedVersionsClient builds the ClientHello supported_versions data:
// a 1-byte-prefixed list of versions.
func supportedVersionsClient() []byte { return []byte{0x02, 0x03, 0x03} }

// keyShareEntry builds a key_share entry vector (ClientHello form): a
// 2-byte-prefixed list of (group | len | key).
func keyShareEntry(group uint16, key []byte) []byte {
	v := make([]byte, 2+4+len(key))
	total := 4 + len(key)
	v[0] = byte(total >> 8)
	v[1] = byte(total)
	v[2] = byte(group >> 8)
	v[3] = byte(group)
	v[4] = byte(len(key) >> 8)
	v[5] = byte(len(key))
	copy(v[6:], key)
	return v
}

func TestClientHello_RoundTrip(t *testing.T) {
	sid := []byte{0xA0, 0xB1, 0xC2, 0xD3}
	key := bytes.Repeat([]byte{0x42}, curveSM2KeySize) // 65 bytes
	orig := &clientHelloMsg{
		LegacyVersion:   uint16(versionTLS13),
		Random:          [32]byte{0x01, 0x02, 0x03},
		LegacySessionID: sid,
		CipherSuites:    []uint16{TLS_SM4_GCM_SM3},
		Extensions: []extension{
			{Type: extensionTypeSupportedVersions, Data: supportedVersionsClient()},
			{Type: extensionTypeSignatureAlgorithms, Data: []byte{0x00, 0x02, byte(SM2SigSM3 >> 8), byte(SM2SigSM3 & 0xff)}},
			{Type: extensionTypeSupportedGroups, Data: []byte{0x00, 0x02, byte(curveSM2 >> 8), byte(curveSM2 & 0xff)}},
			{Type: extensionTypeKeyShare, Data: keyShareEntry(curveSM2, key)},
		},
	}

	full, err := marshalHandshakeMessage(orig)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if full[0] != HandshakeTypeClientHello {
		t.Errorf("header type %d, want %d", full[0], HandshakeTypeClientHello)
	}

	msgType, body, _, err := ReadHandshakeMessage(full)
	if err != nil {
		t.Fatalf("read header: %v", err)
	}
	if msgType != HandshakeTypeClientHello {
		t.Fatalf("type %d", msgType)
	}

	var got clientHelloMsg
	if err := got.unmarshalBody(body); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.LegacyVersion != orig.LegacyVersion {
		t.Errorf("version %x", got.LegacyVersion)
	}
	if !bytes.Equal(got.Random[:], orig.Random[:]) {
		t.Error("random mismatch")
	}
	if !bytes.Equal(got.LegacySessionID, orig.LegacySessionID) {
		t.Error("session id mismatch")
	}
	if len(got.CipherSuites) != 1 || got.CipherSuites[0] != TLS_SM4_GCM_SM3 {
		t.Errorf("cipher suites %v", got.CipherSuites)
	}
	if len(got.Extensions) != len(orig.Extensions) {
		t.Fatalf("extensions %d", len(got.Extensions))
	}
	ks := findExtension(got.Extensions, extensionTypeKeyShare)
	if ks == nil || !bytes.Contains(ks, key) {
		t.Error("key_share not recovered")
	}
}

func TestServerHello_RoundTrip(t *testing.T) {
	sid := []byte{0x11, 0x22}
	key := bytes.Repeat([]byte{0x55}, curveSM2KeySize)
	orig := &serverHelloMsg{
		LegacyVersion:   uint16(versionTLS13),
		Random:          [32]byte{0xDE, 0xAD},
		LegacySessionID: sid,
		CipherSuite:     TLS_SM4_GCM_SM3,
		Extensions: []extension{
			{Type: extensionTypeSupportedVersions, Data: []byte{0x03, 0x03}},
			{Type: extensionTypeKeyShare, Data: keyShareEntry(curveSM2, key)},
		},
	}
	full, err := marshalHandshakeMessage(orig)
	if err != nil {
		t.Fatal(err)
	}
	_, body, _, err := ReadHandshakeMessage(full)
	if err != nil {
		t.Fatal(err)
	}
	var got serverHelloMsg
	if err := got.unmarshalBody(body); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.CipherSuite != TLS_SM4_GCM_SM3 {
		t.Errorf("cipher %x", got.CipherSuite)
	}
	if !bytes.Equal(got.LegacySessionID, sid) {
		t.Error("session id mismatch")
	}
	ks := findExtension(got.Extensions, extensionTypeKeyShare)
	if ks == nil || !bytes.Contains(ks, key) {
		t.Error("key_share not recovered")
	}
}

func TestEncryptedExtensions_RoundTrip(t *testing.T) {
	for _, exts := range [][]extension{
		nil, // empty (common minimal case)
		{{Type: extensionTypeALPN, Data: []byte{0x00, 0x03, 0x02, 'h', '2'}}},
	} {
		orig := &encryptedExtensionsMsg{Extensions: exts}
		full, err := marshalHandshakeMessage(orig)
		if err != nil {
			t.Fatal(err)
		}
		_, body, _, err := ReadHandshakeMessage(full)
		if err != nil {
			t.Fatal(err)
		}
		var got encryptedExtensionsMsg
		if err := got.unmarshalBody(body); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if len(got.Extensions) != len(exts) {
			t.Errorf("extensions %d, want %d", len(got.Extensions), len(exts))
		}
	}
}

func TestFinished_RoundTrip(t *testing.T) {
	verify := bytes.Repeat([]byte{0x7A}, 32) // HMAC-SM3 output size
	orig := &finishedMsg{VerifyData: verify}
	full, err := marshalHandshakeMessage(orig)
	if err != nil {
		t.Fatal(err)
	}
	_, body, _, err := ReadHandshakeMessage(full)
	if err != nil {
		t.Fatal(err)
	}
	var got finishedMsg
	if err := got.unmarshalBody(body); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !bytes.Equal(got.VerifyData, verify) {
		t.Error("verify_data mismatch")
	}
}

func TestClientHello_RejectsTrailing(t *testing.T) {
	orig := &clientHelloMsg{
		LegacyVersion: uint16(versionTLS13),
		CipherSuites:  []uint16{TLS_SM4_GCM_SM3},
	}
	full, err := marshalHandshakeMessage(orig)
	if err != nil {
		t.Fatal(err)
	}
	_, body, _, err := ReadHandshakeMessage(full)
	if err != nil {
		t.Fatal(err)
	}
	// Append a stray byte: unmarshalling must fail rather than silently accept.
	body = append(body, 0xFF)
	var got clientHelloMsg
	if err := got.unmarshalBody(body); err == nil {
		t.Error("expected error for trailing bytes")
	}
}

// TestReadHandshakeMessage_SizeLimit pins the per-type body limits — 64 KiB for
// every message, 256 KiB for Certificate, as in crypto/tls. The check runs on
// the declared length, so an oversized header is rejected before its body is
// buffered, and as a violation rather than as ErrIncompleteHandshakeMessage: a
// transport that buffers until a message is complete relies on that to bound
// what it holds.
func TestReadHandshakeMessage_SizeLimit(t *testing.T) {
	header := func(msgType uint8, length int) []byte {
		return []byte{msgType, byte(length >> 16), byte(length >> 8), byte(length)}
	}
	for _, c := range []struct {
		name    string
		msgType uint8
		limit   int
	}{
		{"Finished", HandshakeTypeFinished, maxHandshakeBody},
		{"ClientHello", HandshakeTypeClientHello, maxHandshakeBody},
		{"NewSessionTicket", HandshakeTypeNewSessionTicket, maxHandshakeBody},
		{"Certificate", HandshakeTypeCertificate, maxCertificateMsgBody},
	} {
		// At the limit: accepted, provided the body is really there.
		atLimit := append(header(c.msgType, c.limit), bytes.Repeat([]byte{0}, c.limit)...)
		_, body, n, err := ReadHandshakeMessage(atLimit)
		if err != nil || len(body) != c.limit || n != 4+c.limit {
			t.Errorf("%s at %d bytes: len(body) = %d, n = %d, err = %v; want accepted", c.name, c.limit, len(body), n, err)
		}
		// One byte over, header only: rejected on the declared length, and not
		// reported as merely incomplete.
		if _, _, _, err := ReadHandshakeMessage(header(c.msgType, c.limit+1)); err == nil || errors.Is(err, ErrIncompleteHandshakeMessage) {
			t.Errorf("%s declaring %d bytes: err = %v; want rejected on the declared length", c.name, c.limit+1, err)
		}
		// One byte short of the limit, all but that byte present: within the
		// limit, so the only thing wrong is that the message is incomplete.
		short := append(header(c.msgType, c.limit), bytes.Repeat([]byte{0}, c.limit-1)...)
		if _, _, _, err := ReadHandshakeMessage(short); !errors.Is(err, ErrIncompleteHandshakeMessage) {
			t.Errorf("%s one byte short of %d: err = %v; want ErrIncompleteHandshakeMessage", c.name, c.limit, err)
		}
	}
	// Certificate's larger allowance does not carry over to other types.
	if _, _, _, err := ReadHandshakeMessage(header(HandshakeTypeFinished, maxCertificateMsgBody)); err == nil || errors.Is(err, ErrIncompleteHandshakeMessage) {
		t.Errorf("Finished declaring %d bytes: err = %v; want rejected on the declared length", maxCertificateMsgBody, err)
	}
}
