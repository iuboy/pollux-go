package tls13gm

// TLS protocol constants consumed by the RFC 8998 handshake engine. These
// complement the cipher-suite and signature-scheme constants in constants.go.

// protocolVersion is a TLS protocol version carried on the wire.
type protocolVersion uint16

const (
	// versionTLS13 is the TLS 1.3 wire version (RFC 8446 §4.2.1), carried in the
	// supported_versions extension (0x0304). It MUST NOT be used for the
	// ClientHello/ServerHello legacy_version field, which TLS 1.3 fixes at
	// versionTLS12 (0x0303) for backward compatibility.
	versionTLS13 protocolVersion = 0x0304
	// versionTLS12 is the legacy_version value TLS 1.3 clients/servers put in
	// the ClientHello/ServerHello record (always 0x0303, per RFC 8446 §4.1.2/4.1.3).
	versionTLS12 protocolVersion = 0x0303
)

// Handshake message types (RFC 8446 §4).
const (
	HandshakeTypeClientHello         uint8 = 1
	HandshakeTypeServerHello         uint8 = 2
	HandshakeTypeNewSessionTicket    uint8 = 4
	HandshakeTypeEndOfEarlyData      uint8 = 5
	HandshakeTypeEncryptedExtensions uint8 = 8
	HandshakeTypeCertificate         uint8 = 11
	HandshakeTypeCertificateRequest  uint8 = 13
	HandshakeTypeCertificateVerify   uint8 = 15
	HandshakeTypeFinished            uint8 = 20
	HandshakeTypeKeyUpdate           uint8 = 24
	// HandshakeTypeMessageHash (254) is the synthetic message placed first in
	// the transcript when a HelloRetryRequest occurs (RFC 8446 §4.4.1).
	HandshakeTypeMessageHash uint8 = 254
)

// TLS extension types (RFC 8446 §4.2). Only the subset needed by the RFC 8998
// handshake engine is listed.
const (
	extensionTypeServerName          uint16 = 0
	extensionTypeSupportedGroups     uint16 = 10
	extensionTypeSignatureAlgorithms uint16 = 13
	extensionTypeALPN                uint16 = 16
	extensionTypeKeyShare            uint16 = 51 // RFC 8446 §4.2.8 (0x0033)
	extensionTypePreSharedKey        uint16 = 41
	// extensionTypeEarlyData (RFC 8446 §4.2.10) marks 0-RTT data in a ClientHello
	// and a ticket eligible for 0-RTT in a NewSessionTicket. P2 carries it in
	// NewSessionTicket; P3 wires the ClientHello side.
	extensionTypeEarlyData         uint16 = 42
	extensionTypeSupportedVersions uint16 = 43
	// extensionTypeCookie (RFC 8446 §4.2.2) carries the server's stateless
	// cookie in a HelloRetryRequest and the client's echo in ClientHello2.
	extensionTypeCookie              uint16 = 44
	extensionTypePSKKeyExchangeModes uint16 = 45
	// extensionTypeQUICTransportParams (RFC 9001 §8) carries the QUIC transport
	// parameters in ClientHello (client) / EncryptedExtensions (server). The value
	// is the raw marshaled wire.TransportParameters; tls13gm carries the bytes
	// verbatim and the QUIC transport layer unmarshals them.
	extensionTypeQUICTransportParams uint16 = 57 // 0x0039
)

// helloRetryRequestRandom is the sentinel ServerHello.random value that marks
// the message as a HelloRetryRequest rather than a real ServerHello
// (RFC 8446 §4.1.3).
var helloRetryRequestRandom = [32]byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
	0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0xB9,
	0xEA, 0x86, 0x85, 0x8F, 0x27, 0x64, 0xA8, 0xAD,
	0x90, 0xC2, 0xAB, 0x3D, 0xCC, 0xE1, 0x0E, 0x33,
}
