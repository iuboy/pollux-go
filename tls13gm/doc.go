// Package tls13gm provides the RFC 8998 TLS 1.3 GM (国密) stack — the SM4-GCM,
// curveSM2, SM2, and SM3 cipher suite (TLS_SM4_GCM_SM3, 0x00C6) that the Go
// standard library crypto/tls does not support. It is a GM complement to
// crypto/tls: standard TLS 1.3 suites still use crypto/tls, and tls13gm covers
// the GM-only peers required by Chinese compliance.
//
// The package has two layers:
//
//   - Cryptographic primitives: the RFC 8998 key schedule (early/handshake/master
//     secrets), SM4-GCM AEAD, SM4-ECB header protection, curveSM2 ECDHE,
//     CertificateVerify sign/verify, and the QUIC (RFC 9001) packet-key
//     derivation.
//   - Handshake engine: ClientHandshaker and ServerHandshaker drive a
//     transport-agnostic TLS 1.3 GM handshake. They produce and consume raw
//     handshake-message bytes and emit three levels of traffic secrets — Initial,
//     Handshake, and Application — matching crypto/tls's internal handshake
//     layer. A QUIC transport feeds these messages through CRYPTO frames
//     (RFC 9001); a TCP record layer could consume them the same way.
//     Session tickets (EncryptSessionTicket/DecryptSessionTicket) and PSK
//     derivation (deriveResumptionMasterSecret/deriveResumptionPSK) enable
//     resumption and 0-RTT.
//
// # What a transport uses
//
// A transport drives the engine through ClientHandshaker and ServerHandshaker,
// and protects its own wire format with the keys it gets from two places:
// HandshakeSecrets (the packet keys and the raw traffic secrets of each level)
// and the derivations that turn a traffic secret into keys for that transport —
// DeriveQUICPacketKeys, QUICKeyUpdate and HeaderProtectionMask for QUIC,
// DeriveTrafficKeys for a TLS record layer. The handshake message types are
// exported because a transport routes messages by type. One message the
// engine itself never produces is EndOfEarlyData: a QUIC transport carries no
// such message (RFC 9001 §8.3), while a TLS record layer doing 0-RTT sends
// SendEndOfEarlyData after the server's Finished (RFC 8446 §4.2.10) — the
// method records it in the transcript so the client's Finished covers it.
//
// Everything behind them is not exported: the key-schedule steps (early,
// handshake and master secrets, HKDF-Expand-Label), the extension numbers, the
// transcript and the message encodings. As in crypto/tls, they are
// implementation details of this package and change with its security fixes.
//
// # Cipher suites
//
// The engine negotiates TLS_SM4_GCM_SM3 only. TLS_SM4_CCM_SM3 is a registered
// identifier, not a supported suite.
//
// Transport scope. The handshake engine is transport-agnostic: it does not
// include a TLS record layer, Dial, or Listen over TCP. The QUIC connection
// state machine (ACK, retransmission, stream multiplexing, congestion control)
// is handled by quic-go; tls13gm provides the GM primitives and handshake logic
// that quic-go's crypto/tls integration normally provides.
//
// "Route C" is the project-internal term for the RFC 8998 GM path
// (TLS_SM4_GCM_SM3), as opposed to "Route A" (standard AES-GCM TLS 1.3 via
// crypto/tls) and "Route B" (TLCP 1.1 via the tlcp package). The term appears
// in cross-package doc comments and should be understood as "the GM QUIC
// path through this package + quicgm".
package tls13gm
