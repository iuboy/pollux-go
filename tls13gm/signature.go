package tls13gm

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"errors"

	"github.com/iuboy/pollux-go/sm2"
	"github.com/iuboy/pollux-go/sm3"
)

// TLS 1.3 CertificateVerify context strings (RFC 8446 Section 4.4.3).
const (
	serverCertificateVerifyContext = "TLS 1.3, server CertificateVerify"
	clientCertificateVerifyContext = "TLS 1.3, client CertificateVerify"
)

// SM2 identifier constants per RFC 8998 §3.2.1.
//
// The SM2 signature algorithm uses an identifier (userID) that is incorporated
// into the ZA computation: ZA = SM3(userID || a || b || xG || yG || xA || yA).
// RFC 8998 mandates specific userID values for TLS 1.3 usage.
const (
	// sm2IDTLS13KeyExchange is the SM2 identifier for TLS 1.3 key exchange
	// (CertificateVerify signing and all non-certificate-verification uses).
	sm2IDTLS13KeyExchange = "TLSv1.3+GM+Cipher+Suite"

	// sm2IDCertificateVerify is the SM2 identifier for verifying a peer's SM2
	// certificate in the Certificate message, per GM/T 0009-2012.
	sm2IDCertificateVerify = "1234567812345678"
)

// buildCertificateVerifyInput constructs the input for the CertificateVerify
// signature per RFC 8446 Section 4.4.3:
//
//	0x20 repeated 64 times || context string || 0x00 || SM3(transcript)
//
// transcriptHash MUST be the SM3 hash of the handshake transcript (a
// transcript.Sum() snapshot), so the hash is taken once at the call site and
// reused by both signing and verification.
func buildCertificateVerifyInput(context string, transcriptHash []byte) []byte {
	input := make([]byte, 0, 64+len(context)+1+sm3.Size)
	for range 64 {
		input = append(input, 0x20)
	}
	input = append(input, context...)
	input = append(input, 0x00)
	input = append(input, transcriptHash...)
	return input
}

// signCertificateVerify signs the CertificateVerify message using SM2-SM3.
//
// The caller provides the SM3 transcript-hash digest (a transcript.Sum()
// snapshot), NOT the raw transcript bytes — the hash is taken once at the
// call site so signing and verification share the same digest. This function:
//  1. Constructs the signed content per RFC 8446 §4.4.3
//     (64 × 0x20 + context + 0x00 + transcriptHash). The digest is appended
//     verbatim; no additional SM3 is applied here.
//  2. Signs with SM2 using the identifier "TLSv1.3+GM+Cipher+Suite"
//     as required by RFC 8998 §3.2.1 (ZA computation is performed internally).
//
//nolint:unparam // context is always the server role today, but it stays a parameter so signing mirrors verifyCertificateVerify, which accepts both roles
func signCertificateVerify(privateKey *sm2.PrivateKey, context string, transcriptHash []byte) ([]byte, error) {
	if privateKey == nil {
		return nil, errors.New("tls13gm: privateKey is nil")
	}

	message := buildCertificateVerifyInput(context, transcriptHash)
	opts := sm2.NewSM2SignerOption(true, []byte(sm2IDTLS13KeyExchange))
	return sm2.SignASN1(rand.Reader, privateKey, message, opts)
}

// verifyCertificateVerify verifies an SM2-SM3 CertificateVerify signature.
//
// It reconstructs the signed content from the context and transcriptHash (the
// SM3 transcript-hash digest, not raw transcript bytes — see
// signCertificateVerify), then verifies the signature using the SM2 identifier
// "TLSv1.3+GM+Cipher+Suite" as required by RFC 8998 §3.2.1.
func verifyCertificateVerify(publicKey *ecdsa.PublicKey, context string, transcriptHash, signature []byte) bool {
	if publicKey == nil {
		return false
	}

	message := buildCertificateVerifyInput(context, transcriptHash)
	return sm2.VerifyWithSM2(publicKey, []byte(sm2IDTLS13KeyExchange), message, signature)
}

// signSM2SM3 signs a raw message using SM2 with SM3.
// It uses the SM2 identifier "TLSv1.3+GM+Cipher+Suite" per RFC 8998 §3.2.1.
func signSM2SM3(privateKey *sm2.PrivateKey, message []byte) ([]byte, error) {
	if privateKey == nil {
		return nil, errors.New("tls13gm: privateKey is nil")
	}
	opts := sm2.NewSM2SignerOption(true, []byte(sm2IDTLS13KeyExchange))
	return sm2.SignASN1(rand.Reader, privateKey, message, opts)
}

// verifySM2SM3 verifies a raw SM2-SM3 signature.
// It uses the SM2 identifier "TLSv1.3+GM+Cipher+Suite" per RFC 8998 §3.2.1.
func verifySM2SM3(publicKey *ecdsa.PublicKey, message, signature []byte) bool {
	if publicKey == nil {
		return false
	}
	return sm2.VerifyWithSM2(publicKey, []byte(sm2IDTLS13KeyExchange), message, signature)
}

// compile-time interface checks.
var (
	_ crypto.Signer = (*sm2.PrivateKey)(nil)
)
