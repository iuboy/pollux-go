// Package keycrypt provides at-rest private-key encryption and key
// generation primitives for both the GM and international regimes.
//
// # Encryption side
//
// Every private key that lands on disk (CAs, SSH CAs, signing keys) must be
// encrypted as PKCS#8 PBES2 — AES-256-GCM with PBKDF2-SHA256 key derivation
// (NIST SP 800-132 parameters). Plaintext PEM is rejected outright on both
// the marshal and the load path ([ErrPasswordRequired],
// [ErrPlaintextKeyRejected]): the fail-closed posture is deliberate.
//
// [MarshalEncryptedPrivateKey] also refuses a password shorter than
// [MinPasswordLength] ([ErrPasswordTooShort]). The 600,000 PBKDF2 iterations
// only set the cost per guess; a one- or two-character password leaves an
// offline attacker almost nothing to search. That floor applies to
// encryption only: [LoadEncryptedPrivateKey] still opens a file written under
// a shorter password, so an upgrade cannot lock out an existing CA key.
// Re-encrypt such keys to migrate.
//
// The encrypted output is format-compatible with
// [github.com/iuboy/pollux-go/smx509].DecryptPEMPrivateKey, so Marshal and
// Load form a closed loop within pollux-go:
//
//	pem, _ := keycrypt.MarshalEncryptedPrivateKey(key, password)
//	der, _ := keycrypt.LoadEncryptedPrivateKey(pem, password)
//
// # Interoperability
//
// PBES2 with AES-256-GCM is not a scheme RFC 8018 defines (its appendix B.2
// specifies the AES-CBC-Pad schemes only), and OpenSSL neither reads nor
// writes it ("pkcs8: AEAD ciphers not supported", checked with OpenSSL 4.1.0).
// Files produced here therefore interoperate only with software that follows
// the same convention — gmsm and tools built on it. A key that a third-party
// PKCS#8 consumer has to open needs a CBC-Pad scheme, which this package does
// not emit.
//
// # Generation side
//
// The [KeyGenerator] family covers RSA, ECDSA, Ed25519 and SM2. Choosing a
// DEFAULT algorithm (e.g. SM2 under GM mode, ECDSA P-256 otherwise) is an
// application policy and deliberately not provided here — resolve your own
// [KeyType] first, then call [NewKeyGeneratorWithType] (an empty key type is
// rejected).
package keycrypt
