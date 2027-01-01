// Package keycrypt provides at-rest private-key encryption, envelope
// encryption under a master key, and key generation primitives for both the
// GM and international regimes.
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
// # Envelope side
//
// Everything that is not a private key — a database password kept as a
// secret, a notification channel's credential — goes through [Keyring]. Each
// ciphertext carries its own random data key, wrapped by a key-encryption key
// that HKDF derives from the master key (HKDF-SHA256 under AES-256-GCM,
// HKDF-SM3 under SM4-GCM). A ring's first master key is the current one; the
// rest are kept only to open and to be re-wrapped, so a master key can be
// rotated without decrypting anything: [Keyring.Rewrap] swaps the wrapper and
// leaves the payload alone.
//
//	ring, _ := keycrypt.NewKeyring(keycrypt.CipherAES256GCM, master)
//	defer ring.Close()
//	token, _ := ring.SealText([]byte("private content"), []byte("default/db"))
//	plaintext, _ := ring.OpenText(token, []byte("default/db"))
//	defer keycrypt.Zero(plaintext)
//
// Master keys are 32 bytes for AES-256-GCM and 16 bytes for SM4-GCM;
// [GenerateMasterKey] produces one. [NewKeyring] zeroes the key slices it is
// handed — clone them first if the bytes are needed again. Decryption failures
// surface as one of three sentinel errors ([ErrEnvelopeMalformed],
// [ErrEnvelopeKeyUnknown], [ErrEnvelopeDecrypt]) and never say which byte
// failed.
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
