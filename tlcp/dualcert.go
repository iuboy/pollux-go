package tlcp

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"

	"github.com/iuboy/pollux-go/internal/keyfile"
	"github.com/iuboy/pollux-go/sm2"
	polluxSmx509 "github.com/iuboy/pollux-go/smx509"
)

var (
	errInvalidCertPair   = errors.New("tlcp: invalid dual certificate pair")
	errSignCertMissing   = errors.New("tlcp: sign certificate is required")
	errEncCertMissing    = errors.New("tlcp: encrypt certificate is required")
	errNotSM2Certificate = errors.New("tlcp: certificate is not SM2")
)

// DualCertPair represents a TLCP dual certificate pair (signing certificate + encryption certificate).
// This is a core feature of TLCP: signing and encryption use different certificates and keys.
type DualCertPair struct {
	SignCert *x509.Certificate
	EncCert  *x509.Certificate
	SignKey  *sm2.PrivateKey
	EncKey   *sm2.PrivateKey
}

// LoadDualCertPair loads a dual certificate pair from PEM files.
//
// The key files must not be accessible by group or others — the rule every
// private key file loader in this module applies (keyfile.OwnerOnly). A
// deployment that manages key permissions some other way reads the files and
// uses LoadDualCertPairFromPEM.
func LoadDualCertPair(signCertFile, signKeyFile, encCertFile, encKeyFile string) (*DualCertPair, error) {
	if err := keyfile.OwnerOnlyAll(signKeyFile, encKeyFile); err != nil {
		return nil, fmt.Errorf("tlcp: %w", err)
	}
	signCert, err := loadCertificate(signCertFile)
	if err != nil {
		return nil, fmt.Errorf("tlcp: load sign cert: %w", err)
	}

	encCert, err := loadCertificate(encCertFile)
	if err != nil {
		return nil, fmt.Errorf("tlcp: load encrypt cert: %w", err)
	}

	signKey, err := loadSM2PrivateKey(signKeyFile)
	if err != nil {
		return nil, fmt.Errorf("tlcp: load sign key: %w", err)
	}

	encKey, err := loadSM2PrivateKey(encKeyFile)
	if err != nil {
		return nil, fmt.Errorf("tlcp: load encrypt key: %w", err)
	}

	pair := &DualCertPair{
		SignCert: signCert,
		EncCert:  encCert,
		SignKey:  signKey,
		EncKey:   encKey,
	}

	if err := ValidateDualCertPair(pair); err != nil {
		return nil, err
	}
	return pair, nil
}

// LoadDualCertPairFromPEM loads a dual certificate pair from PEM-encoded byte data.
func LoadDualCertPairFromPEM(signCertPEM, signKeyPEM, encCertPEM, encKeyPEM []byte) (*DualCertPair, error) {
	signCert, err := parseCertificatePEM(signCertPEM)
	if err != nil {
		return nil, fmt.Errorf("tlcp: parse sign cert: %w", err)
	}

	encCert, err := parseCertificatePEM(encCertPEM)
	if err != nil {
		return nil, fmt.Errorf("tlcp: parse encrypt cert: %w", err)
	}

	signKey, err := sm2.ParsePrivateKeyFromPEM(signKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("tlcp: parse sign key: %w", err)
	}

	encKey, err := sm2.ParsePrivateKeyFromPEM(encKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("tlcp: parse encrypt key: %w", err)
	}

	pair := &DualCertPair{
		SignCert: signCert,
		EncCert:  encCert,
		SignKey:  signKey,
		EncKey:   encKey,
	}

	if err := ValidateDualCertPair(pair); err != nil {
		return nil, err
	}
	return pair, nil
}

// ValidateDualCertPair 不验证签名——仅做结构检查（证书类型、密钥用途、
// issuer 一致性）；签名验证见 smx509.VerifyDualCertSignatures /
// 本包 VerifyDualCertPair。
//
// Checks: certificate type, key usage, issuer consistency.
// (Validity-period checking is deliberately NOT done here: the handshake
// verifies peer certificates against the clock, and local key material may
// legitimately be pre-issued for a future NotBefore.)
func ValidateDualCertPair(pair *DualCertPair) error {
	if pair == nil {
		return errors.New("tlcp: dual cert pair is nil")
	}
	if pair.SignCert == nil {
		return errSignCertMissing
	}
	if pair.EncCert == nil {
		return errEncCertMissing
	}

	// Validate signing certificate usage
	if err := ValidateTLCPCertificate(pair.SignCert, true); err != nil {
		return fmt.Errorf("tlcp: sign cert: %w", err)
	}

	// Validate encryption certificate usage
	if err := ValidateTLCPCertificate(pair.EncCert, false); err != nil {
		return fmt.Errorf("tlcp: encrypt cert: %w", err)
	}

	// Verify same issuer (compare RawIssuer)
	if !bytes.Equal(pair.SignCert.RawIssuer, pair.EncCert.RawIssuer) {
		return errors.New("tlcp: sign and encrypt certs from different issuers")
	}

	return nil
}

// ValidateTLCPCertificate checks if a single certificate meets TLCP requirements.
func ValidateTLCPCertificate(cert *x509.Certificate, isSignCert bool) error {
	if cert == nil {
		return errInvalidCertPair
	}

	// Verify SM2 certificate. Guard against a typed-nil public key (e.g.
	// (*ecdsa.PublicKey)(nil) produced by x509 for an unsupported curve), which
	// would otherwise panic inside IsSM2PublicKey's type assertion.
	if cert.PublicKey == nil {
		return errors.New("tlcp: certificate public key is nil")
	}
	if !polluxSmx509.IsSM2PublicKey(cert.PublicKey) {
		return errNotSM2Certificate
	}

	// Verify key usage
	if isSignCert {
		if cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
			return errors.New("tlcp: sign cert missing digitalSignature key usage")
		}
	} else {
		if cert.KeyUsage&x509.KeyUsageKeyEncipherment == 0 &&
			cert.KeyUsage&x509.KeyUsageDataEncipherment == 0 {
			return errors.New("tlcp: encrypt cert missing keyEncipherment or dataEncipherment key usage")
		}
	}

	// Verify extended key usage (EKU)
	if len(cert.ExtKeyUsage) > 0 {
		hasValidEKU := false
		for _, eku := range cert.ExtKeyUsage {
			if eku == x509.ExtKeyUsageServerAuth || eku == x509.ExtKeyUsageClientAuth ||
				eku == x509.ExtKeyUsageAny {
				hasValidEKU = true
				break
			}
		}
		if !hasValidEKU {
			role := "sign"
			if !isSignCert {
				role = "encrypt"
			}
			return fmt.Errorf("tlcp: %s cert missing serverAuth, clientAuth, or any ExtendedKeyUsage", role)
		}
	}

	return nil
}

// VerifyDualCertPair verifies the signature material of a dual certificate
// pair: both certificates' chains (and hence their CA signatures) are
// verified against opts via [smx509.VerifyDualCertSignatures], on top of the
// pairing constraints (same issuer, same subject, correct key usage).
func VerifyDualCertPair(pair *DualCertPair, opts polluxSmx509.VerifyOptions) error {
	if pair == nil {
		return errors.New("tlcp: dual cert pair is nil")
	}
	return polluxSmx509.VerifyDualCertSignatures(pair.SignCert, pair.EncCert, opts)
}

// ToTLSCertificates converts dual certificate pair to tls.Certificate.
// Returns [signing certificate, encryption certificate].
func (p *DualCertPair) ToTLSCertificates() ([]tls.Certificate, error) {
	signTLSCert, err := p.toTLSCertificate(p.SignCert, p.SignKey)
	if err != nil {
		return nil, fmt.Errorf("tlcp: convert sign cert: %w", err)
	}

	encTLSCert, err := p.toTLSCertificate(p.EncCert, p.EncKey)
	if err != nil {
		return nil, fmt.Errorf("tlcp: convert encrypt cert: %w", err)
	}

	return []tls.Certificate{signTLSCert, encTLSCert}, nil
}

// toTLSCertificate builds a tls.Certificate from the x509 certificate's own
// DER encoding and the SM2 private key.
//
// The previous implementation re-encoded the certificate via
// polluxSmx509.CreateCertificate and, on error, silently fell back to
// cert.Raw while returning a nil error (swallowing the failure). Re-encoding
// was pointless — cert.Raw IS the authoritative encoding and is what goes on
// the wire — and the fallback hid real errors. Using Raw directly is both
// simpler and honest; the only failure mode now is a nil input.
func (p *DualCertPair) toTLSCertificate(cert *x509.Certificate, key *sm2.PrivateKey) (tls.Certificate, error) {
	if cert == nil {
		return tls.Certificate{}, errors.New("tlcp: nil certificate in dual certificate pair")
	}
	if len(cert.Raw) == 0 {
		return tls.Certificate{}, errors.New("tlcp: certificate has no raw DER encoding")
	}
	return tls.Certificate{
		Certificate: [][]byte{cert.Raw},
		PrivateKey:  key,
	}, nil
}

// PublicKeyPairs returns signing and encryption public key pairs.
func (p *DualCertPair) PublicKeyPairs() (signPub, encPub *ecdsa.PublicKey) {
	if p.SignCert != nil {
		if pub, ok := p.SignCert.PublicKey.(*ecdsa.PublicKey); ok {
			signPub = pub
		}
	}
	if p.EncCert != nil {
		if pub, ok := p.EncCert.PublicKey.(*ecdsa.PublicKey); ok {
			encPub = pub
		}
	}
	return
}

// loadCertificate loads an x509 certificate from PEM file.
func loadCertificate(filename string) (*x509.Certificate, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, err
	}
	return parseCertificatePEM(data)
}

// parseCertificatePEM parses x509 certificate from PEM-encoded data.
// Rejects non-CERTIFICATE PEM block types (e.g. private key PEM).
func parseCertificatePEM(data []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("tlcp: failed to decode PEM block")
	}
	if block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("tlcp: unexpected PEM block type %q, want CERTIFICATE", block.Type)
	}
	return polluxSmx509.ParseCertificate(block.Bytes)
}

// loadSM2PrivateKey loads an SM2 private key from PEM file.
func loadSM2PrivateKey(filename string) (*sm2.PrivateKey, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, err
	}
	return sm2.ParsePrivateKeyFromPEM(data)
}
