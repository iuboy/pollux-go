package smx509

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	smx509 "github.com/emmansun/gmsm/smx509"
)

var (
	errMismatchedCA       = errors.New("smx509: sign and encrypt certificates not from same CA")
	errInvalidKeyUsage    = errors.New("smx509: incorrect key usage for certificate type")
	errMissingEncryptCert = errors.New("smx509: encrypt certificate required for dual certificate verification")
	errNoCertChain        = errors.New("smx509: no valid certificate chain")
	errSelfSignedLeaf     = errors.New("smx509: certificate is self-signed but not in root pool")
)

// VerifyOptions holds certificate verification options.
type VerifyOptions struct {
	DNSName       string
	Roots         *CertPool
	Intermediates *CertPool
	// KeyUsages specifies the extended key usages the certificate must satisfy.
	// If nil, defaults to ExtKeyUsageServerAuth (matching crypto/x509 default).
	// Set to []ExtKeyUsage{ExtKeyUsageClientAuth} when verifying client certs.
	KeyUsages []x509.ExtKeyUsage
	// CurrentTime is used as the reference time for certificate validity
	// (NotBefore/NotAfter) checks. If zero, time.Now() is used. Set this for
	// deterministic testing, fixed verification instants, or clock-skew
	// tolerance. The standard-library path forwards it to x509.VerifyOptions;
	// the SM2 path applies it manually (gmsm/smx509 does not support
	// CurrentTime), matching the cert package's behavior.
	//
	// SM2-path limitation: gmsm's chain verification internally uses the wall
	// clock, so CurrentTime only gates the LEAF certificate (checked after
	// chain verification). A historical instant where the leaf was valid but
	// is now expired still fails inside gmsm first; intermediates/roots are
	// always checked against the wall clock on this path.
	CurrentTime time.Time
}

// Verify verifies a certificate, automatically selecting the standard library
// or gmsm/smx509 backend: an SM2-keyed leaf signed with SM2-with-SM3 is
// verified by gmsm/smx509; every other chain is offered to crypto/x509 first,
// and an SM2-keyed leaf falls back to gmsm/smx509 if that fails.
func Verify(cert *x509.Certificate, opts VerifyOptions) error {
	if cert == nil {
		return errors.New("smx509: nil certificate")
	}

	// Refuse before either backend builds a chain when a CA carries a
	// constraint neither can be trusted to enforce (see
	// ErrUnsupportedNameConstraint). This covers both the crypto/x509 branch
	// and the gmsm branch below; the standard path is affected on Go 1.26.x
	// toolchains, the SM2 path on every toolchain.
	if err := CheckNameConstraintSupport(opts.Roots, opts.Intermediates); err != nil {
		return err
	}

	// Block leaf-as-root: if the cert is self-signed and not in Roots, reject.
	if cert.CheckSignatureFrom(cert) == nil {
		if opts.Roots == nil || !opts.Roots.contains(cert) {
			return errSelfSignedLeaf
		}
	}
	// Also guard SM2 self-signed leaves that CheckSignatureFrom cannot validate
	// (the standard library does not understand SM2 signatures, so it returns
	// a non-nil error and the guard above is silently bypassed).
	if IsSM2PublicKey(cert.PublicKey) &&
		bytes.Equal(cert.RawSubject, cert.RawIssuer) &&
		(opts.Roots == nil || !opts.Roots.contains(cert)) {
		return errSelfSignedLeaf
	}

	// crypto/x509 cannot check an SM2-with-SM3 signature, so for an SM2-keyed
	// leaf carrying one its attempt always failed: go straight to gmsm instead
	// of building a chain just to discard it. That is the only shortcut; every
	// other chain is still verified by crypto/x509 first, and an SM2-keyed
	// leaf still falls back to gmsm when that fails. Which chains verify is
	// therefore exactly what it was before the dispatch existed (pinned by
	// TestVerify_SM2KeyedLeafSignedByStandardCA).
	if IsSM2PublicKey(cert.PublicKey) && IsSM2WithSM3Signed(cert) {
		return verifySM2(cert, opts)
	}

	// Standard path: crypto/x509.
	verifyOpts := x509.VerifyOptions{
		DNSName:   opts.DNSName,
		KeyUsages: opts.KeyUsages,
	}
	if !opts.CurrentTime.IsZero() {
		verifyOpts.CurrentTime = opts.CurrentTime
	}
	if opts.Roots != nil {
		verifyOpts.Roots = opts.Roots.toStdCertPool()
	}
	if opts.Intermediates != nil {
		verifyOpts.Intermediates = opts.Intermediates.toStdCertPool()
	}

	_, err := cert.Verify(verifyOpts)
	if err == nil {
		return nil
	}
	// Standard verification failed; try gmsm/smx509 for SM2 certificates.
	if IsSM2PublicKey(cert.PublicKey) {
		return verifySM2(cert, opts)
	}
	return err
}

// verifySM2 verifies an SM2 certificate using gmsm/smx509.
func verifySM2(cert *x509.Certificate, opts VerifyOptions) error {
	smCert, err := smx509.ParseCertificate(cert.Raw)
	if err != nil {
		return fmt.Errorf("smx509: parse SM2 cert: %w", err)
	}

	// gmsm's ExtKeyUsage is a distinct int-backed type from stdlib's; convert
	// element-wise. Constant values are identical only within the shared
	// prefix (0..maxSharedExtKeyUsage); a value outside it (future stdlib or
	// fork extension) cannot be represented in the other enum and a blind
	// cast would silently verify against the wrong usage — fail-closed with
	// an explicit error instead.
	var smKeyUsages []smx509.ExtKeyUsage
	for _, ku := range opts.KeyUsages {
		if ku < 0 || int(ku) > maxSharedExtKeyUsage {
			return fmt.Errorf("smx509: key usage %d outside shared ExtKeyUsage range 0..%d", int(ku), maxSharedExtKeyUsage)
		}
		smKeyUsages = append(smKeyUsages, smx509.ExtKeyUsage(ku))
	}

	smOpts := smx509.VerifyOptions{
		DNSName:   opts.DNSName,
		KeyUsages: smKeyUsages,
	}

	if opts.Roots != nil && opts.Roots.Len() > 0 {
		smRoots := smx509.NewCertPool()
		added := 0
		for _, raw := range opts.Roots.RawDER() {
			if smRC, parseErr := smx509.ParseCertificate(raw); parseErr == nil {
				smRoots.AddCert(smRC)
				added++
			}
		}
		if added == 0 {
			// Every root failed to parse — a non-empty Roots pool yielding an
			// empty SM2 pool would silently fail every SM2 verification.
			return errors.New("smx509: no SM2-parseable certificates in Roots pool")
		}
		smOpts.Roots = smRoots
	}

	// Thread the caller-supplied intermediates into the gmsm path. Without this
	// a 3-tier chain (Root→Intermediate→Leaf) cannot verify for SM2 leaves,
	// pushing callers to add the intermediate to Roots (incorrectly elevating
	// an untrusted CA to a trust anchor) as a workaround.
	if opts.Intermediates != nil && opts.Intermediates.Len() > 0 {
		smIntermediates := smx509.NewCertPool()
		for _, raw := range opts.Intermediates.RawDER() {
			if smIC, parseErr := smx509.ParseCertificate(raw); parseErr == nil {
				smIntermediates.AddCert(smIC)
			}
		}
		smOpts.Intermediates = smIntermediates
	}

	chains, err := smCert.Verify(smOpts)
	if err != nil {
		return err
	}
	if len(chains) == 0 {
		return errNoCertChain
	}
	// gmsm/smx509's VerifyOptions does not support CurrentTime (it uses
	// time.Now internally), so apply the caller's reference time manually for
	// the validity period. This mirrors the cert package's verifySM2 and lets
	// callers inject a deterministic time (tests, fixed verification instant).
	if !opts.CurrentTime.IsZero() {
		if opts.CurrentTime.Before(smCert.NotBefore) {
			return fmt.Errorf("smx509: certificate is not valid yet (current %s, not before %s)",
				opts.CurrentTime.Format(time.RFC3339), smCert.NotBefore.Format(time.RFC3339))
		}
		if opts.CurrentTime.After(smCert.NotAfter) {
			return fmt.Errorf("smx509: certificate is expired (current %s, not after %s)",
				opts.CurrentTime.Format(time.RFC3339), smCert.NotAfter.Format(time.RFC3339))
		}
	}
	return nil
}

// VerifyDualCertPairing verifies ONLY the pairing constraints of a TLCP dual
// certificate pair (sign + encrypt): same issuer, same subject, and the
// TLCP-mandated key-usage bits. It performs no chain/signature verification —
// callers that manage trust material themselves (e.g. a renewal pre-check that
// verifies the chain separately, possibly with a cross-algorithm fallback)
// should use this entry; use [VerifyDualCertSignatures] for the combined check.
func VerifyDualCertPairing(signCert, encCert *x509.Certificate) error {
	if signCert == nil || encCert == nil {
		return errMissingEncryptCert
	}

	// Same issuer check
	if !bytes.Equal(signCert.RawIssuer, encCert.RawIssuer) {
		return errMismatchedCA
	}

	// Same subject check
	if !bytes.Equal(signCert.RawSubject, encCert.RawSubject) {
		return errors.New("smx509: sign and encrypt certificates must have same subject")
	}

	// Sign cert key usage
	if signCert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return fmt.Errorf("%w: sign cert missing digitalSignature", errInvalidKeyUsage)
	}

	// Encrypt cert key usage：与 cert.VerifyDualCertificate 统一的三 KU 接受集
	// （第四轮审计裁决）。TLCP 加密证书既用于 SM2 公钥加密 PMS
	// （keyEncipherment／dataEncipherment），也用于 ECDHE 套件的 SM2 密钥协商
	// （keyAgreement）——此前本入口只接受前两者，仅持 keyAgreement 的合法
	// enc 证书在 tlcp 引擎侧会被拒，而 cert 入口却放行，两个入口不一致。
	if encCert.KeyUsage&x509.KeyUsageKeyEncipherment == 0 &&
		encCert.KeyUsage&x509.KeyUsageDataEncipherment == 0 &&
		encCert.KeyUsage&x509.KeyUsageKeyAgreement == 0 {
		return fmt.Errorf("%w: encrypt cert missing keyEncipherment, dataEncipherment, or keyAgreement", errInvalidKeyUsage)
	}

	return nil
}

// VerifyDualCertSignatures verifies the signature material of a TLCP dual
// certificate pair (sign + encrypt): each certificate's chain — and hence its
// issuer's signature — is verified against opts via [Verify], and the pairing
// constraints (same issuer, same subject, correct key usage) are checked
// first, since they need no trust material and their errors are the more
// specific ones.
//
// The TLCP-mandated basic KeyUsage bits are enforced here regardless of
// opts.KeyUsages: sign cert must carry DigitalSignature; enc cert must carry
// KeyEncipherment, DataEncipherment, or KeyAgreement (three-KU acceptance set,
// unified with cert.VerifyDualCertificate).
//
// opts applies to BOTH certificates (DNSName, Intermediates, CurrentTime);
// opts.KeyUsages, when non-nil, applies to both on top of the built-in
// VerifyDualCertSignatures verifies the signature material of a TLCP dual
// certificate pair (sign + encrypt): each certificate's chain — and hence its
// issuer's signature — is verified against opts via [Verify], and the pairing
// constraints (same issuer, same subject, correct key usage) are checked
// first, since they need no trust material and their errors are the more
// specific ones.
//
// The TLCP-mandated basic KeyUsage bits are enforced here regardless of
// opts.KeyUsages: sign cert must carry DigitalSignature; enc cert must carry
// KeyEncipherment, DataEncipherment, or KeyAgreement (three-KU acceptance set,
// unified with cert.VerifyDualCertificate).
//
// opts applies to BOTH certificates (DNSName, Intermediates, CurrentTime);
// opts.KeyUsages, when non-nil, applies to both on top of the built-in
// sign/encrypt usage checks (nil defaults to ExtKeyUsageServerAuth, see
// [VerifyOptions]). A nil error therefore guarantees both certificates carry
// valid CA signatures and form a properly paired dual-certificate set.
func VerifyDualCertSignatures(signCert, encCert *x509.Certificate, opts VerifyOptions) error {
	if err := VerifyDualCertPairing(signCert, encCert); err != nil {
		return err
	}

	// Signature/chain verification per certificate, with per-cert context so a
	// failure names which half of the pair rejected the chain.
	if err := Verify(signCert, opts); err != nil {
		return fmt.Errorf("smx509: sign certificate: %w", err)
	}
	if err := Verify(encCert, opts); err != nil {
		return fmt.Errorf("smx509: encrypt certificate: %w", err)
	}

	return nil
}

// toStdCertPool converts a CertPool to a standard x509.CertPool.
func (p *CertPool) toStdCertPool() *x509.CertPool {
	if p == nil {
		return nil
	}
	pool := x509.NewCertPool()
	for _, cert := range p.Certificates() {
		pool.AddCert(cert)
	}
	return pool
}

// contains checks if the pool contains a certificate with matching Raw bytes.
func (p *CertPool) contains(cert *x509.Certificate) bool {
	if p == nil {
		return false
	}
	for _, raw := range p.RawDER() {
		if bytes.Equal(raw, cert.Raw) {
			return true
		}
	}
	return false
}
