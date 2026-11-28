package smx509

import (
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"net"

	"golang.org/x/crypto/cryptobyte"
	casn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// oidExtensionNameConstraints is id-ce-nameConstraints (RFC 5280 §4.2.1.10).
var oidExtensionNameConstraints = asn1.ObjectIdentifier{2, 5, 29, 30}

// ErrUnsupportedNameConstraint is returned by [Verify], [CheckNameConstraintSupport]
// and the cert package's verification entry points when a trust anchor or
// intermediate carries an iPAddress name constraint whose address has host
// bits outside its own mask (for example 10.200.200.200/8, where the network
// is 10.0.0.0/8).
//
// Why it exists: such a constraint is sorted at the wrong position in the
// verifier's constraint set, and the binary lookup can skip it. With two
// constraints present, a leaf for an address the CA is not allowed to sign for
// verifies successfully. A single host-bits constraint happens to be caught
// by the lookup's fallback slot, which is why the problem is easy to miss in
// tests. Both backends pollux-go builds chains with are affected:
//
//   - gmsm's smx509 (the SM2 path) — a crypto/x509 snapshot that predates the
//     fix for golang/go#79833.
//   - crypto/x509 itself on Go 1.26.x (the standard path) — the fix
//     (CL 787220, masking the address before sorting) is in Go 1.27 but was
//     not backported; go.mod's baseline is 1.26.11.
//
// Rather than rely on a constraint that may not be enforced, chain
// verification refuses to proceed. The guard applies to both paths on every
// toolchain so the outcome does not depend on which Go version built the
// program. The certificates themselves are valid; re-issuing the CA with the
// network address masked (10.0.0.0/8) lifts the restriction.
//
// Scope: only iPAddress constraints are checked — the gap is specific to the
// IP constraint set's ordering. Chains verified by crypto/tls itself (the
// standard TLS handshake, which calls crypto/x509 internally) are outside
// this guard and follow the toolchain's behavior.
var ErrUnsupportedNameConstraint = errors.New("smx509: IP name constraint with non-zero host bits cannot be enforced reliably; re-issue the CA with masked network addresses")

// CheckNameConstraintSupport returns an error wrapping
// [ErrUnsupportedNameConstraint] if any certificate in roots or intermediates
// carries a host-bits iPAddress constraint. nil pools are skipped. Chain
// verification entry points call it before building a chain; callers that
// assemble trust material themselves can call it directly.
func CheckNameConstraintSupport(roots, intermediates *CertPool) error {
	for _, pool := range []*CertPool{roots, intermediates} {
		if pool == nil {
			continue
		}
		for _, cert := range pool.Certificates() {
			if hasHostBitIPConstraint(cert) {
				return fmt.Errorf("%w: %q", ErrUnsupportedNameConstraint, cert.Subject)
			}
		}
	}
	return nil
}

// hasHostBitIPConstraint reports whether cert's name constraints extension
// contains an iPAddress (GeneralName [7]) subtree — permitted or excluded —
// whose address differs from the same address masked with its own mask.
//
// The wire format parsed here is the de-facto one emitted by OpenSSL and Go
// and accepted by gmsm: permittedSubtrees/excludedSubtrees are implicitly
// tagged [0]/[1] SEQUENCE OF GeneralSubtree, each GeneralSubtree a SEQUENCE
// whose first element is the GeneralName. (The strict RFC 5280 EXPLICIT
// nesting is treated as an unhandled extension by both crypto/x509 and
// gmsm, so it never reaches chain matching either way.) A name constraints
// extension that cannot be parsed is left to the chain verifier's judgment.
func hasHostBitIPConstraint(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(oidExtensionNameConstraints) {
			continue
		}
		var outer, permitted, excluded cryptobyte.String
		var have bool
		s := cryptobyte.String(ext.Value)
		if !s.ReadASN1(&outer, casn1.SEQUENCE) || !s.Empty() ||
			!outer.ReadOptionalASN1(&permitted, &have, casn1.Tag(0).ContextSpecific().Constructed()) ||
			!outer.ReadOptionalASN1(&excluded, &have, casn1.Tag(1).ContextSpecific().Constructed()) {
			continue
		}
		if constraintListHasHostBits(permitted) || constraintListHasHostBits(excluded) {
			return true
		}
	}
	return false
}

// constraintListHasHostBits walks a GeneralSubtrees list.
func constraintListHasHostBits(subtrees cryptobyte.String) bool {
	for !subtrees.Empty() {
		var subtree, name cryptobyte.String
		var tag casn1.Tag
		if !subtrees.ReadASN1(&subtree, casn1.SEQUENCE) || !subtree.ReadAnyASN1(&name, &tag) {
			return false // malformed: not this guard's job to diagnose
		}
		// iPAddress: IPv4 is address(4)||mask(4), IPv6 address(16)||mask(16).
		if tag != casn1.Tag(7).ContextSpecific() || (len(name) != 8 && len(name) != 32) {
			continue
		}
		ip, mask := net.IP(name[:len(name)/2]), net.IPMask(name[len(name)/2:])
		if masked := ip.Mask(mask); masked == nil || !masked.Equal(ip) {
			return true
		}
	}
	return false
}
