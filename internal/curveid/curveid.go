// Package curveid identifies elliptic curves by their domain parameters.
//
// gmsm and the standard library expose distinct *elliptic.CurveParams-backed
// instances for the same curve, so comparing elliptic.Curve values with ==
// is unreliable across the two. The predicates here compare P/N/B/Gx/Gy
// instead. They are the single definition point for "is this key an SM2 key /
// a P-256 key" used by jwt, jwks, https and the point encoders in sm2;
// smx509.IsSM2Key keeps its pointer-identity convention.
package curveid

import (
	"crypto/elliptic"

	"github.com/emmansun/gmsm/sm2"
)

// IsSM2 reports whether c is the SM2 curve.
func IsSM2(c elliptic.Curve) bool { return sameParams(c, sm2.P256()) }

// IsP256 reports whether c is the standard NIST P-256 curve.
func IsP256(c elliptic.Curve) bool { return sameParams(c, elliptic.P256()) }

// sameParams reports whether c and want carry identical domain parameters.
// A nil curve (or one without parameters) never matches.
func sameParams(c, want elliptic.Curve) bool {
	if c == nil || want == nil {
		return false
	}
	got, w := c.Params(), want.Params()
	if got == nil || w == nil {
		return false
	}
	return got.P.Cmp(w.P) == 0 &&
		got.N.Cmp(w.N) == 0 &&
		got.B.Cmp(w.B) == 0 &&
		got.Gx.Cmp(w.Gx) == 0 &&
		got.Gy.Cmp(w.Gy) == 0
}
