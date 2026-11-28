// Package jwks builds RFC 7517 JSON Web Key (JWK) sets from pollux-go public
// keys, covering both crypto regimes behind one shape:
//
//   - Standard P-256 keys → kty "EC", crv "P-256", alg "ES256" (RFC 7518 §3.4
//     curve, standard JWK representation per RFC 7518 §6.2.1).
//   - SM2 keys → kty "EC", crv "SM2", alg "SM2SM3" (the alg value used by
//     [github.com/iuboy/pollux-go/jwt] for GM/T 0009-2012 tokens).
//
// The SM2 "crv": "SM2" value is a pollux-go convention, not a published RFC:
// no RFC in the JOSE family currently defines a JWK curve identifier for SM2.
// It is registered here (single definition point) so every pollux-go consumer
// publishes the same representation. Callers integrating with third-party
// OIDC relying parties on the GM side must treat this as a bilateral
// convention until an RFC lands.
//
// Every key carries a "kid" computed as the RFC 7638 JWK thumbprint of the
// key (SHA-256 over the canonical required-members JSON, base64url-encoded
// without padding). For EC keys the required members are crv, kty, x and y
// (RFC 7638 §3.2.1); the same member set applies to the SM2 convention form.
//
// Key generation is out of scope: use [github.com/iuboy/pollux-go/keycrypt]
// generators (KeyTypeECDSAP256 for ES256, SM2 for GM) to obtain key pairs.
package jwks

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	gmsmSM2 "github.com/emmansun/gmsm/sm2"

	"github.com/iuboy/pollux-go/internal/curveid"
)

// Curve identifiers published in the JWK "crv" member.
const (
	// CurveP256 is the standard NIST P-256 curve identifier (RFC 7518 §6.2.1.1).
	CurveP256 = "P-256"
	// CurveSM2 is the pollux-go convention identifier for the SM2 curve.
	// No published RFC defines an SM2 crv; see the package doc.
	CurveSM2 = "SM2"
)

// ecPointLen is the length of an uncompressed point on a 256-bit curve:
// 0x04 || X(32) || Y(32), per RFC 7518 §6.2.1.2–6.2.1.3.
const ecPointLen = 65

// JWK is an elliptic-curve public key in RFC 7517 §4 / RFC 7518 §6.2.1 form.
// Only the members pollux-go signers actually publish are modeled; secret
// key material has no representation here by design.
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
	Alg string `json:"alg,omitempty"`
	Use string `json:"use,omitempty"`
	Kid string `json:"kid,omitempty"`
}

// JWKSet is the RFC 7517 §5 top-level document: {"keys":[...]}.
type JWKSet struct {
	Keys []JWK `json:"keys"`
}

// NewSet collects keys into a JWKSet document. Empty (Kty-less) entries are
// skipped so callers can compose option slices without pre-filtering.
func NewSet(keys ...JWK) JWKSet {
	out := make([]JWK, 0, len(keys))
	for _, k := range keys {
		if k.Kty == "" {
			continue
		}
		out = append(out, k)
	}
	return JWKSet{Keys: out}
}

// FromECDSA builds the JWK for a standard P-256 public key (alg "ES256",
// matching [github.com/iuboy/pollux-go/jwt.NewES256]). Keys on any other
// curve — SM2 included — are rejected; use [FromSM2] for SM2 keys.
func FromECDSA(pub *ecdsa.PublicKey) (JWK, error) {
	if pub == nil || !curveid.IsP256(pub.Curve) {
		return JWK{}, errors.New("jwks: ES256 public key must be on the standard P-256 curve")
	}
	// ecdsa.PublicKey.Bytes is the non-deprecated way to reach the
	// coordinates. It rejects non-NIST curves ("curve not supported by
	// PublicKey.Bytes"), so the SM2 path must not be routed through here —
	// see FromSM2.
	point, err := pub.Bytes()
	if err != nil {
		return JWK{}, fmt.Errorf("jwks: encode P-256 public key: %w", err)
	}
	return fromPoint(point, CurveP256, "ES256")
}

// FromSM2 builds the JWK for an SM2 public key (alg "SM2SM3", matching
// [github.com/iuboy/pollux-go/jwt.NewSM2SM3]). The "crv": "SM2" member is a
// pollux-go convention (no published RFC defines an SM2 crv; see the package
// doc). Keys not on the SM2 curve are rejected.
func FromSM2(pub *ecdsa.PublicKey) (JWK, error) {
	if pub == nil || !curveid.IsSM2(pub.Curve) {
		return JWK{}, errors.New("jwks: SM2 public key must be on the SM2 curve")
	}
	// ecdsa.PublicKey.Bytes does not support SM2, and sm2.MarshalUncompressed
	// panics on an off-curve point. The gmsm ECDH conversion validates the
	// point and yields its uncompressed encoding without touching the
	// deprecated big.Int fields.
	key, err := gmsmSM2.PublicKeyToECDH(pub)
	if err != nil {
		return JWK{}, fmt.Errorf("jwks: encode SM2 public key: %w", err)
	}
	return fromPoint(key.Bytes(), CurveSM2, "SM2SM3")
}

// fromPoint assembles the EC JWK shape for a curve already validated by the
// caller. point is the uncompressed SEC 1 encoding (0x04 || X || Y).
func fromPoint(point []byte, crv, alg string) (JWK, error) {
	if len(point) != ecPointLen || point[0] != 4 {
		return JWK{}, fmt.Errorf("jwks: unexpected uncompressed point encoding (length %d)", len(point))
	}
	jwk := JWK{
		Kty: "EC",
		Crv: crv,
		// RFC 7518 §6.2.1.2/§6.2.1.3: fixed-width big-endian coordinates,
		// base64url without padding.
		X:   base64.RawURLEncoding.EncodeToString(point[1:33]),
		Y:   base64.RawURLEncoding.EncodeToString(point[33:65]),
		Alg: alg,
		Use: "sig",
	}
	kid, err := thumbprint(jwk)
	if err != nil {
		return JWK{}, err
	}
	jwk.Kid = kid
	return jwk, nil
}

// ecThumbprint is the RFC 7638 §3.2.1 required-member set for EC keys. The
// field order is the lexicographic member order of the canonical JSON.
type ecThumbprint struct {
	Crv string `json:"crv"`
	Kty string `json:"kty"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// thumbprint computes the RFC 7638 §3.1 JWK thumbprint of an EC key: SHA-256
// over the canonical JSON of the required members (crv, kty, x, y —
// lexicographic member order, no whitespace), base64url-encoded without
// padding. SHA-256 is the hash required for EC keys (RFC 7638 §3.2).
func thumbprint(k JWK) (string, error) {
	canonical, err := json.Marshal(ecThumbprint{Crv: k.Crv, Kty: k.Kty, X: k.X, Y: k.Y})
	if err != nil {
		return "", fmt.Errorf("jwks: marshal thumbprint members: %w", err)
	}
	sum := sha256.Sum256(canonical)
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}
