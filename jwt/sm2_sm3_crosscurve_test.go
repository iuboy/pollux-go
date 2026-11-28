package jwt

import (
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// signingInput returns the "header.payload" part of a token whose header
// carries alg, over claims. It is built with the "none" method, so nothing is
// signed: the caller appends whatever signature it wants to exercise.
func signingInput(t *testing.T, alg string, claims jwt.RegisteredClaims) string {
	t.Helper()
	unsigned, err := jwt.NewWithClaims(jwt.SigningMethodNone, claims).SignedString(jwt.UnsafeAllowNoneSignatureType)
	if err != nil {
		t.Fatalf("build token: %v", err)
	}
	header, err := json.Marshal(map[string]string{"alg": alg, "typ": "JWT"})
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(strings.TrimSuffix(unsigned, "."), ".")
	if len(parts) != 2 {
		t.Fatalf("token has %d parts, want 2", len(parts))
	}
	return base64.RawURLEncoding.EncodeToString(header) + "." + parts[1]
}

// withSignature appends sig to a signing input, encoded as golang-jwt encodes it.
func withSignature(signingInput string, sig []byte) string {
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// derSignature encodes an (r, s) pair as the ASN.1 SEQUENCE SM2 signatures use.
func derSignature(t *testing.T, r, s *big.Int) []byte {
	t.Helper()
	b, err := asn1.Marshal(struct{ R, S *big.Int }{r, s})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestSM2SM3_VerifyRejectsP256Key: importing this package registers "SM2SM3"
// in golang-jwt's process-wide registry, so a parser that holds a P-256 key
// can now be pointed at an SM2SM3 token instead of being turned away with
// "signing method (alg) is unavailable". SM2 and P-256 are both 256-bit
// curves with different parameters, and the method accepts any
// *ecdsa.PublicKey — every such token must fail the signature check, with an
// error and without a panic.
func TestSM2SM3_VerifyRejectsP256Key(t *testing.T) {
	p256Priv, p256Pub := newTestP256Key(t)
	now := time.Now()
	claims := jwt.RegisteredClaims{
		Subject: "alice", Issuer: "issuer-test",
		IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute)),
	}
	sm2Input := signingInput(t, string(AlgSM2SM3), claims)

	// The realistic input: what the P-256 key really signed, relabeled. The
	// ES256 signature is over SHA-256 of an ES256 signing input and is
	// delivered raw (r || s), so it is not even DER.
	es256, err := jwt.NewWithClaims(jwt.SigningMethodES256, claims).SignedString(p256Priv)
	if err != nil {
		t.Fatalf("sign ES256: %v", err)
	}
	es256Signature := strings.Split(es256, ".")[2]
	order := p256Pub.Curve.Params().N

	tokens := map[string]string{
		"ES256 signature relabeled": sm2Input + "." + es256Signature,
		"not DER":                   withSignature(sm2Input, []byte("not a signature")),
		"raw r||s":                  withSignature(sm2Input, make([]byte, 64)),
		"r = 0":                     withSignature(sm2Input, derSignature(t, new(big.Int), big.NewInt(1))),
		"r = curve order":           withSignature(sm2Input, derSignature(t, new(big.Int).Set(order), big.NewInt(1))),
		"s = curve order":           withSignature(sm2Input, derSignature(t, big.NewInt(1), new(big.Int).Set(order))),
		"r, s far outside the field": withSignature(sm2Input, derSignature(t,
			new(big.Int).Lsh(big.NewInt(1), 300), new(big.Int).Lsh(big.NewInt(1), 300))),
	}
	for name, token := range tokens {
		// No WithValidMethods: the test is about what the process-wide
		// registration lets a parser try.
		parsed, err := jwt.Parse(token, func(*jwt.Token) (any, error) { return p256Pub, nil })
		if err == nil || (parsed != nil && parsed.Valid) {
			t.Errorf("%s: accepted with a P-256 key (err = %v)", name, err)
			continue
		}
		// The token must be refused by the SIGNATURE check — i.e. it really
		// reached the SM2 method — not by some unrelated claim.
		if !errors.Is(err, jwt.ErrSignatureInvalid) {
			t.Errorf("%s: refused with %v; want the signature check (%v)", name, err, jwt.ErrSignatureInvalid)
		}
	}
}
