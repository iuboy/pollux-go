package jwt

// The three claim-validation behaviors that Verify inherits from golang-jwt's
// defaults and this package keeps on purpose (see the package doc). None is
// reachable without the signing key. The tests pin the documented behavior for
// every verifier family, so that a golang-jwt upgrade which changes it fails
// here and forces the doc to be updated.

import (
	"fmt"
	"testing"
	"time"

	gojwt "github.com/golang-jwt/jwt/v5"
)

// claimVerifier is one verifier family together with the alg name and key that
// sign a token for it.
type claimVerifier struct {
	sv  SignerVerifier
	alg string
	key any
}

// claimVerifiers returns one claimVerifier per family, all expecting issuer.
func claimVerifiers(t *testing.T, issuer string) map[string]claimVerifier {
	t.Helper()
	p256, p256Pub := newTestP256Key(t)
	sm2Key, sm2Pub := newTestSM2Key(t)
	esSV, err := NewES256(p256, p256Pub, issuer)
	if err != nil {
		t.Fatalf("NewES256: %v", err)
	}
	sm2SV, err := NewSM2SM3(sm2Key, sm2Pub, issuer)
	if err != nil {
		t.Fatalf("NewSM2SM3: %v", err)
	}
	return map[string]claimVerifier{
		"HS256":  {sv: mustHS256(t, issuer), alg: "HS256", key: testHS256Secret},
		"ES256":  {sv: esSV, alg: "ES256", key: p256},
		"SM2SM3": {sv: sm2SV, alg: "SM2SM3", key: sm2Key},
	}
}

// token signs an arbitrary payload with cv's method and key, so a test
// controls the exact claim encoding.
func (cv claimVerifier) token(t *testing.T, payload string) string {
	t.Helper()
	header := fmt.Sprintf(`{"alg":%q,"typ":"JWT"}`, cv.alg)
	signingInput := b64url([]byte(header)) + "." + b64url([]byte(payload))
	sig, err := gojwt.GetSigningMethod(cv.alg).Sign(signingInput, cv.key)
	if err != nil {
		t.Fatalf("%s sign: %v", cv.alg, err)
	}
	return signingInput + "." + b64url(sig)
}

// verify reports cv's Verify error for payload decoded into plain registered
// claims.
func (cv claimVerifier) verify(t *testing.T, payload string) error {
	t.Helper()
	return cv.sv.Verify(cv.token(t, payload), &gojwt.RegisteredClaims{})
}

// expectAcceptance checks that Verify's outcome for payload is accepted.
func (cv claimVerifier) expectAcceptance(t *testing.T, payload string, accepted bool) {
	t.Helper()
	if err := cv.verify(t, payload); (err == nil) != accepted {
		t.Fatalf("Verify err = %v, want accepted = %v", err, accepted)
	}
}

// TestVerify_DocumentedLenientClaims_QuotedNumericDate：带引号的数字时间戳与 JSON
// 数字同样被接受（RFC 7519 要求的是数字）；比较逻辑不变，过期的仍然被拒。
func TestVerify_DocumentedLenientClaims_QuotedNumericDate(t *testing.T) {
	future := time.Now().Add(time.Hour).Unix()
	past := time.Now().Add(-time.Hour).Unix()

	for family, cv := range claimVerifiers(t, "") {
		t.Run(family, func(t *testing.T) {
			for name, tc := range map[string]struct {
				payload  string
				accepted bool
			}{
				"number, future":  {payload: fmt.Sprintf(`{"exp":%d}`, future), accepted: true},
				"quoted, future":  {payload: fmt.Sprintf(`{"exp":"%d"}`, future), accepted: true},
				"quoted, past":    {payload: fmt.Sprintf(`{"exp":"%d"}`, past)},
				"quoted, garbage": {payload: `{"exp":"tomorrow"}`},
			} {
				t.Run(name, func(t *testing.T) {
					cv.expectAcceptance(t, tc.payload, tc.accepted)
				})
			}
		})
	}
}

// TestVerify_DocumentedLenientClaims_IssuedAtUnchecked：iat 被解码但不与当前时间
// 比较，签发时间在未来的令牌照常通过。
func TestVerify_DocumentedLenientClaims_IssuedAtUnchecked(t *testing.T) {
	issued := time.Now().Add(365 * 24 * time.Hour).Truncate(time.Second)
	payload := fmt.Sprintf(`{"iat":%d,"exp":%d}`, issued.Unix(), issued.Add(time.Hour).Unix())

	for family, cv := range claimVerifiers(t, "") {
		t.Run(family, func(t *testing.T) {
			var claims gojwt.RegisteredClaims
			if err := cv.sv.Verify(cv.token(t, payload), &claims); err != nil {
				t.Fatalf("iat 在未来的令牌被拒: %v", err)
			}
			if claims.IssuedAt == nil || !claims.IssuedAt.Time.Equal(issued) {
				t.Fatalf("iat 未被解码: %+v", claims.IssuedAt)
			}
		})
	}
}

// TestVerify_DocumentedLenientClaims_RepeatedMemberLastWins：载荷里重复的成员名按
// encoding/json 的规则取最后一个——两个 iss 值相同、顺序相反，结果相反。
func TestVerify_DocumentedLenientClaims_RepeatedMemberLastWins(t *testing.T) {
	const issuer = "issuer-A"
	exp := time.Now().Add(time.Hour).Unix()

	for family, cv := range claimVerifiers(t, issuer) {
		t.Run(family, func(t *testing.T) {
			for name, tc := range map[string]struct {
				payload  string
				accepted bool
			}{
				"expected issuer last": {
					payload:  fmt.Sprintf(`{"iss":"issuer-B","iss":%q,"exp":%d}`, issuer, exp),
					accepted: true,
				},
				"other issuer last": {
					payload: fmt.Sprintf(`{"iss":%q,"iss":"issuer-B","exp":%d}`, issuer, exp),
				},
			} {
				t.Run(name, func(t *testing.T) {
					cv.expectAcceptance(t, tc.payload, tc.accepted)
				})
			}
		})
	}
}
