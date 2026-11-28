package jwt

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"errors"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/iuboy/pollux-go/sm2"
)

func newTestP256Key(t *testing.T) (*ecdsa.PrivateKey, *ecdsa.PublicKey) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), nil)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey err = %v", err)
	}
	return priv, &priv.PublicKey
}

func TestNewES256SignVerifyRoundTrip(t *testing.T) {
	priv, pub := newTestP256Key(t)
	sv, err := NewES256(priv, pub, "issuer-test")
	if err != nil {
		t.Fatalf("NewES256 err = %v", err)
	}
	if got := sv.Algorithm(); got != AlgES256 {
		t.Fatalf("Algorithm() = %q, want %q", got, AlgES256)
	}
	now := time.Now()
	claims := &jwt.RegisteredClaims{
		Subject:   "alice",
		Issuer:    "issuer-test",
		IssuedAt:  jwt.NewNumericDate(now),
		ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute)),
	}
	token, err := sv.Sign(claims)
	if err != nil {
		t.Fatalf("Sign err = %v", err)
	}
	var out jwt.RegisteredClaims
	if err := sv.Verify(token, &out); err != nil {
		t.Fatalf("Verify err = %v", err)
	}
	if out.Subject != "alice" {
		t.Fatalf("Subject = %q, want alice", out.Subject)
	}
}

func TestNewES256AlgConfusionRejected(t *testing.T) {
	// An SM2-signed token must not verify under the ES256 verifier even
	// though both curves are 256-bit: the alg header mismatch is the
	// alg-confusion defense.
	priv, _ := newTestP256Key(t)
	es256, err := NewES256(priv, &priv.PublicKey, "issuer-test")
	if err != nil {
		t.Fatalf("NewES256 err = %v", err)
	}
	sm2Priv, err := sm2.GenerateKeyDefault()
	if err != nil {
		t.Fatalf("sm2.GenerateKeyDefault err = %v", err)
	}
	gm, err := NewSM2SM3(sm2Priv, &sm2Priv.PublicKey, "issuer-test")
	if err != nil {
		t.Fatalf("NewSM2SM3 err = %v", err)
	}
	now := time.Now()
	token, err := gm.Sign(&jwt.RegisteredClaims{
		Subject:   "alice",
		Issuer:    "issuer-test",
		ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute)),
	})
	if err != nil {
		t.Fatalf("Sign err = %v", err)
	}
	var out jwt.RegisteredClaims
	if err := es256.Verify(token, &out); !errors.Is(err, ErrAlgorithmMismatch) {
		t.Fatalf("Verify err = %v, want ErrAlgorithmMismatch", err)
	}
}

func TestNewES256CurveMismatchRejected(t *testing.T) {
	// SM2 公钥与标准 P-256 同为 256 位曲线，但参数不同——公钥面经
	// *ecdsa.PublicKey 传入（sm2.PublicKey 即其别名），构造期按曲线参数拒绝。
	sm2Priv, err := sm2.GenerateKeyDefault()
	if err != nil {
		t.Fatalf("sm2.GenerateKeyDefault err = %v", err)
	}
	if _, err := NewES256(nil, &sm2Priv.PublicKey, ""); !errors.Is(err, ErrInvalidES256Curve) {
		t.Fatalf("NewES256(SM2 pub) err = %v, want ErrInvalidES256Curve", err)
	}
	// 标准库其他曲线（P-384）的私钥同样拒绝。
	p384, err := ecdsa.GenerateKey(elliptic.P384(), nil)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey(P-384) err = %v", err)
	}
	if _, err := NewES256(p384, &p384.PublicKey, ""); !errors.Is(err, ErrInvalidES256Curve) {
		t.Fatalf("NewES256(P-384 key) err = %v, want ErrInvalidES256Curve", err)
	}
	if _, err := NewES256(nil, nil, ""); err == nil {
		t.Fatalf("NewES256(nil, nil) err = nil, want error")
	}
}

func TestNewES256ExpiredAndAudience(t *testing.T) {
	priv, pub := newTestP256Key(t)
	sv, err := NewES256(priv, pub, "issuer-test")
	if err != nil {
		t.Fatalf("NewES256 err = %v", err)
	}
	now := time.Now()
	expired, err := sv.Sign(&jwt.RegisteredClaims{
		Subject:   "alice",
		Issuer:    "issuer-test",
		ExpiresAt: jwt.NewNumericDate(now.Add(-time.Minute)),
	})
	if err != nil {
		t.Fatalf("Sign err = %v", err)
	}
	var out jwt.RegisteredClaims
	if err := sv.Verify(expired, &out); err == nil {
		t.Fatalf("Verify(expired) err = nil, want error")
	}

	audToken, err := sv.Sign(&jwt.RegisteredClaims{
		Subject:   "alice",
		Issuer:    "issuer-test",
		ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute)),
		Audience:  jwt.ClaimStrings{"other-service"},
	})
	if err != nil {
		t.Fatalf("Sign err = %v", err)
	}
	sv.SetAudience("wasat-console")
	if err := sv.Verify(audToken, &out); err == nil {
		t.Fatalf("Verify(wrong audience) err = nil, want error")
	}
}

func TestNewES256HalfConfiguredAndZeroize(t *testing.T) {
	priv, pub := newTestP256Key(t)
	verifyOnly, err := NewES256(nil, pub, "")
	if err != nil {
		t.Fatalf("NewES256 err = %v", err)
	}
	if _, err := verifyOnly.Sign(&jwt.RegisteredClaims{}); err == nil {
		t.Fatalf("Sign on verify-only instance err = nil, want error")
	}
	signOnly, err := NewES256(priv, nil, "")
	if err != nil {
		t.Fatalf("NewES256 err = %v", err)
	}
	var out jwt.RegisteredClaims
	if err := signOnly.Verify("x", &out); err == nil {
		t.Fatalf("Verify on sign-only instance err = nil, want error")
	}
	// Zeroize 在具体类型上（不属 SignerVerifier 接口），经接口断言触达。
	z, ok := signOnly.(interface{ Zeroize() })
	if !ok {
		t.Fatalf("signer does not expose Zeroize")
	}
	z.Zeroize()
	now := time.Now()
	if _, err := signOnly.Sign(&jwt.RegisteredClaims{
		ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute)),
	}); err == nil {
		t.Fatalf("Sign after Zeroize err = nil, want error")
	}
}
