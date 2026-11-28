package jwt

// Forged tokens against every verifier family: the classic algorithm-confusion
// shapes that a verifier must never accept, for each of HS256, ES256 and
// SM2SM3. The cross-family cases (a genuine token of one family presented to a
// verifier of another) are pinned by the per-family tests; this file covers the
// hand-built shapes.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	gojwt "github.com/golang-jwt/jwt/v5"

	"github.com/iuboy/pollux-go/sm2"
)

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// forgedToken assembles header.payload.signature from raw parts.
func forgedToken(header, payload string, sig []byte) string {
	return b64url([]byte(header)) + "." + b64url([]byte(payload)) + "." + b64url(sig)
}

// hs256Over signs "header.payload" with key using HMAC-SHA256.
func hs256Over(key []byte, header, payload string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(b64url([]byte(header)) + "." + b64url([]byte(payload))))
	return m.Sum(nil)
}

// relabel returns tok with its header's alg replaced; payload and signature
// are untouched, so the signature no longer matches the header.
func relabel(t *testing.T, tok, alg string) string {
	t.Helper()
	parts := strings.Split(tok, ".")
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	var h map[string]any
	if err := json.Unmarshal(raw, &h); err != nil {
		t.Fatal(err)
	}
	h["alg"] = alg
	hb, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	return b64url(hb) + "." + parts[1] + "." + parts[2]
}

// futureClaims is a payload that satisfies an issuer-A verifier with aud-A.
func futureClaims() string {
	return fmt.Sprintf(`{"iss":"issuer-A","aud":"aud-A","exp":%d}`, time.Now().Add(time.Hour).Unix())
}

// TestVerify_RejectsForgedTokens：每个签名族的验证器都必须拒绝 alg=none、
// 改写过 alg 的令牌，以及「拿验证器公钥当 HMAC 密钥」的 HS256 令牌。
func TestVerify_RejectsForgedTokens(t *testing.T) {
	sm2Key, err := sm2.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sm2Pub := &sm2Key.PublicKey
	sm2SV, err := NewSM2SM3(sm2Key, sm2Pub, "issuer-A")
	if err != nil {
		t.Fatal(err)
	}
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	esSV, err := NewES256(p256Key, &p256Key.PublicKey, "issuer-A")
	if err != nil {
		t.Fatal(err)
	}
	hsSV, err := NewHS256([]byte("0123456789abcdef0123456789abcdef"), "issuer-A")
	if err != nil {
		t.Fatal(err)
	}

	// The public keys as an attacker would serialize them.
	n := 32
	sm2PubBytes := append([]byte{4}, make([]byte, 2*n)...)
	sm2Pub.X.FillBytes(sm2PubBytes[1 : 1+n])
	sm2Pub.Y.FillBytes(sm2PubBytes[1+n:])
	p256PubBytes := append([]byte{4}, make([]byte, 2*n)...)
	p256Key.X.FillBytes(p256PubBytes[1 : 1+n])
	p256Key.Y.FillBytes(p256PubBytes[1+n:])

	// Controls: each verifier accepts its own token (aud-A is in the claims,
	// so set it where the forged payloads rely on it).
	for _, sv := range []SignerVerifier{sm2SV, esSV, hsSV} {
		sv.SetAudience("aud-A")
	}
	type family struct {
		name     string
		sv       SignerVerifier
		genuine  func(t *testing.T) string
		pubBytes []byte
	}
	families := []family{
		{"SM2SM3", sm2SV, func(t *testing.T) string { return signClaims(t, sm2SV) }, sm2PubBytes},
		{"ES256", esSV, func(t *testing.T) string { return signClaims(t, esSV) }, p256PubBytes},
		{"HS256", hsSV, func(t *testing.T) string { return signClaims(t, hsSV) }, nil},
	}

	for _, f := range families {
		t.Run(f.name, func(t *testing.T) {
			genuine := f.genuine(t)
			if err := f.sv.Verify(genuine, &RegisteredClaims{}); err != nil {
				t.Fatalf("control: the verifier rejected its own token: %v", err)
			}
			reject := func(name, tok string) {
				t.Helper()
				if err := f.sv.Verify(tok, &RegisteredClaims{}); err == nil {
					t.Errorf("%s: forged token accepted", name)
				}
			}
			reject("alg=none", forgedToken(`{"alg":"none","typ":"JWT"}`, futureClaims(), nil))
			reject("alg=none with a junk signature", forgedToken(`{"alg":"none","typ":"JWT"}`, futureClaims(), []byte("junk")))
			for _, other := range []string{"HS256", "HS512", "ES256", "SM2SM3", "RS256", "none"} {
				if other == f.name {
					continue
				}
				reject("own token relabelled alg="+other, relabel(t, genuine, other))
			}
			if f.pubBytes != nil {
				reject("HS256 token keyed with the verifier's public key",
					forgedToken(`{"alg":"HS256","typ":"JWT"}`, futureClaims(), hs256Over(f.pubBytes, `{"alg":"HS256","typ":"JWT"}`, futureClaims())))
			}
		})
	}
}

// signClaims issues an issuer-A / aud-A token with sv, valid for an hour.
func signClaims(t *testing.T, sv Signer) string {
	t.Helper()
	tok, err := sv.Sign(&RegisteredClaims{
		Issuer:    "issuer-A",
		Audience:  gojwt.ClaimStrings{"aud-A"},
		ExpiresAt: gojwt.NewNumericDate(time.Now().Add(time.Hour)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return tok
}
