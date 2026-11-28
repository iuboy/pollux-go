package jwks

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"testing"

	"github.com/iuboy/pollux-go/sm2"
)

func testP256(t *testing.T) *ecdsa.PublicKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), nil)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey err = %v", err)
	}
	return &priv.PublicKey
}

func TestFromECDSA(t *testing.T) {
	pub := testP256(t)
	k, err := FromECDSA(pub)
	if err != nil {
		t.Fatalf("FromECDSA err = %v", err)
	}
	if k.Kty != "EC" || k.Crv != CurveP256 || k.Alg != "ES256" || k.Use != "sig" {
		t.Fatalf("JWK shape = %+v", k)
	}
	// 32 字节坐标 → base64url 无填充恒 43 字符（RFC 7518 §6.2.1.2 定宽形态）。
	for name, v := range map[string]string{"x": k.X, "y": k.Y} {
		if len(v) != 43 {
			t.Fatalf("%s length = %d, want 43", name, len(v))
		}
		if _, err := base64.RawURLEncoding.DecodeString(v); err != nil {
			t.Fatalf("%s decode err = %v", name, err)
		}
	}
	if k.Kid == "" {
		t.Fatalf("Kid empty")
	}
	// thumbprint 确定性：同公钥重建得同 kid。
	again, err := FromECDSA(pub)
	if err != nil {
		t.Fatalf("FromECDSA err = %v", err)
	}
	if again.Kid != k.Kid {
		t.Fatalf("Kid not deterministic: %q vs %q", k.Kid, again.Kid)
	}
}

func TestFromSM2AndCrossRejection(t *testing.T) {
	priv, err := sm2.GenerateKeyDefault()
	if err != nil {
		t.Fatalf("sm2.GenerateKeyDefault err = %v", err)
	}
	k, err := FromSM2(&priv.PublicKey)
	if err != nil {
		t.Fatalf("FromSM2 err = %v", err)
	}
	if k.Kty != "EC" || k.Crv != CurveSM2 || k.Alg != "SM2SM3" {
		t.Fatalf("JWK shape = %+v", k)
	}
	if _, err := FromECDSA(&priv.PublicKey); err == nil {
		t.Fatalf("FromECDSA(SM2 key) err = nil, want error")
	}
	p256 := testP256(t)
	if _, err := FromSM2(p256); err == nil {
		t.Fatalf("FromSM2(P-256 key) err = nil, want error")
	}
	if _, err := FromECDSA(nil); err == nil {
		t.Fatalf("FromECDSA(nil) err = nil, want error")
	}
	if _, err := FromSM2(nil); err == nil {
		t.Fatalf("FromSM2(nil) err = nil, want error")
	}
}

// TestThumbprintFormulaAnchor 锚定 RFC 7638 §3.1 规范化公式：EC 必选成员
// crv/kty/x/y 字典序、无空白 JSON、SHA-256、base64url 无填充。RFC 7638 未给
// 出 EC 键的计算例（唯一算例是 RSA 键），故期望值由两条独立实现（本包与
// Python hashlib 复算）交叉核对后固化于此。
func TestThumbprintFormulaAnchor(t *testing.T) {
	k := JWK{Kty: "EC", Crv: "P-256", X: "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4", Y: "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}
	want := "cn-I_WNMClehiVp51i_0VpOENW1upEerA8sEam5hn-s"
	got, err := thumbprint(k)
	if err != nil {
		t.Fatalf("thumbprint err = %v", err)
	}
	if got != want {
		t.Fatalf("thumbprint = %q, want anchored value %q", got, want)
	}
	// 成员序敏感性：非字典序输入必须产生不同指纹（字典序是规范的一部分）。
	bad := fmt.Sprintf(`{"kty":%q,"crv":%q,"x":%q,"y":%q}`, k.Kty, k.Crv, k.X, k.Y)
	sum := sha256.Sum256([]byte(bad))
	if got := base64.RawURLEncoding.EncodeToString(sum[:]); got == want {
		t.Fatalf("non-canonical member order produced the anchored thumbprint")
	}
}

func TestNewSetAndMarshal(t *testing.T) {
	pub := testP256(t)
	a, err := FromECDSA(pub)
	if err != nil {
		t.Fatalf("FromECDSA err = %v", err)
	}
	set := NewSet(a, JWK{})
	if len(set.Keys) != 1 {
		t.Fatalf("NewSet len = %d, want 1 (empty entry skipped)", len(set.Keys))
	}
	body, err := json.Marshal(set)
	if err != nil {
		t.Fatalf("Marshal err = %v", err)
	}
	var back struct {
		Keys []JWK `json:"keys"`
	}
	if err := json.Unmarshal(body, &back); err != nil {
		t.Fatalf("Unmarshal err = %v", err)
	}
	if len(back.Keys) != 1 || back.Keys[0].Kid != a.Kid {
		t.Fatalf("round-trip mismatch: %+v", back.Keys)
	}
	if set := NewSet(); len(set.Keys) != 0 {
		t.Fatalf("NewSet() len = %d, want 0", len(set.Keys))
	}
}

// TestCoordinatesMatchIndependentEncoding 固定坐标切片的正确性：x/y 必须等于
// 密钥坐标按「32 字节大端定宽 + base64url 无填充」独立计算的结果，两条曲线
// 各验一次（FromECDSA 与 FromSM2 取点编码走的是不同的 API）。
func TestCoordinatesMatchIndependentEncoding(t *testing.T) {
	sm2Priv, err := sm2.GenerateKeyDefault()
	if err != nil {
		t.Fatalf("sm2.GenerateKeyDefault err = %v", err)
	}
	sm2JWK, err := FromSM2(&sm2Priv.PublicKey)
	if err != nil {
		t.Fatalf("FromSM2 err = %v", err)
	}
	p256 := testP256(t)
	p256JWK, err := FromECDSA(p256)
	if err != nil {
		t.Fatalf("FromECDSA err = %v", err)
	}
	for name, c := range map[string]struct {
		jwk JWK
		pub *ecdsa.PublicKey
	}{
		"SM2":   {sm2JWK, &sm2Priv.PublicKey},
		"P-256": {p256JWK, p256},
	} {
		wantX := base64.RawURLEncoding.EncodeToString(c.pub.X.FillBytes(make([]byte, 32)))
		wantY := base64.RawURLEncoding.EncodeToString(c.pub.Y.FillBytes(make([]byte, 32)))
		if c.jwk.X != wantX || c.jwk.Y != wantY {
			t.Errorf("%s: coordinates = (x=%q, y=%q), want (x=%q, y=%q)", name, c.jwk.X, c.jwk.Y, wantX, wantY)
		}
	}
}

// TestFromSM2OffCurveDoesNotPanic：曲线对象合法但点不在曲线上时，必须返回
// 错误而不是 panic（sm2.MarshalUncompressed 在同样输入上会 panic）。
func TestFromSM2OffCurveDoesNotPanic(t *testing.T) {
	priv, err := sm2.GenerateKeyDefault()
	if err != nil {
		t.Fatalf("sm2.GenerateKeyDefault err = %v", err)
	}
	bogus := &ecdsa.PublicKey{Curve: priv.Curve, X: big.NewInt(1), Y: big.NewInt(1)}
	if _, err := FromSM2(bogus); err == nil {
		t.Fatalf("FromSM2(off-curve point) err = nil, want error")
	}
}
