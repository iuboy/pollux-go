package sm2

// 2026-11 补审（T40）：点编码函数对不在 SM2 曲线上的输入不再 panic，以及
// SEC1 编码的 SM2 私钥能被解析。

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"testing"

	gmsmSMX509 "github.com/emmansun/gmsm/smx509"
)

func newOffCurveKey(t *testing.T, curve elliptic.Curve) *ecdsa.PublicKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &key.PublicKey
}

// TestPublicKeyEncoders_RejectOffCurveInput：标准 P-256 与 SM2 P-256 只差一条
// 曲线，很容易混用。此前两个编码函数把点连同 SM2 曲线交给 crypto/elliptic，
// 后者对不在曲线上的点直接 panic——而且是在握手时而不是配置密钥时。
func TestPublicKeyEncoders_RejectOffCurveInput(t *testing.T) {
	sm2Key, err := GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// A standard P-256 key: the same bit size as SM2, a different curve.
	p256 := newOffCurveKey(t, elliptic.P256())
	p384 := newOffCurveKey(t, elliptic.P384())
	// A point with SM2 coordinates but no curve at all.
	noCurve := &ecdsa.PublicKey{X: sm2Key.X, Y: sm2Key.Y}

	for name, tc := range map[string]struct {
		pub  *ecdsa.PublicKey
		want bool // an SM2 point: encoding expected
	}{
		"SM2 key":                    {pub: &sm2Key.PublicKey, want: true},
		"nil":                        {pub: nil},
		"standard P-256 key":         {pub: p256},
		"P-384 key":                  {pub: p384},
		"SM2 coordinates, nil curve": {pub: noCurve},
	} {
		t.Run(name, func(t *testing.T) {
			// Must not panic for any of them.
			compressed := CompressPublicKey(tc.pub)
			uncompressed := MarshalUncompressed(tc.pub)
			if !tc.want {
				if compressed != nil || uncompressed != nil {
					t.Errorf("encoded a key that is not on the SM2 curve (%d / %d bytes)", len(compressed), len(uncompressed))
				}
				return
			}
			if len(compressed) != 33 || len(uncompressed) != 65 {
				t.Fatalf("encoded sizes %d / %d, want 33 / 65", len(compressed), len(uncompressed))
			}
			back, err := DecompressPublicKey(compressed)
			if err != nil {
				t.Fatalf("DecompressPublicKey: %v", err)
			}
			if !Equal(back, &sm2Key.PublicKey) {
				t.Error("compress -> decompress does not round-trip the SM2 key")
			}
			full, err := UnmarshalUncompressed(uncompressed)
			if err != nil {
				t.Fatalf("UnmarshalUncompressed: %v", err)
			}
			if !Equal(full, &sm2Key.PublicKey) {
				t.Error("marshal -> unmarshal does not round-trip the SM2 key")
			}
		})
	}
}

// TestParsePrivateKeyFromPEM_SEC1：SEC1（"EC PRIVATE KEY"）编码的 SM2 私钥——
// 旧版 OpenSSL 与不少国密工具的默认输出——必须能解析。此前这个分支只走标准
// 库，而标准库不认识 SM2 的曲线 OID，结果报 "no key found in PEM data"。
func TestParsePrivateKeyFromPEM_SEC1(t *testing.T) {
	key, err := GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := gmsmSMX509.MarshalECPrivateKey(&key.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	sec1PEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})

	parsed, err := ParsePrivateKeyFromPEM(sec1PEM)
	if err != nil {
		t.Fatalf("ParsePrivateKeyFromPEM(SEC1 SM2 key): %v", err)
	}
	if !parsed.Equal(key) {
		t.Fatal("the SEC1 key does not parse back to the same private key")
	}

	// A SEC1 key on a standard curve parses, and is then refused as not SM2.
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256DER, err := gmsmSMX509.MarshalECPrivateKey(p256Key)
	if err != nil {
		t.Fatal(err)
	}
	p256PEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: p256DER})
	if _, err := ParsePrivateKeyFromPEM(p256PEM); !errors.Is(err, ErrNotSM2Key) {
		t.Fatalf("SEC1 P-256 key: err = %v, want ErrNotSM2Key", err)
	}

	// A block that is no EC key at all is still "no key found".
	der2, _ := gmsmSMX509.MarshalPKCS8PrivateKey(key)
	if bytes.Equal(der2, der) {
		t.Fatal("test vectors collide")
	}
	other := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: []byte{0x30, 0x03, 0x02, 0x01, 0x01}})
	if _, err := ParsePrivateKeyFromPEM(other); !errors.Is(err, ErrNoKeyInPEM) {
		t.Fatalf("garbage in an EC PRIVATE KEY block: err = %v, want ErrNoKeyInPEM", err)
	}
}
