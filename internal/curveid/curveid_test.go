package curveid

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	"github.com/emmansun/gmsm/sm2"
)

// The SM2 key comes from gmsm directly: this package's own dependency. The
// pollux-go/sm2 wrapper imports this package (its point encoders ask IsSM2),
// so importing it from an in-package test would close an import cycle.
func TestPredicates(t *testing.T) {
	sm2Key, err := sm2.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("sm2.GenerateKey: %v", err)
	}
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), nil)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), nil)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}

	cases := []struct {
		name  string
		curve elliptic.Curve
		isSM2 bool
		is256 bool
	}{
		{"SM2", sm2Key.Curve, true, false},
		{"P-256", p256Key.Curve, false, true},
		{"P-384", p384Key.Curve, false, false},
		{"nil", nil, false, false},
	}
	for _, c := range cases {
		if got := IsSM2(c.curve); got != c.isSM2 {
			t.Errorf("IsSM2(%s) = %v, want %v", c.name, got, c.isSM2)
		}
		if got := IsP256(c.curve); got != c.is256 {
			t.Errorf("IsP256(%s) = %v, want %v", c.name, got, c.is256)
		}
	}
}
