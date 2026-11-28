package smx509

import (
	"crypto/x509"
	"testing"
)

// The enum-based view of the signature algorithm is lossy (SM2 values are
// downgraded to Unknown after ToStdCertificate), so this predicate parses the
// DER. Anchor both facts.
func TestIsSM2WithSM3Signed(t *testing.T) {
	sm2CA := newCA(t, true, nil)
	p256CA := newCA(t, false, nil)

	if !IsSM2WithSM3Signed(sm2CA.cert) {
		t.Error("SM2-signed certificate not recognized")
	}
	if IsSM2WithSM3Signed(p256CA.cert) {
		t.Error("ECDSA-signed certificate reported as SM2-with-SM3")
	}
	if IsSM2WithSM3Signed(nil) {
		t.Error("nil certificate reported as SM2-with-SM3")
	}
	if IsSM2WithSM3Signed(&x509.Certificate{Raw: []byte{0x30, 0x03, 0x02, 0x01, 0x00}}) {
		t.Error("unparseable DER reported as SM2-with-SM3")
	}
}
