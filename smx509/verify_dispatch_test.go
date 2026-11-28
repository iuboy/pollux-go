package smx509

// Verify's choice of backend must not change which chains verify. An
// SM2-keyed leaf goes to gmsm without a crypto/x509 attempt only when it is
// signed with SM2-with-SM3, the one case where that attempt cannot succeed.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"testing"

	"github.com/emmansun/gmsm/sm2"
	smx509 "github.com/emmansun/gmsm/smx509"
)

// TestVerify_SM2KeyedLeafSignedByStandardCA: an exotic but well-formed chain —
// a P-256 CA signing a leaf whose key is SM2. crypto/x509 verifies it (the
// leaf's key type is irrelevant to the signature check), and so did Verify
// before it dispatched by key type; it still must.
func TestVerify_SM2KeyedLeafSignedByStandardCA(t *testing.T) {
	ca := newCA(t, false, nil)
	leafKey, err := sm2.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate SM2 leaf key: %v", err)
	}
	tmpl := leafTemplate()
	// gmsm encodes an SM2 public key under a signer of any key type; the
	// standard library does not know the curve.
	smTmpl, err := ToSMX509Certificate(tmpl)
	if err != nil {
		t.Fatalf("convert leaf template: %v", err)
	}
	smParent, err := ToSMX509Certificate(ca.cert)
	if err != nil {
		t.Fatalf("convert CA: %v", err)
	}
	der, err := smx509.CreateCertificate(rand.Reader, smTmpl, smParent, &leafKey.PublicKey, ca.key)
	if err != nil {
		t.Fatalf("create SM2-keyed leaf signed by the P-256 CA: %v", err)
	}
	// The standard library cannot parse this leaf ("unsupported elliptic
	// curve"); it has to come in through the SM2-aware parser.
	leaf, err := ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	if !IsSM2PublicKey(leaf.PublicKey) {
		t.Fatal("the leaf does not carry an SM2 key")
	}
	if IsSM2WithSM3Signed(leaf) {
		t.Fatal("the leaf is signed with SM2-with-SM3; the test needs a standard signature")
	}
	roots := NewCertPool()
	roots.AddCert(ca.cert)

	if err := Verify(leaf, VerifyOptions{Roots: roots}); err != nil {
		t.Fatalf("Verify of an SM2-keyed leaf signed by a P-256 CA: %v; want success (crypto/x509 verifies this chain)", err)
	}
	// And the same chain under the standard library, as the reference.
	stdRoots := x509.NewCertPool()
	stdRoots.AddCert(ca.cert)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: stdRoots}); err != nil {
		t.Fatalf("crypto/x509 rejects the reference chain: %v", err)
	}

	// The P-256 leaf under the same CA, for symmetry: unaffected by the dispatch.
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-256 leaf key: %v", err)
	}
	der, err = CreateCertificate(leafTemplate(), ca.cert, &p256Key.PublicKey, ca.key)
	if err != nil {
		t.Fatalf("create P-256 leaf: %v", err)
	}
	if leaf, err = x509.ParseCertificate(der); err != nil {
		t.Fatalf("parse P-256 leaf: %v", err)
	}
	if err := Verify(leaf, VerifyOptions{Roots: roots}); err != nil {
		t.Fatalf("Verify of a P-256 leaf: %v", err)
	}
}
