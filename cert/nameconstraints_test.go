package cert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/emmansun/gmsm/sm2"

	polluxSmx509 "github.com/iuboy/pollux-go/smx509"
)

// ncIPSubtree / ncIPBody build a name constraints extension in the de-facto
// wire shape (implicitly tagged [1] wrapping SEQUENCE OF GeneralSubtree).
type ncIPSubtree struct {
	IP []byte `asn1:"tag:7"`
}

type ncIPBody struct {
	Excluded []ncIPSubtree `asn1:"tag:1,optional"`
}

// TestVerifyCertificateRejectsHostBitIPConstraint: the facade's standard
// path builds chains with crypto/x509 directly (it does not go through
// smx509.Verify), so it needs the guard of its own. On Go 1.26.x toolchains
// crypto/x509 skips a host-bits IP name constraint; the SM2 path delegates to
// gmsm, which skips it on every toolchain.
func TestVerifyCertificateRejectsHostBitIPConstraint(t *testing.T) {
	nc, err := asn1.Marshal(ncIPBody{Excluded: []ncIPSubtree{
		{IP: []byte{10, 200, 200, 200, 255, 0, 0, 0}}, // 10.0.0.0/8 with host bits kept
		{IP: []byte{9, 9, 9, 9, 255, 255, 255, 255}},
	}})
	if err != nil {
		t.Fatalf("marshal name constraints: %v", err)
	}
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "host-bits CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true, IsCA: true,
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 30}, Critical: true, Value: nc}},
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "leaf"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		IPAddresses: []net.IP{net.IP{10, 1, 2, 3}},
	}

	sm2CAKey, err := sm2.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate SM2 CA key: %v", err)
	}
	sm2LeafKey, err := sm2.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate SM2 leaf key: %v", err)
	}
	sm2CADER, err := polluxSmx509.CreateCertificate(caTmpl, caTmpl, &sm2CAKey.PublicKey, sm2CAKey)
	if err != nil {
		t.Fatalf("create SM2 CA: %v", err)
	}
	sm2CA, err := ParseCertificate(sm2CADER)
	if err != nil {
		t.Fatalf("parse SM2 CA: %v", err)
	}
	sm2LeafDER, err := polluxSmx509.CreateCertificate(leafTmpl, sm2CA, &sm2LeafKey.PublicKey, sm2CAKey)
	if err != nil {
		t.Fatalf("create SM2 leaf: %v", err)
	}
	sm2Leaf, err := ParseCertificate(sm2LeafDER)
	if err != nil {
		t.Fatalf("parse SM2 leaf: %v", err)
	}

	p256CAKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-256 CA key: %v", err)
	}
	p256LeafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-256 leaf key: %v", err)
	}
	p256CADER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &p256CAKey.PublicKey, p256CAKey)
	if err != nil {
		t.Fatalf("create P-256 CA: %v", err)
	}
	p256CA, err := ParseCertificate(p256CADER)
	if err != nil {
		t.Fatalf("parse P-256 CA: %v", err)
	}
	p256LeafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, p256CA, &p256LeafKey.PublicKey, p256CAKey)
	if err != nil {
		t.Fatalf("create P-256 leaf: %v", err)
	}
	p256Leaf, err := ParseCertificate(p256LeafDER)
	if err != nil {
		t.Fatalf("parse P-256 leaf: %v", err)
	}

	for _, c := range []struct {
		name string
		ca   *x509.Certificate
		leaf *x509.Certificate
	}{
		{"SM2 chain", sm2CA, sm2Leaf},
		{"standard chain", p256CA, p256Leaf},
	} {
		err := VerifyCertificate(c.leaf, VerifyOptions{Roots: NewPoolFromCerts(c.ca)})
		if !errors.Is(err, polluxSmx509.ErrUnsupportedNameConstraint) {
			t.Errorf("%s: VerifyCertificate err = %v, want ErrUnsupportedNameConstraint", c.name, err)
		}
	}
}
