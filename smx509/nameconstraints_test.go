package smx509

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
)

// The structures below build a name constraints extension in the de-facto wire
// shape (implicitly tagged [0]/[1] wrapping SEQUENCE OF GeneralSubtree) — the
// encoding crypto/x509, OpenSSL and gmsm all produce and accept. A certificate
// created through CreateCertificate cannot carry a host-bits constraint (both
// creation paths mask the address), so the extension is injected raw via
// ExtraExtensions.

type ncIPSubtree struct {
	IP []byte `asn1:"tag:7"`
}

type ncIPBody struct {
	Permitted []ncIPSubtree `asn1:"tag:0,optional"`
	Excluded  []ncIPSubtree `asn1:"tag:1,optional"`
}

type ncDNSSubtree struct {
	DNS []byte `asn1:"tag:2"`
}

type ncDNSBody struct {
	Excluded []ncDNSSubtree `asn1:"tag:1,optional"`
}

var oidNameConstraints = asn1.ObjectIdentifier{2, 5, 29, 30}

func ncValue(t *testing.T, body any) []byte {
	t.Helper()
	der, err := asn1.Marshal(body)
	if err != nil {
		t.Fatalf("marshal name constraints: %v", err)
	}
	return der
}

func ncExt(t *testing.T, body any) pkix.Extension {
	t.Helper()
	return pkix.Extension{Id: oidNameConstraints, Critical: true, Value: ncValue(t, body)}
}

// ipWithMask encodes an iPAddress GeneralSubtree: address || mask.
func ipWithMask(ip net.IP, ones, bits int) []byte {
	return append(append([]byte{}, ip.To4()...), net.CIDRMask(ones, bits)...)
}

var (
	hostBits10 = ncIPSubtree{IP: []byte{10, 200, 200, 200, 255, 0, 0, 0}} // 10.0.0.0/8 with host bits kept
	clean10    = ncIPSubtree{IP: ipWithMask(net.IP{10, 0, 0, 0}, 8, 32)}
	single9    = ncIPSubtree{IP: []byte{9, 9, 9, 9, 255, 255, 255, 255}} // 9.9.9.9/32
)

func caTemplate(exts ...pkix.Extension) *x509.Certificate {
	now := time.Now()
	return &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "name-constraints test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		ExtraExtensions:       exts,
	}
}

func leafTemplate(ips ...net.IP) *x509.Certificate {
	now := time.Now()
	return &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "leaf"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  ips,
	}
}

// caMaterial is a self-signed CA plus the key that signs its leaves.
type caMaterial struct {
	cert *x509.Certificate
	key  any // *sm2.PrivateKey or *ecdsa.PrivateKey
	kind string
}

var backends = []struct {
	name string
	sm2  bool
}{
	{"SM2 (gmsm smx509)", true},
	{"standard (crypto/x509)", false},
}

func newCA(t *testing.T, sm2Key bool, exts []pkix.Extension) caMaterial {
	t.Helper()
	tmpl := caTemplate(exts...)
	if sm2Key {
		key, err := sm2.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("generate CA key: %v", err)
		}
		der, err := CreateCertificate(tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatalf("create CA: %v", err)
		}
		cert, err := ParseCertificate(der)
		if err != nil {
			t.Fatalf("parse CA: %v", err)
		}
		return caMaterial{cert: cert, key: key, kind: "SM2"}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA: %v", err)
	}
	return caMaterial{cert: cert, key: key, kind: "P-256"}
}

// issue signs a leaf for the given addresses with the CA's key, through the
// same creation function the backend's users would use.
func (ca caMaterial) issue(t *testing.T, ips ...net.IP) *x509.Certificate {
	t.Helper()
	tmpl := leafTemplate(ips...)
	var der []byte
	var err error
	if key, ok := ca.key.(*sm2.PrivateKey); ok {
		leafKey, kerr := sm2.GenerateKey(rand.Reader)
		if kerr != nil {
			t.Fatalf("generate leaf key: %v", kerr)
		}
		der, err = CreateCertificate(tmpl, ca.cert, &leafKey.PublicKey, key)
	} else {
		key := ca.key.(*ecdsa.PrivateKey)
		leafKey, kerr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if kerr != nil {
			t.Fatalf("generate leaf key: %v", kerr)
		}
		der, err = x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &leafKey.PublicKey, key)
	}
	if err != nil {
		t.Fatalf("create leaf: %v", err)
	}
	leaf, err := ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	return leaf
}

func poolWith(certs ...*x509.Certificate) *CertPool {
	pool := NewCertPool()
	for _, c := range certs {
		pool.AddCert(c)
	}
	return pool
}

func TestHasHostBitIPConstraint(t *testing.T) {
	ipv6HostBits := ncIPSubtree{IP: append(net.ParseIP("2001:db8::").To16(), net.CIDRMask(16, 128)...)} // db8 is outside /16
	ipv6Clean := ncIPSubtree{IP: append(net.ParseIP("2001::").To16(), net.CIDRMask(16, 128)...)}
	cases := []struct {
		name string
		exts []pkix.Extension
		want bool
	}{
		{"no name constraints", nil, false},
		{"excluded, network address", []pkix.Extension{ncExt(t, ncIPBody{Excluded: []ncIPSubtree{clean10}})}, false},
		{"permitted, network address", []pkix.Extension{ncExt(t, ncIPBody{Permitted: []ncIPSubtree{clean10}})}, false},
		{"excluded, single host", []pkix.Extension{ncExt(t, ncIPBody{Excluded: []ncIPSubtree{single9}})}, false},
		{"excluded, host bits", []pkix.Extension{ncExt(t, ncIPBody{Excluded: []ncIPSubtree{hostBits10}})}, true},
		{"permitted, host bits", []pkix.Extension{ncExt(t, ncIPBody{Permitted: []ncIPSubtree{hostBits10}})}, true},
		{"host bits behind a clean entry", []pkix.Extension{ncExt(t, ncIPBody{Excluded: []ncIPSubtree{single9, hostBits10}})}, true},
		{"excluded IPv6, network address", []pkix.Extension{ncExt(t, ncIPBody{Excluded: []ncIPSubtree{ipv6Clean}})}, false},
		{"excluded IPv6, host bits", []pkix.Extension{ncExt(t, ncIPBody{Excluded: []ncIPSubtree{ipv6HostBits}})}, true},
		{"dNSName-only constraints", []pkix.Extension{ncExt(t, ncDNSBody{Excluded: []ncDNSSubtree{{DNS: []byte("example.com")}}})}, false},
		{"unparseable extension", []pkix.Extension{{Id: oidNameConstraints, Critical: true, Value: []byte{0x30, 0x02, 0xff, 0xfe}}}, false},
		{"truncated iPAddress subtree", []pkix.Extension{{Id: oidNameConstraints, Critical: true, Value: []byte{0x30, 0x08, 0xa1, 0x06, 0x30, 0x04, 0x87, 0x02, 0x0a, 0xc8}}}, false},
	}
	for _, c := range cases {
		cert := &x509.Certificate{Extensions: c.exts}
		if got := hasHostBitIPConstraint(cert); got != c.want {
			t.Errorf("%s: hasHostBitIPConstraint = %v, want %v", c.name, got, c.want)
		}
	}
	if hasHostBitIPConstraint(nil) {
		t.Error("nil certificate reported as carrying a host-bits constraint")
	}
}

func TestCheckNameConstraintSupportPools(t *testing.T) {
	bad := &x509.Certificate{Extensions: []pkix.Extension{ncExt(t, ncIPBody{Excluded: []ncIPSubtree{hostBits10}})}}
	good := &x509.Certificate{Extensions: []pkix.Extension{ncExt(t, ncIPBody{Excluded: []ncIPSubtree{clean10}})}}

	if err := CheckNameConstraintSupport(nil, nil); err != nil {
		t.Errorf("nil pools: err = %v, want nil", err)
	}
	if err := CheckNameConstraintSupport(poolWith(good), poolWith(good)); err != nil {
		t.Errorf("clean constraints: err = %v, want nil", err)
	}
	if err := CheckNameConstraintSupport(poolWith(bad), nil); !errors.Is(err, ErrUnsupportedNameConstraint) {
		t.Errorf("host-bits CA in roots: err = %v, want ErrUnsupportedNameConstraint", err)
	}
	if err := CheckNameConstraintSupport(nil, poolWith(bad)); !errors.Is(err, ErrUnsupportedNameConstraint) {
		t.Errorf("host-bits CA in intermediates: err = %v, want ErrUnsupportedNameConstraint", err)
	}
}

// The guard must fire on BOTH backends wherever the offending CA is about to
// be consulted. It is the only defense on the standard path when the program
// is built with a Go 1.26.x toolchain (crypto/x509 there skips the
// constraint), and on the SM2 path on every toolchain.
func TestVerifyRejectsHostBitIPConstraint(t *testing.T) {
	exts := []pkix.Extension{ncExt(t, ncIPBody{Excluded: []ncIPSubtree{hostBits10, single9}})}
	for _, b := range backends {
		ca := newCA(t, b.sm2, exts)
		leaf := ca.issue(t, net.IP{10, 1, 2, 3})

		inRoots := VerifyOptions{Roots: poolWith(ca.cert)}
		if err := Verify(leaf, inRoots); !errors.Is(err, ErrUnsupportedNameConstraint) {
			t.Errorf("%s, CA in Roots: Verify err = %v, want ErrUnsupportedNameConstraint", b.name, err)
		}
		inIntermediates := VerifyOptions{Roots: poolWith(ca.cert), Intermediates: poolWith(ca.cert)}
		if err := Verify(leaf, inIntermediates); !errors.Is(err, ErrUnsupportedNameConstraint) {
			t.Errorf("%s, CA in Intermediates: Verify err = %v, want ErrUnsupportedNameConstraint", b.name, err)
		}
	}
}

// A correctly-masked constraint must keep being enforced by both backends:
// the guard only rejects the encoding they cannot enforce.
func TestVerifyStillEnforcesCleanIPConstraint(t *testing.T) {
	exts := []pkix.Extension{ncExt(t, ncIPBody{Excluded: []ncIPSubtree{clean10}})}
	for _, b := range backends {
		ca := newCA(t, b.sm2, exts)
		inside := ca.issue(t, net.IP{10, 1, 2, 3})
		outside := ca.issue(t, net.IP{192, 0, 2, 1})
		opts := VerifyOptions{Roots: poolWith(ca.cert)}

		err := Verify(inside, opts)
		if err == nil || errors.Is(err, ErrUnsupportedNameConstraint) {
			t.Errorf("%s, leaf inside the excluded network: Verify err = %v, want a constraint violation", b.name, err)
		}
		if err := Verify(outside, opts); err != nil {
			t.Errorf("%s, leaf outside the excluded network: Verify err = %v, want nil", b.name, err)
		}
	}
}
