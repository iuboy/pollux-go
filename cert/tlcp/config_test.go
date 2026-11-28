package certtlcp

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	polluxCert "github.com/iuboy/pollux-go/cert"
	polluxSM2 "github.com/iuboy/pollux-go/sm2"
	polluxSmx509 "github.com/iuboy/pollux-go/smx509"
	polluxTLCP "github.com/iuboy/pollux-go/tlcp"
)

// makeSM2KeyPairPEM generates a throwaway self-signed SM2 certificate and
// returns it with its private key, both PEM-encoded.
func makeSM2KeyPairPEM(t *testing.T, cn string) (certPEM, keyPEM []byte) {
	t.Helper()
	ecPriv, err := ecdsa.GenerateKey(polluxSM2.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate SM2 key: %v", err)
	}
	sm2Priv := new(polluxSM2.PrivateKey)
	if _, err := sm2Priv.FromECPrivateKey(ecPriv); err != nil {
		t.Fatalf("convert SM2 key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		BasicConstraintsValid: true,
	}
	der, err := polluxSmx509.CreateCertificate(tmpl, tmpl, &ecPriv.PublicKey, sm2Priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	key, err := polluxSM2.WritePrivateKeyToPEM(sm2Priv)
	if err != nil {
		t.Fatalf("WritePrivateKeyToPEM: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), key
}

// buildTestDual loads a throwaway sign/enc pair for TLCP config building and
// returns it together with the sign leaf as a parsed certificate.
func buildTestDual(t *testing.T) (*polluxCert.DualCertificate, *x509.Certificate) {
	t.Helper()
	signCert, signKey := makeSM2KeyPairPEM(t, "tlcp-sign")
	encCert, encKey := makeSM2KeyPairPEM(t, "tlcp-enc")
	dual, err := polluxCert.LoadDualCertificatePEM(signCert, signKey, encCert, encKey)
	if err != nil {
		t.Fatalf("LoadDualCertificatePEM: %v", err)
	}
	leaf, err := polluxCert.ParseCertificatePEM(signCert)
	if err != nil {
		t.Fatalf("ParseCertificatePEM: %v", err)
	}
	return dual, leaf
}

func TestBuildConfig_Success(t *testing.T) {
	dual, leaf := buildTestDual(t)
	root := polluxCert.NewPoolFromCerts(leaf)

	cfg, err := BuildConfig(Options{
		Certificates: dual,
		SignRoots:    root,
		EncRoots:     root,
		ClientCAs:    root,
		ServerName:   "tlcp.test",
		ClientAuth:   polluxTLCP.RequireAndVerifyClientCert,
	})
	if err != nil {
		t.Fatalf("BuildConfig: %v", err)
	}
	if cfg.ServerName != "tlcp.test" {
		t.Fatalf("ServerName = %q", cfg.ServerName)
	}
	if len(cfg.CipherSuites) == 0 {
		t.Fatal("cipher suites should default to DefaultCipherSuites")
	}
	if cfg.SignCertificate == nil || cfg.EncCertificate == nil {
		t.Fatal("dual certificates not wired into config")
	}
	if cfg.SignRootCAs == nil || cfg.EncRootCAs == nil {
		t.Fatal("root pools not propagated")
	}
	if len(cfg.ClientCACertificates) == 0 {
		t.Fatal("client CA certs not propagated")
	}
}

func TestBuildConfig_Validation(t *testing.T) {
	if _, err := BuildConfig(Options{}); err == nil {
		t.Fatal("nil dual certificate should be rejected")
	}

	// Zero-value sign side (chain present but no key).
	dual, _ := buildTestDual(t)
	brokenSign := *dual
	brokenSign.Sign.PrivateKey = nil
	if _, err := BuildConfig(Options{Certificates: &brokenSign}); err == nil ||
		!strings.Contains(err.Error(), "sign certificate") {
		t.Fatalf("broken sign side should fail with sign context, got: %v", err)
	}

	// Zero-value enc side (no chain at all).
	brokenEnc := *dual
	brokenEnc.Enc.Certificate = nil
	if _, err := BuildConfig(Options{Certificates: &brokenEnc}); err == nil ||
		!strings.Contains(err.Error(), "encrypt certificate") {
		t.Fatalf("broken enc side should fail with enc context, got: %v", err)
	}
}
