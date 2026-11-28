package cert

// 2026-11 补审（T40）：统一门面的三个收口。
//
//   - LoadKeyPairPEM 接受标准密钥对（此前只认 SM2，尽管包文档说它同时是标准
//     X.509 的门面，而 BuildClient/ServerTLSConfig 吃的正是标准密钥对）。
//   - 文件加载器拒绝组或其他用户可访问的私钥文件。
//   - BuildServerTLSConfig 对「要求校验客户端证书却没有 CA 池」构造期报错。

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// standardKeyPair returns a self-signed certificate and its private key in the
// given PEM forms: keyType "" means a PKCS#8 "PRIVATE KEY" block.
func standardKeyPair(t *testing.T, pub any, priv any, keyBlockType string) (certPEM, keyPEM []byte) {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	var keyDER []byte
	switch k := priv.(type) {
	case *ecdsa.PrivateKey:
		if keyBlockType == "" {
			keyDER, err = x509.MarshalPKCS8PrivateKey(k)
		} else {
			keyDER, err = x509.MarshalECPrivateKey(k)
		}
	case *rsa.PrivateKey:
		if keyBlockType == "" {
			keyDER, err = x509.MarshalPKCS8PrivateKey(k)
		} else {
			keyDER = x509.MarshalPKCS1PrivateKey(k)
		}
	case ed25519.PrivateKey:
		keyDER, err = x509.MarshalPKCS8PrivateKey(k)
	default:
		t.Fatalf("unsupported key type %T", priv)
	}
	if err != nil {
		t.Fatal(err)
	}
	if keyBlockType == "" {
		keyBlockType = "PRIVATE KEY"
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: keyBlockType, Bytes: keyDER})
}

// TestLoadKeyPairPEM_StandardKeyPairs：标准密钥对——SEC1 与 PKCS#8 的 ECDSA、
// PKCS#1 与 PKCS#8 的 RSA、Ed25519——都要能加载，且密钥不匹配仍然报错。
func TestLoadKeyPairPEM_StandardKeyPairs(t *testing.T) {
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherP256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	for name, tc := range map[string]struct {
		pub, priv any
		keyType   string
	}{
		"ECDSA P-256, SEC1":   {pub: &p256.PublicKey, priv: p256, keyType: "EC PRIVATE KEY"},
		"ECDSA P-256, PKCS#8": {pub: &p256.PublicKey, priv: p256},
		"RSA 2048, PKCS#1":    {pub: &rsaKey.PublicKey, priv: rsaKey, keyType: "RSA PRIVATE KEY"},
		"RSA 2048, PKCS#8":    {pub: &rsaKey.PublicKey, priv: rsaKey},
		"Ed25519, PKCS#8":     {pub: edKey.Public(), priv: edKey},
	} {
		t.Run(name, func(t *testing.T) {
			certPEM, keyPEM := standardKeyPair(t, tc.pub, tc.priv, tc.keyType)
			pair, err := LoadKeyPairPEM(certPEM, keyPEM)
			if err != nil {
				t.Fatalf("LoadKeyPairPEM: %v", err)
			}
			if len(pair.Certificate) != 1 || pair.PrivateKey == nil {
				t.Fatalf("incomplete pair: %d certs, key %T", len(pair.Certificate), pair.PrivateKey)
			}
			// The loaded pair must be usable by crypto/tls as-is.
			if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
				t.Fatalf("control: crypto/tls rejects the pair: %v", err)
			}
		})
	}

	// A key that does not match the certificate is still refused.
	certPEM, _ := standardKeyPair(t, &p256.PublicKey, p256, "")
	_, wrongKeyPEM := standardKeyPair(t, &otherP256.PublicKey, otherP256, "")
	if _, err := LoadKeyPairPEM(certPEM, wrongKeyPEM); err == nil {
		t.Fatal("a standard key pair with mismatched key was accepted")
	}
}

// TestLoadKeyPairFiles_KeyFilePermissions：私钥文件对组或其他用户可访问时拒绝
// 加载；证书文件的权限不管；符号链接按它指向的文件算。
func TestLoadKeyPairFiles_KeyFilePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("permission bits carry no such meaning on Windows")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM := standardKeyPair(t, &key.PublicKey, key, "")
	dir := t.TempDir()
	certFile := filepath.Join(dir, "server.crt")
	if err := os.WriteFile(certFile, certPEM, 0o644); err != nil {
		t.Fatal(err)
	}

	load := func(t *testing.T, name string, mode os.FileMode) error {
		t.Helper()
		keyFile := filepath.Join(dir, name)
		if err := os.WriteFile(keyFile, keyPEM, mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(keyFile, mode); err != nil { // WriteFile is subject to the umask
			t.Fatal(err)
		}
		_, err := LoadKeyPairFiles(certFile, keyFile)
		return err
	}

	for name, tc := range map[string]struct {
		mode    os.FileMode
		wantErr bool
	}{
		"0600":                  {mode: 0o600},
		"0400":                  {mode: 0o400},
		"0644 (umask default)":  {mode: 0o644, wantErr: true},
		"0640 (group-readable)": {mode: 0o640, wantErr: true},
		"0604 (other-readable)": {mode: 0o604, wantErr: true},
		"0620 (group-writable)": {mode: 0o620, wantErr: true},
		"0666":                  {mode: 0o666, wantErr: true},
	} {
		t.Run(name, func(t *testing.T) {
			err := load(t, fmt.Sprintf("server-%.3o.key", tc.mode), tc.mode)
			if !tc.wantErr {
				if err != nil {
					t.Fatalf("mode %.3o: %v", tc.mode, err)
				}
				return
			}
			if !errors.Is(err, ErrInsecureKeyPermissions) {
				t.Fatalf("mode %.3o: err = %v, want ErrInsecureKeyPermissions", tc.mode, err)
			}
		})
	}

	// A symlink is judged by the file it points at.
	if err := load(t, "tight.key", 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.key")
	if err := os.Symlink(filepath.Join(dir, "tight.key"), link); err == nil {
		if _, err := LoadKeyPairFiles(certFile, link); err != nil {
			t.Fatalf("symlink to a 0600 key: %v", err)
		}
		if err := os.Symlink(filepath.Join(dir, "loose.key"), link); err == nil {
			os.WriteFile(filepath.Join(dir, "loose.key"), keyPEM, 0o644)
			os.Chmod(filepath.Join(dir, "loose.key"), 0o644)
			if err := os.Remove(link); err == nil {
				_ = os.Symlink(filepath.Join(dir, "loose.key"), link)
				if _, err := LoadKeyPairFiles(certFile, link); !errors.Is(err, ErrInsecureKeyPermissions) {
					t.Fatalf("symlink to a 0644 key: err = %v, want ErrInsecureKeyPermissions", err)
				}
			}
		}
	}

	// The byte-based loader is the escape hatch for deployments that manage
	// permissions by other means.
	if _, err := LoadKeyPairPEM(certPEM, keyPEM); err != nil {
		t.Fatalf("LoadKeyPairPEM: %v", err)
	}
}

// TestBuildServerTLSConfig_ClientCAPoolRequired：要求校验客户端证书时必须给 CA
// 池，否则在构造期就报错，而不是等到握手时以一条不透明的错误拒绝所有客户端。
func TestBuildServerTLSConfig_ClientCAPoolRequired(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM := standardKeyPair(t, &key.PublicKey, key, "")
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	base := func(auth tls.ClientAuthType) TLSProxyServerOptions {
		return TLSProxyServerOptions{Certificates: []tls.Certificate{pair}, ClientAuth: auth}
	}

	for name, auth := range map[string]tls.ClientAuthType{
		"RequireAndVerifyClientCert": tls.RequireAndVerifyClientCert,
		"VerifyClientCertIfGiven":    tls.VerifyClientCertIfGiven,
	} {
		if _, err := BuildServerTLSConfig(base(auth)); err == nil {
			t.Errorf("%s without ClientCAs: accepted, want an error", name)
		}
		opts := base(auth)
		opts.ClientCAs = NewPool()
		if _, err := BuildServerTLSConfig(opts); err != nil {
			t.Errorf("%s with ClientCAs: %v", name, err)
		}
	}

	// Modes that do not verify need no pool.
	for name, auth := range map[string]tls.ClientAuthType{
		"NoClientCert":         tls.NoClientCert,
		"RequestClientCert":    tls.RequestClientCert,
		"RequireAnyClientCert": tls.RequireAnyClientCert,
	} {
		if _, err := BuildServerTLSConfig(base(auth)); err != nil {
			t.Errorf("%s without ClientCAs: %v", name, err)
		}
	}
}
