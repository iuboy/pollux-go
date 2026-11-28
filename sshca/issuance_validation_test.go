package sshca

// 2026-11 补审（T40）：签发与验证的对称性，以及 Key ID 的签发边界校验。
//
// buildCriticalOptions 的注释立过一条原则——签发/验证不对称会让 CA 签出
// 过不了自己验证的证书。补审实测到两处违反：CA 自己签出的带 source-address
// 的用户证书过不了 ValidateCertificate（CheckCert 的支持列表漏了它）；host
// 签名器会把 source-address 写进证书，而验证端对带 critical option 的 host
// 证书一律拒绝。Key ID 则完全不校验，换行与 ESC 序列可以入证。

import (
	"strings"
	"testing"
	"time"

	xssh "golang.org/x/crypto/ssh"
)

func mustKeyPair(t *testing.T) *KeyPair {
	t.Helper()
	kp, err := GenerateED25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return kp
}

func newUserKey(t *testing.T) xssh.PublicKey {
	t.Helper()
	kp, err := GenerateED25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return kp.PublicKey
}

// TestValidateCertificate_SourceAddressRoundTrip：经 CA 自己的请求构造器与
// 签发器签出的、带 source-address 的用户证书，必须能通过同一个 CA 的验证；
// 直接调用 SignCertificate 带 force-command + source-address 的 likewise。
func TestValidateCertificate_SourceAddressRoundTrip(t *testing.T) {
	auth, err := NewAuthorityWithRevocation(mustKeyPair(t), mustKeyPair(t), time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	pub := newUserKey(t)

	perms := GetDefaultUserPermissions()
	perms.SourceAddresses = []string{"10.0.0.0/8", "192.168.0.0/16"}
	req, err := auth.CreateUserCertificateRequest("alice", pub, []string{"alice"}, time.Hour, perms)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := auth.Signer().SignUserCertificate(req)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if got, want := cert.CriticalOptions[criticalOptionSourceAddress], "10.0.0.0/8,192.168.0.0/16"; got != want {
		t.Fatalf("source-address = %q, want %q", got, want)
	}
	if err := auth.ValidateCertificate(cert.Certificate); err != nil {
		t.Fatalf("ValidateCertificate rejected a source-address certificate this CA issued: %v", err)
	}

	// 直接调用路径：force-command 与 source-address 同时出现。
	cert2, err := auth.Signer().SignCertificate(&CertificateRequest{
		Key: pub, KeyID: "bob", ValidPrincipals: []string{"bob"},
		CriticalOptions: []CriticalOption{
			{Name: criticalOptionForceCommand, Value: "uptime"},
			{Name: criticalOptionSourceAddress, Value: "10.0.0.0/8"},
		},
	})
	if err != nil {
		t.Fatalf("issue force-command + source-address: %v", err)
	}
	if err := auth.ValidateCertificate(cert2.Certificate); err != nil {
		t.Fatalf("ValidateCertificate rejected force-command + source-address: %v", err)
	}

	// 放行 source-address 不等于放行一切 critical option：未知名称在签发端
	// 与验证端都仍然拒绝。
	if _, err := auth.Signer().SignCertificate(&CertificateRequest{
		Key: pub, KeyID: "bob", ValidPrincipals: []string{"bob"},
		CriticalOptions: []CriticalOption{{Name: "verify-required", Value: "yes"}},
	}); err == nil {
		t.Fatal("issuance accepted an unknown critical option")
	}
}

// TestSignHostCertificate_RejectsCriticalOptions：host 证书不接受任何 critical
// option——与 ValidateCertificate 对 host 证书的拒绝对称。
func TestSignHostCertificate_RejectsCriticalOptions(t *testing.T) {
	auth, err := NewAuthority(mustKeyPair(t), mustKeyPair(t), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pub := newUserKey(t)
	signer := auth.HostSigner()

	for name, req := range map[string]*CertificateRequest{
		"source-address via Permissions": {
			Key: pub, KeyID: "web1", ValidPrincipals: []string{"web1"},
			Permissions: &Permissions{SourceAddresses: []string{"10.0.0.0/8"}},
		},
		"force-command via CriticalOptions": {
			Key: pub, KeyID: "web1", ValidPrincipals: []string{"web1"},
			CriticalOptions: []CriticalOption{{Name: criticalOptionForceCommand, Value: "uptime"}},
		},
	} {
		if _, err := signer.SignHostCertificate(req); err == nil {
			t.Errorf("%s: a host certificate carrying a critical option was issued", name)
		}
	}

	// 不带 critical option 的 host 证书照常签发并通过验证。
	cert, err := signer.SignHostCertificate(&CertificateRequest{
		Key: pub, KeyID: "web1", ValidPrincipals: []string{"web1"},
		Permissions: GetDefaultHostPermissions(),
	})
	if err != nil {
		t.Fatalf("issue plain host certificate: %v", err)
	}
	if len(cert.CriticalOptions) != 0 {
		t.Fatalf("plain host certificate carries critical options: %v", cert.CriticalOptions)
	}
	if err := auth.ValidateCertificate(cert.Certificate); err != nil {
		t.Fatalf("ValidateCertificate: %v", err)
	}
}

func TestValidateKeyID(t *testing.T) {
	valid := []string{
		"alice",
		"alice@bastion",
		"host:web-1",
		"6ba7b810-9dad-11d1-80b4-00c04fd430c8",
		"ops/alice #2",
		"张三-运维",
		strings.Repeat("a", MaxKeyIDLength),
	}
	for _, id := range valid {
		if err := ValidateKeyID(id); err != nil {
			t.Errorf("ValidateKeyID(%q) = %v, want accepted", id, err)
		}
	}

	invalid := map[string]string{
		"empty":            "",
		"newline":          "alice\nNov 27 10:00:00 host sshd[1]: Accepted publickey for root",
		"carriage return":  "alice\radmin",
		"tab":              "al\tice",
		"NUL":              "al\x00ice",
		"DEL":              "alice\x7f",
		"ESC (ANSI)":       "\x1b[31mred\x1b[0m",
		"C1 CSI":           "a\u009b31mb",
		"line separator":   "alice\u2028admin",
		"bidi override":    "alice\u202Eadmin",
		"bidi isolate":     "a\u2066b\u2069",
		"zero-width space": "ali\u200Bce",
		"BOM":              "\uFEFFalice",
		"invalid UTF-8":    "ali\xffce",
		"too long":         strings.Repeat("a", MaxKeyIDLength+1),
	}
	for name, id := range invalid {
		if err := ValidateKeyID(id); err == nil {
			t.Errorf("%s: ValidateKeyID(%q) accepted", name, id)
		}
	}
}

// TestSignCertificate_RejectsBadKeyID：Key ID 的校验发生在签发边界。
func TestSignCertificate_RejectsBadKeyID(t *testing.T) {
	auth, err := NewAuthority(mustKeyPair(t), mustKeyPair(t), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pub := newUserKey(t)
	for name, id := range map[string]string{
		"newline":       "alice\nAccepted publickey for root",
		"ESC":           "\x1b[2J",
		"invalid UTF-8": "ali\xffce",
		"too long":      strings.Repeat("a", MaxKeyIDLength+1),
		"bidi override": "alice\u202E",
	} {
		if _, err := auth.Signer().SignUserCertificate(&CertificateRequest{
			Key: pub, KeyID: id, ValidPrincipals: []string{"alice"},
		}); err == nil {
			t.Errorf("%s: a certificate was issued for Key ID %q", name, id)
		}
	}
	// 可见 Unicode 照常放行。
	if _, err := auth.Signer().SignUserCertificate(&CertificateRequest{
		Key: pub, KeyID: "张三-运维", ValidPrincipals: []string{"alice"},
	}); err != nil {
		t.Fatalf("issuance rejected a printable Key ID: %v", err)
	}
}
