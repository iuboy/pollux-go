package sshca

// 2026-11 补审（T40）：BuildKRL 的产物交给 OpenSSH 的 ssh-keygen（KRL 的参考
// 实现）判定。结构测试只能证明字节布局符合 PROTOCOL.krl 的读法，这里证明
// 真实消费方按预期吊销——以及绑定到错误 CA 公钥时吊销不生效。

import (
	"bytes"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// writeOpenSSHPub 把一个 ssh 公钥或证书写成 OpenSSH authorized_keys /
// known_hosts 风格的一行文件，返回路径。
func writeOpenSSHPub(t *testing.T, dir, name string, key interface {
	Marshal() []byte
	Type() string
}) string {
	t.Helper()
	line := key.Type() + " " + base64.StdEncoding.EncodeToString(key.Marshal()) + " probe\n"
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// sshKeygenQ 用 ssh-keygen -Q 判断 key 是否被 krl 吊销。
func sshKeygenQ(t *testing.T, krl, key string) (revoked bool, output string) {
	t.Helper()
	out, err := exec.Command("ssh-keygen", "-Q", "-f", krl, key).CombinedOutput()
	// ssh-keygen 对「已吊销」以非零退出，对「未吊销」以 0 退出。
	return err != nil, string(out)
}

func TestBuildKRL_OpenSSHInteroperability(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not found; skipping the OpenSSH KRL interoperability gate")
	}
	caKP, hostKP := mustKeyPair(t), mustKeyPair(t)
	auth, err := NewAuthority(caKP, hostKP, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	issue := func() *Certificate {
		cert, err := auth.Signer().SignUserCertificate(&CertificateRequest{
			Key: newUserKey(t), KeyID: "alice", ValidPrincipals: []string{"alice"},
		})
		if err != nil {
			t.Fatalf("issue: %v", err)
		}
		return cert
	}
	certA, certB, certC := issue(), issue(), issue()

	dir := t.TempDir()
	krl := func(name string, caWire []byte, serials []uint64) string {
		t.Helper()
		b, err := BuildKRL(caWire, serials, "t40")
		if err != nil {
			t.Fatalf("BuildKRL(%s): %v", name, err)
		}
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	caWire := caKP.PublicKey.Marshal()

	expect := func(name string, krlPath, certPath string, wantRevoked bool) {
		t.Helper()
		revoked, out := sshKeygenQ(t, krlPath, certPath)
		if revoked != wantRevoked {
			t.Errorf("%s: ssh-keygen -Q revoked=%v, want %v\noutput:\n%s", name, revoked, wantRevoked, out)
		}
	}
	fA := writeOpenSSHPub(t, dir, "a.pub", certA.Certificate)
	fB := writeOpenSSHPub(t, dir, "b.pub", certB.Certificate)
	fC := writeOpenSSHPub(t, dir, "c.pub", certC.Certificate)

	// 单序号：吊销 A，不影响 B。
	expect("single serial / revoked A", krl("single", caWire, []uint64{certA.Serial}), fA, true)
	expect("single serial / untouched B", filepath.Join(dir, "single"), fB, false)

	// 不连续的多序号 → LIST：吊销 A、C，不影响 B。
	expect("serial list / A", krl("list", caWire, []uint64{certA.Serial, certC.Serial}), fA, true)
	expect("serial list / C", filepath.Join(dir, "list"), fC, true)
	expect("serial list / B", filepath.Join(dir, "list"), fB, false)

	// 连续区间 → RANGE：覆盖 [A, A+2]。
	expect("serial range / A", krl("range", caWire, []uint64{certA.Serial, certA.Serial + 1, certA.Serial + 2}), fA, true)
	expect("serial range / B outside", filepath.Join(dir, "range"), fB, false)

	// 空 KRL 必须可解析且不吊销任何证书。
	expect("empty KRL / A", krl("empty", caWire, nil), fA, false)

	// 绑定到错误的公钥（证书里被签的公钥，而不是签发 CA）：整张 KRL 对不上
	// 任何 CA，吊销不生效——BuildKRL 文档曾把这里写成 cert.Key.Marshal()。
	expect("bound to the wrong key / A is NOT revoked", krl("wrong-ca", certA.Key.Marshal(), []uint64{certA.Serial}), fA, false)

	// 全 CA（空 caKeyWire）：吊销生效。
	expect("all-CA KRL / A", krl("all-ca", nil, []uint64{certA.Serial}), fA, true)

	// 重复序号与 0 被折叠/忽略，产物仍然合法。
	expect("dedup + zero / A", krl("dedup", caWire, []uint64{certA.Serial, certA.Serial, 0}), fA, true)
}

// TestBuildKRL_OutputIsParsableByOpenSSH 是上面的兜底：即使没有任何证书参与，
// 每一种节布局的产物都必须被 ssh-keygen 解析成功（解析失败的 KRL 会让 sshd
// 拒绝所有密钥——见 BuildKRL 里的注释）。
func TestBuildKRL_OutputIsParsableByOpenSSH(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not found")
	}
	caWire := testCAWire(t)
	dir := t.TempDir()
	anyKey := writeOpenSSHPub(t, dir, "k.pub", mustKeyPair(t).PublicKey)
	for name, build := range map[string]func() ([]byte, error){
		"empty":      func() ([]byte, error) { return BuildKRL(caWire, nil, "") },
		"single":     func() ([]byte, error) { return BuildKRL(caWire, []uint64{7}, "") },
		"range":      func() ([]byte, error) { return BuildKRL(caWire, []uint64{7, 8, 9}, "") },
		"list":       func() ([]byte, error) { return BuildKRL(caWire, []uint64{7, 20, 300}, "") },
		"zeros-only": func() ([]byte, error) { return BuildKRL(caWire, []uint64{0, 0}, "") },
	} {
		b, err := build()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		_, out := sshKeygenQ(t, p, anyKey)
		if !strings.Contains(out, ": ok") || bytes.Contains([]byte(out), []byte("Unable to load")) {
			t.Errorf("%s: ssh-keygen could not use the KRL:\n%s", name, out)
		}
	}
}
