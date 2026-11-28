package https

// 2026-11 补审（T40）：两个文件加载器都执行私钥文件权限规则（keyfile.OwnerOnly）。

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/iuboy/pollux-go/internal/keyfile"
)

// TestServerOptions_KeyFilePermissions：私钥文件对组或其他用户可访问时，两个
// 文件加载器都在读取之前拒绝（所以断言的是权限错误，而不是解析错误）。
func TestServerOptions_KeyFilePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("permission bits carry no such meaning on Windows")
	}
	dir := t.TempDir()
	certFile := filepath.Join(dir, "server.crt")
	if err := os.WriteFile(certFile, []byte("not a certificate"), 0o644); err != nil {
		t.Fatal(err)
	}
	looseKey := filepath.Join(dir, "loose.key")
	if err := os.WriteFile(looseKey, []byte("not a key"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(looseKey, 0o644); err != nil {
		t.Fatal(err)
	}

	opts := &ServerOptions{}
	if err := opts.LoadTLSCertificate(certFile, looseKey); !errors.Is(err, keyfile.ErrNotOwnerOnly) {
		t.Errorf("LoadTLSCertificate with a 0644 key: err = %v, want the key file permission error", err)
	}
	if err := opts.LoadTLCPCertificates(certFile, certFile, certFile, looseKey); !errors.Is(err, keyfile.ErrNotOwnerOnly) {
		t.Errorf("LoadTLCPCertificates with a 0644 enc key: err = %v, want the key file permission error", err)
	}
	if err := opts.LoadTLCPCertificates(certFile, looseKey, certFile, certFile); !errors.Is(err, keyfile.ErrNotOwnerOnly) {
		t.Errorf("LoadTLCPCertificates with a 0644 sign key: err = %v, want the key file permission error", err)
	}
	// Nothing was half-applied on the refused calls.
	if opts.SignCert != nil || opts.EncCert != nil || len(opts.Certificates) != 0 {
		t.Error("a refused load still modified the options")
	}
}
