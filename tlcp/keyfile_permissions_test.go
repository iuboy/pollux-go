package tlcp

// 2026-11 补审（T40）：文件加载器执行私钥文件权限规则（keyfile.OwnerOnly）。

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/iuboy/pollux-go/internal/keyfile"
)

// TestLoadDualCertPair_KeyFilePermissions：私钥文件对组或其他用户可访问时，
// LoadDualCertPair 在读取之前就拒绝。
func TestLoadDualCertPair_KeyFilePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("permission bits carry no such meaning on Windows")
	}
	dir := t.TempDir()
	certFile := filepath.Join(dir, "server.crt")
	looseKey := filepath.Join(dir, "loose.key")
	for p, content := range map[string]string{certFile: "cert", looseKey: "key"} {
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(looseKey, 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := LoadDualCertPair(certFile, looseKey, certFile, certFile); !errors.Is(err, keyfile.ErrNotOwnerOnly) {
		t.Errorf("0644 sign key: err = %v, want the key file permission error", err)
	}
	if _, err := LoadDualCertPair(certFile, certFile, certFile, looseKey); !errors.Is(err, keyfile.ErrNotOwnerOnly) {
		t.Errorf("0644 enc key: err = %v, want the key file permission error", err)
	}
}
