package keyfile

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestOwnerOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("permission bits carry no such meaning on Windows")
	}
	dir := t.TempDir()
	for name, tc := range map[string]struct {
		mode    os.FileMode
		wantErr bool
	}{
		"0600": {mode: 0o600}, "0400": {mode: 0o400},
		"0644 (umask default)":    {mode: 0o644, wantErr: true},
		"0640 (group-readable)":   {mode: 0o640, wantErr: true},
		"0604 (other-readable)":   {mode: 0o604, wantErr: true},
		"0620 (group-writable)":   {mode: 0o620, wantErr: true},
		"0601 (other-executable)": {mode: 0o601, wantErr: true},
		"0666":                    {mode: 0o666, wantErr: true},
	} {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(dir, name+".key")
			if err := os.WriteFile(p, []byte("key"), tc.mode); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(p, tc.mode); err != nil { // WriteFile is subject to the umask
				t.Fatal(err)
			}
			err := OwnerOnly(p)
			if !tc.wantErr {
				if err != nil {
					t.Fatalf("mode %.3o: %v", tc.mode, err)
				}
				return
			}
			if !errors.Is(err, ErrNotOwnerOnly) {
				t.Fatalf("mode %.3o: err = %v, want ErrNotOwnerOnly", tc.mode, err)
			}
		})
	}

	// A symlink is judged by the file it points at.
	tight := filepath.Join(dir, "tight")
	loose := filepath.Join(dir, "loose")
	os.WriteFile(tight, nil, 0o600)
	os.WriteFile(loose, nil, 0o644)
	os.Chmod(tight, 0o600)
	os.Chmod(loose, 0o644)
	link := filepath.Join(dir, "link")
	os.Symlink(tight, link)
	if err := OwnerOnly(link); err != nil {
		t.Fatalf("symlink to a 0600 file: %v", err)
	}
	os.Remove(link)
	os.Symlink(loose, link)
	if err := OwnerOnly(link); !errors.Is(err, ErrNotOwnerOnly) {
		t.Fatalf("symlink to a 0644 file: err = %v, want ErrNotOwnerOnly", err)
	}

	// A missing file is an error too, not a pass.
	if err := OwnerOnly(filepath.Join(dir, "absent")); err == nil || errors.Is(err, ErrNotOwnerOnly) {
		t.Fatalf("missing file: err = %v, want a stat error", err)
	}

	// OwnerOnlyAll reports the first offender and passes only when all do.
	if err := OwnerOnlyAll(tight, loose, tight); !errors.Is(err, ErrNotOwnerOnly) {
		t.Fatalf("OwnerOnlyAll with one loose file: err = %v", err)
	}
	if err := OwnerOnlyAll(tight); err != nil {
		t.Fatalf("OwnerOnlyAll(tight): %v", err)
	}
}
