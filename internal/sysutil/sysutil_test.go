package sysutil

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteFileAtomicAndEnsureDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nested", "secret")
	if err := EnsureDir(dir, 0o700); err != nil {
		t.Fatalf("EnsureDir failed: %v", err)
	}
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("Stat dir failed: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o700 {
		t.Fatalf("dir perm = %o, want 0700", got)
	}

	target := filepath.Join(dir, "config.conf")
	if err := WriteFileAtomic(target, []byte("secret-v1\n"), 0o600); err != nil {
		t.Fatalf("WriteFileAtomic v1 failed: %v", err)
	}
	info, err = os.Stat(target)
	if err != nil {
		t.Fatalf("Stat file failed: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("file perm = %o, want 0600", got)
	}

	if err := WriteFileAtomic(target, []byte("secret-v2\n"), 0o600); err != nil {
		t.Fatalf("WriteFileAtomic v2 failed: %v", err)
	}
	raw, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}
	if string(raw) != "secret-v2\n" {
		t.Fatalf("content = %q, want %q", string(raw), "secret-v2\n")
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir failed: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected 1 file after atomic write, got %d", len(entries))
	}
}

func TestExecRunner(t *testing.T) {
	r := NewExecRunner()
	out, err := r.RunWithStdin(context.Background(), strings.NewReader("hello"), "cat")
	if err != nil {
		t.Fatalf("cat failed: %v", err)
	}
	if string(out) != "hello" {
		t.Fatalf("cat output = %q, want %q", string(out), "hello")
	}
}
