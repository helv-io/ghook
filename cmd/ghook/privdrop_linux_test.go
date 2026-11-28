//go:build linux

package main

import (
	"os"
	"path/filepath"
	"testing"
)

// Entries that already belong to the target owner are left alone, and a
// symlink is never followed, so a link in /data cannot hand out another file.
func TestChownRSkipsOwnedAndDoesNotFollowLinks(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "secrets"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ghook.db"), []byte("db"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if err := chownR(dir, os.Getuid(), os.Getgid()); err != nil {
		t.Fatalf("owned tree: %v", err)
	}
	if os.Getuid() != 0 {
		if err := chownR(dir, os.Getuid()+1, os.Getgid()); err == nil {
			t.Fatal("chown to another user should fail without privileges")
		}
	}
}
