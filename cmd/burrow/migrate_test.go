package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMigrateOldDirKeepsFiles(t *testing.T) {
	home := t.TempDir()
	old := filepath.Join(home, ".scale")
	if err := os.MkdirAll(old, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(old, "wg.key"), []byte("k"), 0600); err != nil {
		t.Fatal(err)
	}
	migrateOldDir(home)
	migrateOldDir(home) // a second run must be harmless
	got, err := os.ReadFile(filepath.Join(home, ".burrow", "wg.key"))
	if err != nil || string(got) != "k" {
		t.Fatalf("key not carried over: %q %v", got, err)
	}
}
