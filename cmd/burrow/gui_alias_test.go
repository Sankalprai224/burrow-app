package main

import (
	"strings"
	"testing"
)

func TestRenameDevice(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("SUDO_USER", "")
	if err := renameDevice("k", "  Work laptop "); err != nil || readAliases()["k"] != "Work laptop" {
		t.Fatalf("%v %q", err, readAliases()["k"])
	}
	for _, bad := range []string{strings.Repeat("x", 33), "a\nb"} {
		if renameDevice("k", bad) == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if err := renameDevice("k", ""); err != nil || len(readAliases()) != 0 {
		t.Fatalf("not removed: %v %v", err, readAliases())
	}
}
