package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHostsBlock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hosts")
	const original = "127.0.0.1 localhost\n10.0.0.5 nas\n"
	if err := os.WriteFile(path, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}
	peers := []namedPeer{
		{Key: "g", IP: "100.64.0.1", Name: "ThinkPad", Access: "guest"},
		{Key: "a", IP: "100.64.0.2", Name: "ThinkPad.local"},
		{Key: "b", IP: "100.64.0.3", Name: "nas"},
		{Key: "c", IP: "100.64.0.4", Name: "localhost"},
		{Key: "d", IP: "8.8.8.8", Name: "outside"},
		{Key: "e", IP: "100.64.0.5", Name: "my laptop"},
		{Key: "f", IP: "100.64.0.6", Name: "evil\n1.2.3.4 bank"},
		{Key: "h", IP: "100.64.0.7", Name: "mybox"},
	}
	if err := updateHosts(path, "MyBox", peers); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	got := string(data)
	for _, want := range []string{
		"100.64.0.2\tthinkpad.burrow thinkpad\n",   // own device keeps the name
		"100.64.0.1\tthinkpad-2.burrow\n",          // shared: suffix only
		"100.64.0.3\tnas.burrow\n",                 // existing "nas" untouched
		"100.64.0.4\tlocalhost.burrow\n",           // never redefines localhost
		"100.64.0.5\tmy-laptop.burrow my-laptop\n", // spaces cleaned
		"100.64.0.7\tmybox.burrow\n",               // this machine's own name
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "8.8.8.8") || strings.Contains(got, "\n1.2.3.4") {
		t.Errorf("unsafe entry written:\n%s", got)
	}
	if err := updateHosts(path, "MyBox", nil); err != nil {
		t.Fatal(err)
	}
	if data, _ = os.ReadFile(path); string(data) != original {
		t.Errorf("not restored: %q", data)
	}
	broken := original + hostsBegin + "\n100.64.0.2\tx\n"
	_ = os.WriteFile(path, []byte(broken), 0o644)
	if err := updateHosts(path, "", peers); err == nil {
		t.Error("edited a file with an unterminated block")
	}
}
