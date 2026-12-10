package main

import "testing"

func TestStaleStatusFileIsNotReportedAsConnected(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("SUDO_USER", "")
	writeSnapshotFile(RuntimeSnapshot{Status: "CONNECTED"})
	if snap, err := fetchLiveSnapshot(); err == nil {
		t.Fatalf("leftover status file reported as %q", snap.Status)
	}
}
