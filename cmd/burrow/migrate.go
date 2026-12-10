package main

import (
	"os"
	"path/filepath"
)

// migrateOldDir moves ~/.scale (the app's former name) to ~/.burrow, so the
// device key, login and config carry over.
func migrateOldDir(home string) {
	oldDir, newDir := filepath.Join(home, ".scale"), filepath.Join(home, ".burrow")
	if _, err := os.Stat(newDir); os.IsNotExist(err) {
		_ = os.Rename(oldDir, newDir)
	}
}
