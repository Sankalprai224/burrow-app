//go:build linux

package main

import (
	"os"
	"path/filepath"
)

// ensureMenuEntry adds Burrow and its icon to the user's app menu, so a copied
// binary behaves like an installed app. Only for an installed binary.
func ensureMenuEntry() {
	exe, err := os.Executable()
	if err != nil || filepath.Dir(exe) != "/usr/local/bin" || isAdmin() {
		return
	}
	icon, err := guiFiles.ReadFile("gui/icon.svg")
	if err != nil {
		return
	}
	share := filepath.Join(invokerHome(), ".local", "share")
	writeIfChanged(filepath.Join(share, "icons", "hicolor", "scalable", "apps", "burrow.svg"), icon)
	writeIfChanged(filepath.Join(share, "applications", "burrow.desktop"), []byte(`[Desktop Entry]
Type=Application
Name=Burrow
Comment=Private mesh VPN
Exec=`+exe+` gui
Icon=burrow
Categories=Network;
Terminal=false
`))
}

func writeIfChanged(path string, data []byte) {
	if old, err := os.ReadFile(path); err == nil && string(old) == string(data) {
		return
	}
	if os.MkdirAll(filepath.Dir(path), 0o755) == nil {
		_ = os.WriteFile(path, data, 0o644)
	}
}
