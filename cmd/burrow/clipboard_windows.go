//go:build windows

package main

import (
	"fmt"
	"strings"
)

// Clipboard access through PowerShell (present on every supported Windows).
func clipboardRead() (string, error) {
	out, err := command("powershell", "-NoProfile", "-NonInteractive", "-Command", "Get-Clipboard -Raw").Output()
	if err != nil {
		return "", fmt.Errorf("Get-Clipboard: %v", err)
	}
	return strings.TrimRight(string(out), "\r\n"), nil
}

func clipboardWrite(s string) error {
	cmd := command("powershell", "-NoProfile", "-NonInteractive", "-Command", "$input | Set-Clipboard")
	cmd.Stdin = strings.NewReader(s)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("Set-Clipboard: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
