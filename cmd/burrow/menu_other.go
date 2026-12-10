//go:build !linux

package main

// On Windows install.ps1 creates the shortcut and gives it the icon.
func ensureMenuEntry() {}
