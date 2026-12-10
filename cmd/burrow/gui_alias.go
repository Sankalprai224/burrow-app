package main

// Friendly names the user gives devices in the window. They are kept on this
// computer only and do not change the names used by ping or ssh.

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unicode"
)

const maxAlias = 32

func aliasPath() string { return filepath.Join(scaleDir(), "aliases.json") }

func readAliases() map[string]string {
	m := map[string]string{}
	if data, err := os.ReadFile(aliasPath()); err == nil {
		_ = json.Unmarshal(data, &m)
	}
	return m
}

// renameDevice sets the name for a device key; an empty name removes it.
func renameDevice(key, name string) error {
	name = strings.TrimSpace(name)
	if key == "" {
		return errors.New("unknown device")
	}
	if len([]rune(name)) > maxAlias || strings.ContainsFunc(name, unicode.IsControl) {
		return errors.New("use a name of up to 32 characters")
	}
	m := readAliases()
	if name == "" {
		delete(m, key)
	} else {
		m[key] = name
	}
	data, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return writeSecureFile(aliasPath(), data, 0600)
}
