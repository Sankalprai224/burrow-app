//go:build !linux && !windows

package main

import "errors"

func clipboardRead() (string, error) {
	return "", errors.New("clipboard access is unsupported on this OS")
}

func clipboardWrite(string) error {
	return errors.New("clipboard access is unsupported on this OS")
}
