//go:build linux

package main

import (
	"errors"
	"strings"
	"testing"
)

func TestCoexistKeepsRuleFirstOnlyWithTailscale(t *testing.T) {
	real := iptables
	defer func() { iptables = real }()
	tailscale := true
	input := []string{"-A INPUT -j ts-input"}
	iptables = func(args ...string) (string, error) {
		switch args[0] + " " + args[1] {
		case "-S ts-input":
			if !tailscale {
				return "", errors.New("no chain")
			}
			return "-A ts-input -s 100.64.0.0/10 ! -i tailscale0 -j DROP\n", nil
		case "-S INPUT":
			return "-P INPUT ACCEPT\n" + strings.Join(input, "\n"), nil
		case "-I INPUT":
			input = append([]string{"-A INPUT " + strings.Join(args[3:], " ")}, input...)
		case "-D INPUT":
			want := "-A INPUT " + strings.Join(args[2:], " ")
			for i, l := range input {
				if l == want {
					input = append(input[:i], input[i+1:]...)
					return "", nil
				}
			}
			return "", errors.New("no such rule")
		}
		return "", nil
	}
	ensureCoexist("wg0")
	ensureCoexist("wg0")
	if len(input) != 2 || !strings.Contains(input[0], coexistTag) {
		t.Fatalf("want one rule on top, got %q", input)
	}
	input = []string{input[1], input[0]} // Tailscale restarted and moved on top
	ensureCoexist("wg0")
	if len(input) != 2 || !strings.Contains(input[0], coexistTag) {
		t.Fatalf("not moved back on top: %q", input)
	}
	tailscale = false
	ensureCoexist("wg0")
	if len(input) != 1 {
		t.Fatalf("rule left behind: %q", input)
	}
}
