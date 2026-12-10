package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"golang.org/x/term"
)

type commandInfo struct {
	Name    string
	Summary string
	Admin   bool
	Usage   string
}

var commands = []commandInfo{
	{Name: "gui", Summary: "Open the Burrow window", Usage: "burrow gui"},
	{Name: "register", Summary: "Create an account and sign in", Usage: "burrow register [--server URL] [--relay URL]"},
	{Name: "login", Summary: "Sign in on this PC", Usage: "burrow login [--server URL] [--relay URL]"},
	{Name: "up", Summary: "Connect to the mesh", Admin: true, Usage: "burrow up"},
	{Name: "status", Summary: "Show connection and your mesh IP", Usage: "burrow status"},
	{Name: "peers", Summary: "List other devices on the mesh", Usage: "burrow peers"},
	{Name: "down", Summary: "Disconnect and remove the adapter", Admin: true, Usage: "burrow down"},
	{Name: "logout", Summary: "Sign out on this PC", Usage: "burrow logout"},
	{Name: "share", Summary: "Give another account limited access to one of your devices", Usage: "burrow share [-ports sunshine] [-hours N] <your-device-name> <friend-email>"},
	{Name: "shares", Summary: "List devices you shared and devices shared with you", Usage: "burrow shares"},
	{Name: "unshare", Summary: "Remove a share", Usage: "burrow unshare <id>"},
	{Name: "send", Summary: "Send files to one of your devices", Usage: "burrow send <device> <file>..."},
	{Name: "inbox", Summary: "List files received from your devices", Usage: "burrow inbox"},
	{Name: "clip", Summary: "Send your clipboard text to one of your devices", Usage: "burrow clip send <device>"},
	{Name: "bugreport", Summary: "Save a redacted diagnostic file", Usage: "burrow bugreport"},
	{Name: "version", Summary: "Show build info", Usage: "burrow version"},
	{Name: "help", Summary: "Show this help or help for a command", Usage: "burrow help [command]"},
}

func printUsage() {
	fmt.Print(`Burrow VPN

Quick start
  1. burrow login
  2. ` + upCommand + `
  3. burrow status      (note Your IP, e.g. 100.64.x.x)
  4. ` + downCommand + `

Use Your IP for Remote Desktop, Moonlight, SSH, or LAN games.

Commands
`)
	for _, c := range commands {
		extra := ""
		if c.Admin {
			extra = "  (" + privilegeName + ")"
		}
		fmt.Printf("  %-12s %s%s\n", c.Name, c.Summary, extra)
	}
	fmt.Print(`
Help for one command:  burrow help login
`)
}

func printCommandHelp(name string) bool {
	for _, c := range commands {
		if c.Name == name {
			fmt.Printf("%s - %s\n", c.Name, c.Summary)
			fmt.Printf("Usage: %s\n", c.Usage)
			if c.Admin {
				fmt.Println("Needs " + privilegeName + " rights.")
			}
			switch c.Name {
			case "login", "register":
				fmt.Println("Optional: --server URL   --relay URL")
			case "up":
				fmt.Println("Leave that window open. Ctrl+C or 'burrow down' stops it.")
			case "status":
				fmt.Println("Your IP is the address other PCs use to reach this one.")
			}
			return true
		}
	}
	return false
}

func suggestCommand(unknown string) string {
	unknown = strings.ToLower(unknown)
	best := ""
	bestDist := 3
	for _, c := range commands {
		d := editDistance(unknown, c.Name)
		if d < bestDist {
			bestDist = d
			best = c.Name
		}
		if strings.HasPrefix(c.Name, unknown) && len(unknown) >= 2 {
			return c.Name
		}
	}
	if best != "" && bestDist <= 2 {
		return best
	}
	return ""
}

func editDistance(a, b string) int {
	if a == b {
		return 0
	}
	if a == "" {
		return len(b)
	}
	if b == "" {
		return len(a)
	}
	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			ins := cur[j-1] + 1
			del := prev[j] + 1
			sub := prev[j-1] + cost
			cur[j] = ins
			if del < cur[j] {
				cur[j] = del
			}
			if sub < cur[j] {
				cur[j] = sub
			}
		}
		prev, cur = cur, prev
	}
	return prev[len(b)]
}

func printError(err error) {
	msg := strings.TrimSpace(err.Error())
	lines := strings.Split(msg, "\n")
	fmt.Fprintf(os.Stderr, "Error: %s\n", lines[0])
	for _, line := range lines[1:] {
		fmt.Fprintf(os.Stderr, "%s\n", line)
	}
}

func hint(lines ...string) string {
	return "\n" + strings.Join(lines, "\n")
}

func printKV(label, value string) {
	fmt.Printf("  %-12s %s\n", label, value)
}

func rule() {
	fmt.Println("----------------------------------------")
}

func readLine(in *bufio.Reader, prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	s, err := in.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(s), nil
}

func readPassword(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		b, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		if err == nil {
			return strings.TrimSpace(string(b)), nil
		}
	}
	fmt.Fprint(os.Stderr, "(input is visible) ")
	in := bufio.NewReader(os.Stdin)
	s, err := in.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(s), nil
}
