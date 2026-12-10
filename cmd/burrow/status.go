package main

import (
	"fmt"
	"strings"
	"time"
)

func cmdStatus(args []string) error {
	if wantHelp("status", args) {
		return nil
	}
	snap, err := fetchLiveSnapshot()
	if err != nil {
		printDisconnectedStatus()
		return nil
	}
	if snap.Status == "" || snap.Status == "DISCONNECTED" {
		printDisconnectedStatus()
		return nil
	}

	path := "Direct UDP"
	state := "Connected"
	if snap.UsingRelay {
		path = "Relay (internet fallback)"
	}

	relayState := "Down"
	if snap.RelayConnected {
		relayState = "Up"
	}
	controlState := "Down"
	if snap.ControlOK {
		controlState = "OK"
	}

	fmt.Printf("Burrow VPN  %s\n", Version)
	rule()
	printKV("State", state)
	printKV("Path", path)
	printKV("Your IP", dash(snap.OverlayIP))
	printKV("Adapter", dash(snap.Interface))
	printKV("Peers", fmt.Sprintf("%d online", snap.ActivePeers))
	printKV("Control", controlState)
	printKV("Relay", relayState)
	printKV("NAT", dash(snap.NATType))
	fmt.Println()
	fmt.Println("  Other PCs reach this one at Your IP.")
	fmt.Println("  List them:  burrow peers")
	return nil
}

func printDisconnectedStatus() {
	fmt.Printf("Burrow VPN  %s\n", Version)
	rule()
	printKV("State", "Not connected")
	printKV("Your IP", "-")
	fmt.Println()
	if readToken() == "" {
		fmt.Println("  Not signed in. Run:  burrow login")
		fmt.Println("  Then:  " + upCommand)
		return
	}
	fmt.Println("  Signed in. To connect, run:  " + upCommand)
}

func cmdPeers(args []string) error {
	if wantHelp("peers", args) {
		return nil
	}
	snap, err := fetchLiveSnapshot()
	if err != nil || snap.Status == "" || snap.Status == "DISCONNECTED" {
		fmt.Println("Burrow VPN is not connected.")
		fmt.Println("Start it with:  " + upCommand)
		return nil
	}

	fmt.Printf("Mesh peers  (%d)\n", len(snap.Peers))
	rule()
	fmt.Printf("  %-22s %-16s %-8s %-12s %s\n", "NAME", "IP", "PATH", "LAST SEEN", "STATUS")
	if len(snap.Peers) == 0 {
		fmt.Println("  (no other devices yet)")
		fmt.Println()
		fmt.Println("  Sign in and run 'burrow up' on the other PC.")
		return nil
	}
	for _, p := range snap.Peers {
		name := p.Host
		if name != "" {
			name += nameSuffix
		}
		fmt.Printf("  %-22s %-16s %-8s %-12s %s\n",
			dash(name),
			dash(overlayIPOnly(p.OverlayIP)),
			shortTransport(p.Transport),
			ago(p.LastPong),
			dash(p.Status),
		)
	}
	fmt.Println()
	fmt.Println("  Connect with a name or IP, e.g.  ping <name>.burrow")
	return nil
}

func shortTransport(s string) string {
	s = strings.TrimSpace(s)
	switch {
	case s == "":
		return "-"
	case strings.Contains(strings.ToLower(s), "relay"):
		return "Relay"
	case strings.Contains(strings.ToLower(s), "udp"):
		return "Direct"
	default:
		return s
	}
}

func dash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func overlayIPOnly(s string) string {
	return strings.Split(s, "/")[0]
}

func ago(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	d := time.Since(t).Round(time.Second)
	if d < time.Second {
		return "now"
	}
	return d.String() + " ago"
}
