package main

// Device names: while connected, `up` keeps a marked block in the system hosts
// file so peers can be reached by name. Names come from other machines, so they
// are reduced to a plain label and can never override an existing entry.

import (
	"errors"
	"log"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
)

const (
	hostsBegin = "# BEGIN burrow (managed, removed on disconnect)"
	hostsEnd   = "# END burrow"
	nameSuffix = ".burrow"
)

type namedPeer struct{ Key, IP, Name, Access string }

func ownDevice(access string) bool { return access == "" || access == "own" }

// hostLabel turns a device name into one DNS label, or "" if nothing usable is
// left. "ThinkPad.local" becomes "thinkpad".
func hostLabel(name string) string {
	name, _, _ = strings.Cut(strings.ToLower(strings.TrimSpace(name)), ".")
	label := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			return r
		}
		return '-'
	}, name)
	if len(label) > 60 {
		label = label[:60]
	}
	label = strings.Trim(label, "-")
	if strings.Trim(label, "0123456789") == "" { // empty, or looks like a number
		return ""
	}
	return label
}

// deviceNames gives each peer a unique label. Own devices are named first, so a
// device shared by someone else cannot take one of their names.
func deviceNames(peers []namedPeer) map[string]string {
	sorted := append([]namedPeer(nil), peers...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if a, b := ownDevice(sorted[i].Access), ownDevice(sorted[j].Access); a != b {
			return a
		}
		return sorted[i].IP < sorted[j].IP
	})
	out, used := map[string]string{}, map[string]bool{}
	for _, p := range sorted {
		base := hostLabel(p.Name)
		if base == "" {
			continue
		}
		label := base
		for n := 2; used[label]; n++ {
			label = base + "-" + strconv.Itoa(n)
		}
		used[label], out[p.Key] = true, label
	}
	return out
}

// splitHosts returns the file without our block.
func splitHosts(content string) ([]string, error) {
	var keep []string
	inside := false
	for _, line := range strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n") {
		switch {
		case strings.TrimSpace(line) == hostsBegin:
			inside = true
		case inside && strings.TrimSpace(line) == hostsEnd:
			inside = false
		case !inside:
			keep = append(keep, line)
		}
	}
	if inside {
		return nil, errors.New("burrow block in the hosts file has no end line; not touching the file")
	}
	for len(keep) > 0 && keep[len(keep)-1] == "" {
		keep = keep[:len(keep)-1]
	}
	return keep, nil
}

// renderHosts returns content with our block replaced by one for peers.
func renderHosts(content, self string, peers []namedPeer) (string, error) {
	keep, err := splitHosts(content)
	if err != nil {
		return "", err
	}
	// Names that must keep their meaning.
	taken := map[string]bool{"localhost": true, "broadcasthost": true, "wpad": true, "isatap": true, hostLabel(self): true}
	for _, line := range keep {
		line, _, _ = strings.Cut(line, "#")
		if f := strings.Fields(line); len(f) > 1 {
			for _, n := range f[1:] {
				taken[strings.ToLower(n)] = true
			}
		}
	}
	names := deviceNames(peers)
	_, overlay, _ := net.ParseCIDR("100.64.0.0/10")
	var block []string
	for _, p := range peers {
		label, ip := names[p.Key], net.ParseIP(p.IP)
		if label == "" || ip == nil || !overlay.Contains(ip) {
			continue
		}
		var hosts []string
		if !taken[label+nameSuffix] {
			hosts = append(hosts, label+nameSuffix)
		}
		// Only your own devices get the short form.
		if ownDevice(p.Access) && !taken[label] {
			hosts = append(hosts, label)
		}
		if len(hosts) > 0 {
			block = append(block, p.IP+"\t"+strings.Join(hosts, " "))
		}
	}
	if len(block) > 0 {
		sort.Strings(block)
		keep = append(append(append(keep, hostsBegin), block...), hostsEnd)
	}
	return strings.Join(keep, "\n") + "\n", nil
}

var hostsMu sync.Mutex

// updateHosts writes the names for peers into path; no peers removes the block.
func updateHosts(path, self string, peers []namedPeer) error {
	hostsMu.Lock()
	defer hostsMu.Unlock()
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	old := string(data)
	if len(peers) == 0 && !strings.Contains(old, hostsBegin) {
		return nil
	}
	next, err := renderHosts(old, self, peers)
	if err != nil {
		return err
	}
	if strings.Contains(old, "\r\n") {
		next = strings.ReplaceAll(next, "\n", "\r\n")
	}
	if next == old {
		return nil
	}
	// Written in place: this keeps the file's owner, permissions and labels.
	return os.WriteFile(path, []byte(next), 0o644)
}

func applyDeviceNames(peers []namedPeer) {
	if os.Getenv("BURROW_NAMES") == "0" {
		peers = nil
	}
	self, _ := os.Hostname()
	if err := updateHosts(hostsPath(), self, peers); err != nil {
		log.Printf("device names unavailable: %v", err)
	}
}

func removeDeviceNames() {
	if err := updateHosts(hostsPath(), "", nil); err != nil {
		log.Printf("could not remove device names from the hosts file: %v", err)
	}
}

func namedPeers(peers []PeerInfo, selfKey string) []namedPeer {
	var out []namedPeer
	for _, p := range peers {
		if p.PublicKey != selfKey {
			out = append(out, namedPeer{Key: p.PublicKey, IP: overlayIPOnly(p.ID), Name: p.Name, Access: p.Access})
		}
	}
	return out
}
