package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"burrow/internal/filedrop"
)

// startLocalServices starts the local status page and the overlay-only file
// drop / clipboard receiver. Called once the tunnel is up.
func startLocalServices(ctx context.Context) {
	startStatusWeb(ctx)
	startDropReceiver(ctx)
	startSpeedResponder(ctx)
}

func inboxDir() string {
	if d := strings.TrimSpace(os.Getenv("BURROW_INBOX")); d != "" {
		return d
	}
	return filepath.Join(invokerHome(), "Burrow", "Inbox")
}

// ownInbox creates the inbox and hands it, and the Burrow folder above it, to
// the user: `up` runs as root, which would otherwise keep the parent.
func ownInbox() {
	dir := inboxDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return
	}
	if os.Getenv("BURROW_INBOX") == "" {
		chownToInvoker(filepath.Dir(dir))
	}
	chownToInvoker(dir)
}

// trustedOwnPeer reports whether ip is a currently known peer of the same account.
func trustedOwnPeer(peers []PeerSnap, ip string) bool {
	for _, p := range peers {
		if overlayIPOnly(p.OverlayIP) == ip {
			return p.Access == "" || p.Access == "own"
		}
	}
	return false
}

var dropReceived atomic.Int64

func startDropReceiver(ctx context.Context) {
	port := envPort("BURROW_DROP_PORT", filedrop.DefaultPort)
	if port == 0 {
		return
	}
	ip := net.ParseIP(overlayIPOnly(overlayIP))
	if ip == nil {
		log.Printf("file drop disabled: bad overlay IP %q", overlayIP)
		return
	}
	maxMB := int64(filedrop.DefaultMaxMB)
	if v := strings.TrimSpace(os.Getenv("BURROW_DROP_MAX_MB")); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			maxMB = n
		}
	}
	applyClip := os.Getenv("BURROW_CLIP_APPLY") == "1"
	ownInbox()
	rcv := filedrop.NewReceiver(filedrop.Config{
		Dir:      inboxDir(),
		MaxBytes: maxMB << 20,
		Authorize: func(remote string) bool {
			return trustedOwnPeer(currentSnapshot().Peers, remote)
		},
		Chown: chownToInvoker,
		OnClip: func(text string) {
			dropReceived.Add(1)
			if applyClip {
				if err := clipboardWrite(text); err != nil {
					log.Printf("clipboard apply failed: %v", err)
				}
			}
		},
		Logf: log.Printf,
	})
	var ln net.Listener
	var err error
	addr := net.JoinHostPort(ip.String(), strconv.Itoa(port))
	for i := 0; i < 5; i++ { // the TUN address may take a moment to appear
		if ln, err = net.Listen("tcp", addr); err == nil {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if err != nil {
		log.Printf("file drop unavailable: %v", err)
		return
	}
	srv := &http.Server{Handler: rcv.Handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second}
	log.Printf("File drop listening on %s, inbox %s", addr, inboxDir())
	registerStatusExtra("file_drop", func() any {
		return map[string]any{"listen": addr, "inbox": inboxDir(), "clipboards_received": dropReceived.Load()}
	})
	go func() { _ = srv.Serve(ln) }()
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
}

// resolvePeer finds a peer by name (case-insensitive), overlay IP or public key prefix.
func resolvePeer(peers []PeerSnap, q string) (PeerSnap, error) {
	q = strings.TrimSpace(q)
	if q == "" {
		return PeerSnap{}, errors.New("no peer given")
	}
	var matches []PeerSnap
	for _, p := range peers {
		short := strings.TrimSuffix(strings.ToLower(q), nameSuffix)
		if strings.EqualFold(p.Name, q) || (p.Host != "" && p.Host == short) || overlayIPOnly(p.OverlayIP) == q {
			matches = append(matches, p)
		}
	}
	if len(matches) == 0 && len(q) >= 4 {
		for _, p := range peers {
			if strings.HasPrefix(p.PublicKey, q) {
				matches = append(matches, p)
			}
		}
	}
	switch len(matches) {
	case 0:
		return PeerSnap{}, fmt.Errorf("no peer matches %q (see `burrow peers`)", q)
	case 1:
		return matches[0], nil
	}
	return PeerSnap{}, fmt.Errorf("%q is ambiguous (%d peers match); use the overlay IP", q, len(matches))
}

// dropTarget resolves q to a reachable, trusted peer and returns its overlay IP.
func dropTarget(q string) (string, error) {
	resp, err := ipcCall("peers")
	if err != nil {
		return "", fmt.Errorf("Burrow is not running (run `sudo burrow up`): %v", err)
	}
	var peers []PeerSnap
	if err := json.Unmarshal(resp.Data, &peers); err != nil {
		return "", err
	}
	return trustedTarget(peers, q)
}

// trustedTarget is dropTarget over an already fetched peer list.
func trustedTarget(peers []PeerSnap, q string) (string, error) {
	p, err := resolvePeer(peers, q)
	if err != nil {
		return "", err
	}
	label := p.Name
	if label == "" {
		label = overlayIPOnly(p.OverlayIP)
	}
	if p.Access != "" && p.Access != "own" {
		return "", fmt.Errorf("%s is a %q device; file drop and clipboard only work with your own account's devices", label, p.Access)
	}
	if strings.HasPrefix(p.Status, "OFFLINE") {
		return "", fmt.Errorf("%s is offline", label)
	}
	return overlayIPOnly(p.OverlayIP), nil
}

func cmdSend(args []string) error {
	if len(args) < 2 {
		return errors.New("usage: burrow send <peer> <file>...")
	}
	host, err := dropTarget(args[0])
	if err != nil {
		return err
	}
	port := envPort("BURROW_DROP_PORT", filedrop.DefaultPort)
	if port == 0 {
		port = filedrop.DefaultPort
	}
	failed := 0
	for _, f := range args[1:] {
		last := time.Time{}
		name, err := filedrop.SendFile(context.Background(), host, port, f, func(sent, total int64) {
			if time.Since(last) < 200*time.Millisecond && sent < total {
				return
			}
			last = time.Now()
			pct := 100.0
			if total > 0 {
				pct = float64(sent) * 100 / float64(total)
			}
			fmt.Fprintf(os.Stderr, "\r%s: %5.1f%% (%d/%d bytes)", filepath.Base(f), pct, sent, total)
		})
		fmt.Fprintln(os.Stderr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: failed: %v\n", f, err)
			failed++
			continue
		}
		fmt.Printf("%s -> %s as %s\n", f, args[0], name)
	}
	if failed > 0 {
		return fmt.Errorf("%d file(s) failed", failed)
	}
	return nil
}

func cmdInbox(_ []string) error {
	dir := inboxDir()
	ents, err := filedrop.List(dir)
	if err != nil {
		if os.IsNotExist(err) {
			fmt.Printf("Inbox %s is empty.\n", dir)
			return nil
		}
		return err
	}
	fmt.Printf("Inbox: %s\n", dir)
	for _, e := range ents {
		if info, err := e.Info(); err == nil {
			fmt.Printf("  %-40s %10d bytes  %s\n", e.Name(), info.Size(), info.ModTime().Format("2006-01-02 15:04"))
		}
	}
	if len(ents) == 0 {
		fmt.Println("  (empty)")
	}
	return nil
}

func cmdClip(args []string) error {
	if len(args) != 2 || args[0] != "send" {
		return errors.New("usage: burrow clip send <peer>")
	}
	host, err := dropTarget(args[1])
	if err != nil {
		return err
	}
	text, err := clipboardRead()
	if err != nil {
		return err
	}
	if text == "" {
		return errors.New("clipboard is empty")
	}
	if len(text) > filedrop.MaxClipboardLen {
		return errors.New("clipboard is larger than 1 MiB")
	}
	port := envPort("BURROW_DROP_PORT", filedrop.DefaultPort)
	if port == 0 {
		port = filedrop.DefaultPort
	}
	if err := filedrop.SendClip(context.Background(), host, port, text); err != nil {
		return err
	}
	fmt.Printf("Clipboard sent to %s (%d bytes)\n", args[1], len(text))
	return nil
}
