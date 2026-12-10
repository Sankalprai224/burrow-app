package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
)

// apiCall performs an authenticated control-server request and decodes JSON.
func apiCall(method, path string, body any, out any) error {
	cfg := loadConfig()
	token := accessToken(cfg.ControlServer)
	if token == "" {
		return fmt.Errorf("not logged in. Run 'burrow login' first")
	}
	var rdr io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, strings.TrimSuffix(cfg.ControlServer, "/")+path, rdr)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(data, &e) == nil && e.Error != "" {
			return fmt.Errorf("%s", e.Error)
		}
		return fmt.Errorf("server said %s", resp.Status)
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

// burrow share [-ports sunshine] [-hours N] <device-name> <friend-email>
func cmdShare(args []string) error {
	fs := flag.NewFlagSet("share", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	ports := fs.String("ports", "sunshine", `ports the friend may reach: "sunshine", "tcp:8080", "udp:5000-5010", comma separated`)
	hours := fs.Int("hours", 0, "expire after this many hours (0 = until you unshare)")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: burrow share [-ports sunshine] [-hours N] <your-device-name> <friend-email>")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 2 {
		fs.Usage()
		return fmt.Errorf("need a device name and an email")
	}
	var res struct {
		Ports string `json:"ports"`
	}
	err := apiCall("POST", "/api/shares", map[string]any{
		"device_name": fs.Arg(0), "grantee_email": fs.Arg(1), "ports": *ports, "hours": *hours,
	}, &res)
	if err != nil {
		return err
	}
	fmt.Printf("Shared %q with %s. They can reach only: %s\n", fs.Arg(0), fs.Arg(1), res.Ports)
	fmt.Println("Their devices appear on the next poll (a few seconds). Undo with: burrow shares / burrow unshare <id>")
	return nil
}

func cmdShares(_ []string) error {
	var res struct {
		Owned    []shareRow `json:"owned"`
		Received []shareRow `json:"received"`
	}
	if err := apiCall("GET", "/api/shares", nil, &res); err != nil {
		return err
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "YOU SHARED\tID\tDEVICE\tWITH\tPORTS\tEXPIRES")
	for _, s := range res.Owned {
		fmt.Fprintf(tw, "\t%d\t%s\t%s\t%s\t%s\n", s.ID, dash(s.DeviceName), s.GranteeEmail, s.Ports, expiry(s.ExpiresAt))
	}
	if len(res.Owned) == 0 {
		fmt.Fprintln(tw, "\t(none)")
	}
	fmt.Fprintln(tw, "\t\t\t\t\t")
	fmt.Fprintln(tw, "SHARED WITH YOU\tID\tDEVICE\tFROM\tPORTS\tEXPIRES")
	for _, s := range res.Received {
		fmt.Fprintf(tw, "\t%d\t%s\t%s\t%s\t%s\n", s.ID, dash(s.DeviceName), s.OwnerEmail, s.Ports, expiry(s.ExpiresAt))
	}
	if len(res.Received) == 0 {
		fmt.Fprintln(tw, "\t(none)")
	}
	return tw.Flush()
}

type shareRow struct {
	ID           uint      `json:"id"`
	DeviceName   string    `json:"device_name"`
	OwnerEmail   string    `json:"owner_email"`
	GranteeEmail string    `json:"grantee_email"`
	Ports        string    `json:"ports"`
	ExpiresAt    time.Time `json:"expires_at"`
}

func expiry(t time.Time) string {
	if t.IsZero() || t.Year() < 2000 {
		return "never"
	}
	return t.Local().Format("2006-01-02 15:04")
}

func cmdUnshare(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: burrow unshare <id>   (ids are in 'burrow shares')")
	}
	if _, err := strconv.ParseUint(args[0], 10, 32); err != nil {
		return fmt.Errorf("share id must be a number")
	}
	if err := apiCall("DELETE", "/api/shares/"+args[0], nil, nil); err != nil {
		return err
	}
	fmt.Println("Share removed. The other account's devices disappear on the next poll.")
	return nil
}
