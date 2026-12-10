package main

import (
	"encoding/json"
	"errors"
	"fmt"
)

type routeStats struct {
	Forced  bool  `json:"forced"`
	Direct  int64 `json:"direct_bytes"`
	Relayed int64 `json:"relayed_bytes"`
}

// cmdRoute is `burrow route [relay|auto]`, a tool for comparing the two paths.
func cmdRoute(args []string) error {
	cmd := "route"
	if len(args) == 1 && (args[0] == "relay" || args[0] == "auto") {
		cmd = "route-" + args[0]
	} else if len(args) != 0 {
		return errors.New("usage: burrow route [relay|auto]")
	}
	resp, err := ipcCall(cmd)
	if err != nil {
		return fmt.Errorf("needs a running connection of this version: %w", err)
	}
	var s routeStats
	if err := json.Unmarshal(resp.Data, &s); err != nil {
		return err
	}
	mode := "auto (direct when it works)"
	if s.Forced {
		mode = "relay only"
	}
	fmt.Printf("route: %s\nsent direct: %d bytes\nsent through relay: %d bytes\n", mode, s.Direct, s.Relayed)
	return nil
}
