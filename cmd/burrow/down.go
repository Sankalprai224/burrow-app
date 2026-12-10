package main

import (
	"fmt"
	"os"
	"time"
)

func cmdDown(args []string) error {
	if wantHelp("down", args) {
		return nil
	}
	if err := requireAdmin("down"); err != nil {
		return err
	}

	pid, running := runningPID()
	if !running {
		removeGuard()
		removeDeviceNames()
		removeCoexist(firstNonEmpty(os.Getenv("WG_INTERFACE"), loadConfig().Interface, DefaultInterface))
		removeAdapter(nil, firstNonEmpty(os.Getenv("WG_INTERFACE"), loadConfig().Interface, DefaultInterface))
		removePID()
		ipcCleanup()
		_ = os.Remove(statusPath())
		fmt.Println("Burrow VPN is already stopped.")
		return nil
	}

	fmt.Println("Stopping Burrow VPN...")
	if _, err := ipcCall("stop"); err != nil {
		_ = killPID(pid)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := runningPID(); !ok {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if _, ok := runningPID(); ok {
		_ = killPID(pid)
	}

	removeGuard()
	removeDeviceNames()
	removeCoexist(firstNonEmpty(os.Getenv("WG_INTERFACE"), loadConfig().Interface, DefaultInterface))
	removeAdapter(nil, firstNonEmpty(os.Getenv("WG_INTERFACE"), loadConfig().Interface, DefaultInterface))
	removePID()
	ipcCleanup()
	_ = os.Remove(statusPath())

	fmt.Println("Disconnected.")
	return nil
}
