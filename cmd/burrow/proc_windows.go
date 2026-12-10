//go:build windows

package main

import (
	"context"
	"os/exec"
	"syscall"
)

// createNoWindow keeps console helpers (ping, netsh, powershell) from flashing a
// window when they are started by the window app, which has no console.
const createNoWindow = 0x08000000

func command(name string, args ...string) *exec.Cmd {
	return commandContext(context.Background(), name, args...)
}

func commandContext(ctx context.Context, name string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNoWindow}
	return cmd
}
