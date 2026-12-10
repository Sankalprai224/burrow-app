//go:build linux

package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"syscall"
)

type clipTool struct {
	read, write []string
}

var clipTools = []clipTool{
	{[]string{"wl-paste", "--no-newline"}, []string{"wl-copy"}},
	{[]string{"xclip", "-selection", "clipboard", "-o"}, []string{"xclip", "-selection", "clipboard"}},
	{[]string{"xsel", "--clipboard", "--output"}, []string{"xsel", "--clipboard", "--input"}},
}

func findClipTool() (clipTool, error) {
	for _, t := range clipTools {
		if _, err := exec.LookPath(t.read[0]); err == nil {
			return t, nil
		}
	}
	return clipTool{}, errors.New("no clipboard tool found; install wl-clipboard, xclip or xsel")
}

func clipboardRead() (string, error) {
	t, err := findClipTool()
	if err != nil {
		return "", err
	}
	var out, errb bytes.Buffer
	cmd := exec.Command(t.read[0], t.read[1:]...)
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%s failed: %v %s", t.read[0], err, bytes.TrimSpace(errb.Bytes()))
	}
	return out.String(), nil
}

// clipboardWrite sets the clipboard. When running as root under sudo it runs the
// tool as the invoking user with a best-effort desktop environment.
func clipboardWrite(text string) error {
	t, err := findClipTool()
	if err != nil {
		return err
	}
	cmd := exec.Command(t.write[0], t.write[1:]...)
	cmd.Stdin = bytes.NewReader([]byte(text))
	if su := os.Getenv("SUDO_USER"); su != "" && os.Geteuid() == 0 {
		if u, err := user.Lookup(su); err == nil {
			uid, _ := strconv.Atoi(u.Uid)
			gid, _ := strconv.Atoi(u.Gid)
			cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
			env := append(os.Environ(), "HOME="+u.HomeDir, "XDG_RUNTIME_DIR=/run/user/"+u.Uid)
			if os.Getenv("WAYLAND_DISPLAY") == "" {
				env = append(env, "WAYLAND_DISPLAY=wayland-0")
			}
			if os.Getenv("DISPLAY") == "" {
				env = append(env, "DISPLAY=:0")
			}
			cmd.Env = env
		}
	}
	// wl-copy/xclip fork into the background to serve the selection; do not wait on a pipe.
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}
