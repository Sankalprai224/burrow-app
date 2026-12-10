//go:build linux

package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/tun"
)

const (
	privilegeName    = "root"
	upCommand        = "sudo burrow up"
	downCommand      = "sudo burrow down"
	DefaultInterface = "wg0"
)

func hostsPath() string { return "/etc/hosts" }

func isAdmin() bool { return os.Geteuid() == 0 }

func adminHint(cmd string) string { return hint("Try:  sudo burrow " + cmd) }

// invokerHome is the home of the person who ran the command, even under sudo.
func invokerHome() string {
	if su := os.Getenv("SUDO_USER"); su != "" && os.Geteuid() == 0 {
		if u, err := user.Lookup(su); err == nil && u.HomeDir != "" {
			return u.HomeDir
		}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "."
	}
	return home
}

// chownToInvoker gives files written under sudo back to the user.
func chownToInvoker(path string) {
	if os.Geteuid() != 0 {
		return
	}
	su := os.Getenv("SUDO_USER")
	if su == "" {
		return
	}
	u, err := user.Lookup(su)
	if err != nil {
		return
	}
	uid, err1 := strconv.Atoi(u.Uid)
	gid, err2 := strconv.Atoi(u.Gid)
	if err1 != nil || err2 != nil {
		return
	}
	_ = os.Lchown(path, uid, gid) // never follow a link: this runs as root
}

func processAlive(pid int) bool {
	proc, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	// EPERM: it exists but belongs to root.
	err = proc.Signal(syscall.Signal(0))
	return err == nil || errors.Is(err, syscall.EPERM)
}

// killPID asks the process to stop, then forces it.
func killPID(pid int) error {
	proc, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	if err := proc.Signal(os.Interrupt); err != nil {
		return err
	}
	for i := 0; i < 50 && processAlive(pid); i++ {
		time.Sleep(100 * time.Millisecond)
	}
	if processAlive(pid) {
		return proc.Kill()
	}
	return nil
}

func applyProcessTweaks()   {}
func restoreProcessTweaks() {}

func createTUN(name string) (tun.Device, error) {
	dev, err := tun.CreateTUN(name, tunMTU())
	if err != nil { // a stale interface from a crash blocks creation
		_ = exec.Command("ip", "link", "delete", name).Run()
		dev, err = tun.CreateTUN(name, tunMTU())
	}
	return dev, err
}

func configureAdapter(_ tun.Device, iface, ip string, _ int) error {
	if out, err := exec.Command("ip", "link", "set", "dev", iface, "up").CombinedOutput(); err != nil {
		return fmt.Errorf("failed to set link up: %v, output: %s", err, strings.TrimSpace(string(out)))
	}
	_ = exec.Command("ip", "addr", "add", ip, "dev", iface).Run()
	log.Printf("Interface %s configured with IP %s", iface, ip)
	return nil
}

func removeAdapter(_ tun.Device, iface string) {
	_ = exec.Command("ip", "link", "delete", iface).Run()
}

func socketPath() string { return filepath.Join(scaleDir(), "burrow.sock") }

func ipcListen() (net.Listener, error) {
	path := socketPath()
	_ = os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	_ = os.Chmod(path, 0660)
	chownToInvoker(path)
	return ln, nil
}

func ipcDial(timeout time.Duration) (net.Conn, error) {
	return net.DialTimeout("unix", socketPath(), timeout)
}

func ipcCleanup() { _ = os.Remove(socketPath()) }

func writeSystemReport(b io.StringWriter) {
	_, _ = b.WriteString("== OS / Kernel ==\n" + runCapture("uname", "-a"))
	if data, err := os.ReadFile("/etc/os-release"); err == nil {
		_, _ = b.WriteString(sanitize(string(data)))
	}
	_, _ = b.WriteString("\n== Interface State ==\n" + runCapture("ip", "link", "show") +
		runCapture("ip", "addr", "show", "dev", DefaultInterface) + runCapture("ip", "route") + "\n")
}

func writeInstallReport(io.StringWriter) {}

// startElevated runs `burrow up` as root through the desktop's password prompt.
// The channel reports when it ends. SUDO_USER keeps the state in this user's home.
func startElevated() (<-chan error, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(exe, "up", "--log")
	if !isAdmin() {
		me, err := user.Current()
		if err != nil {
			return nil, err
		}
		if _, err := exec.LookPath("pkexec"); err != nil {
			return nil, fmt.Errorf("pkexec is not installed; run 'sudo burrow up' in a terminal")
		}
		cmd = exec.Command("pkexec", "env", "SUDO_USER="+me.Username, exe, "up", "--log")
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} // outlive the GUI
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	exited := make(chan error, 1)
	go func() {
		err := cmd.Wait()
		if code := cmd.ProcessState.ExitCode(); code == 126 || code == 127 {
			err = fmt.Errorf("permission was not granted")
		}
		exited <- err
	}()
	return exited, nil
}

// openWindow prefers a chromeless app window and falls back to the browser.
func openWindow(url string) error {
	for _, name := range []string{"google-chrome", "chromium", "chromium-browser", "brave-browser", "microsoft-edge"} {
		if path, err := exec.LookPath(name); err == nil {
			return startDetached(exec.Command(path, "--app="+url))
		}
	}
	return startDetached(exec.Command("xdg-open", url))
}

func openFolder(dir string) error { return startDetached(exec.Command("xdg-open", dir)) }

func startDetached(cmd *exec.Cmd) error {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

// startFirst runs the first of the commands whose program is installed.
func startFirst(missing string, options ...[]string) error {
	for _, o := range options {
		if path, err := exec.LookPath(o[0]); err == nil {
			return startDetached(exec.Command(path, o[1:]...))
		}
	}
	return errors.New(missing)
}

func openSSH(login string) error {
	var options [][]string
	for _, t := range [][]string{{"x-terminal-emulator", "-e"}, {"gnome-terminal", "--"}, {"konsole", "-e"},
		{"xfce4-terminal", "-x"}, {"kitty"}, {"alacritty", "-e"}, {"foot"}, {"ghostty", "-e"}, {"xterm", "-e"}} {
		options = append(options, append(t, "ssh", login))
	}
	return startFirst("no terminal program found; run: ssh "+login, options...)
}

func openRemoteDesktop(ip string) error {
	return startFirst("no remote desktop program found (install Remmina or FreeRDP)",
		[]string{"remmina", "-c", "rdp://" + ip}, []string{"xfreerdp3", "/v:" + ip}, []string{"xfreerdp", "/v:" + ip})
}

func openMoonlight() error {
	if path, err := exec.LookPath("flatpak"); err == nil && exec.Command(path, "info", "com.moonlight_stream.Moonlight").Run() == nil {
		return startDetached(exec.Command(path, "run", "com.moonlight_stream.Moonlight"))
	}
	return startFirst("Moonlight is not installed", []string{"moonlight"}, []string{"moonlight-qt"})
}
