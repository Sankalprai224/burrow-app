//go:build windows

package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

const (
	privilegeName    = "Administrator"
	upCommand        = "burrow up   (Administrator PowerShell)"
	downCommand      = "burrow down   (Administrator)"
	DefaultInterface = "Burrow"
)

const stillActive = 259

const (
	processPowerThrottling               = 4
	processPowerThrottlingExecSpeed      = 0x1
	processPowerThrottlingCurrentVersion = 1
)

type processPowerThrottlingState struct {
	Version     uint32
	ControlMask uint32
	StateMask   uint32
}

var (
	winmm            = windows.NewLazySystemDLL("winmm.dll")
	procBeginPeriod  = winmm.NewProc("timeBeginPeriod")
	procEndPeriod    = winmm.NewProc("timeEndPeriod")
	kernel32         = windows.NewLazySystemDLL("kernel32.dll")
	procSetProcInfo  = kernel32.NewProc("SetProcessInformation")
	timerPeriodArmed bool
)

func enableUTF8Console() {
	_ = windows.SetConsoleOutputCP(65001)
	_ = windows.SetConsoleCP(65001)
}

func isAdmin() bool {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token); err != nil {
		return false
	}
	defer token.Close()
	return token.IsElevated()
}

func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil {
		return false
	}
	return code == stillActive
}

func killPID(pid int) error {
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	return windows.TerminateProcess(h, 1)
}

func applyProcessTweaks() {
	_ = windows.SetPriorityClass(windows.CurrentProcess(), windows.HIGH_PRIORITY_CLASS)
	if procBeginPeriod.Find() == nil {
		_, _, _ = procBeginPeriod.Call(1)
		timerPeriodArmed = true
	}
	if procSetProcInfo.Find() == nil {
		state := processPowerThrottlingState{
			Version:     processPowerThrottlingCurrentVersion,
			ControlMask: processPowerThrottlingExecSpeed,
			StateMask:   0,
		}
		_, _, _ = procSetProcInfo.Call(
			uintptr(windows.CurrentProcess()),
			processPowerThrottling,
			uintptr(unsafe.Pointer(&state)),
			unsafe.Sizeof(state),
		)
	}
	log.Println("Process tweaks: high priority, 1ms timer, power throttling off")
}

func restoreProcessTweaks() {
	if timerPeriodArmed && procEndPeriod.Find() == nil {
		_, _, _ = procEndPeriod.Call(1)
		timerPeriodArmed = false
	}
	_ = windows.SetPriorityClass(windows.CurrentProcess(), windows.NORMAL_PRIORITY_CLASS)
}

func forceConfigureInterface(dev tun.Device, ipCIDR string) error {
	native, ok := dev.(*tun.NativeTun)
	if !ok {
		return fmt.Errorf("expected a Wintun adapter")
	}

	cleanIP := strings.Split(ipCIDR, "/")[0]
	addr, err := netip.ParseAddr(cleanIP)
	if err != nil {
		return fmt.Errorf("invalid overlay IP %q: %w", ipCIDR, err)
	}
	if !addr.Is4() {
		return fmt.Errorf("overlay IP must be IPv4: %s", cleanIP)
	}
	prefix := netip.PrefixFrom(addr, 16)
	luid := winipcfg.LUID(native.LUID())

	var lastErr error
	for i := 0; i < 15; i++ {
		lastErr = luid.SetIPAddresses([]netip.Prefix{prefix})
		if lastErr == nil {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if lastErr != nil {
		return fmt.Errorf("failed to assign %s to adapter: %w", prefix, lastErr)
	}

	ipif, err := luid.IPInterface(windows.AF_INET)
	if err == nil {
		ipif.NLMTU = uint32(tunMTU())
		ipif.UseAutomaticMetric = false
		ipif.Metric = 1
		ipif.DisableDefaultRoutes = true
		ipif.DadTransmits = 0
		ipif.RouterDiscoveryBehavior = winipcfg.RouterDiscoveryDisabled
		if err := ipif.Set(); err != nil {
			log.Printf("Warning: failed to set adapter MTU/metric: %v", err)
		}
	}

	if ip6, err := luid.IPInterface(windows.AF_INET6); err == nil {
		ip6.DadTransmits = 0
		ip6.RouterDiscoveryBehavior = winipcfg.RouterDiscoveryDisabled
		ip6.DisableDefaultRoutes = true
		ip6.NLMTU = uint32(tunMTU())
		_ = ip6.Set()
	}
	_ = luid.FlushIPAddresses(windows.AF_INET6)
	_ = luid.FlushDNS(windows.AF_INET)
	_ = luid.FlushDNS(windows.AF_INET6)

	mesh, err := netip.ParsePrefix("100.64.0.0/16")
	if err == nil {
		_ = luid.AddRoute(mesh, netip.IPv4Unspecified(), 0)
	}

	log.Printf("Interface configured with IP %s/16 MTU %d", cleanIP, tunMTU())
	return nil
}

func applyAdapterTweaks(iface string) {
	disableIPv6Binding(iface)
	go markAdapterPrivate(iface)
}

func disableIPv6Binding(iface string) {
	cmd := command("powershell", "-NoProfile", "-Command",
		fmt.Sprintf("Disable-NetAdapterBinding -Name '%s' -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue", sanitizeName(iface)))
	if out, err := cmd.CombinedOutput(); err != nil {
		log.Printf("Warning: could not disable IPv6 on %s: %v (%s)", iface, err, strings.TrimSpace(string(out)))
		return
	}
	log.Printf("Disabled IPv6 on adapter %s", iface)
}

func markAdapterPrivate(iface string) {
	ps := fmt.Sprintf("Set-NetConnectionProfile -InterfaceAlias '%s' -NetworkCategory Private -ErrorAction SilentlyContinue", sanitizeName(iface))
	for i := 0; i < 12; i++ {
		cmd := command("powershell", "-NoProfile", "-Command", ps)
		if out, err := cmd.CombinedOutput(); err == nil && !strings.Contains(strings.ToLower(string(out)), "error") {
			log.Printf("Adapter %s network category set to Private", iface)
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
	log.Printf("Warning: could not set %s to Private profile (RDP/Moonlight inbound may be filtered)", iface)
}

func ensureFirewallRule(port int) {
	portStr := strconv.Itoa(port)
	exe, _ := os.Executable()

	addRule("Burrow VPN UDP In",
		"dir=in", "action=allow", "protocol=UDP", "localport="+portStr, "profile=any", "enable=yes")
	addRule("Burrow VPN UDP Out",
		"dir=out", "action=allow", "protocol=UDP", "localport="+portStr, "profile=any", "enable=yes")
	// Inbound overlay traffic is NOT blanket-allowed any more: guard_windows.go
	// allows only own-account peers and granted guest ports. Drop the old rule.
	_ = command("netsh", "advfirewall", "firewall", "delete", "rule", "name=Burrow Overlay Inbound").Run()
	addRule("Burrow Overlay Outbound",
		"dir=out", "action=allow", "protocol=any",
		"localip=100.64.0.0/16", "remoteip=100.64.0.0/16", "profile=any", "enable=yes")
	if exe != "" {
		addRule("Burrow VPN Program In",
			"dir=in", "action=allow", "program="+exe, "profile=any", "enable=yes")
		addRule("Burrow VPN Program Out",
			"dir=out", "action=allow", "program="+exe, "profile=any", "enable=yes")
	}
	log.Println("Windows Firewall: UDP 51820 allowed; overlay inbound is managed per peer")
}

func addRule(name string, args ...string) {
	_ = command("netsh", append([]string{"advfirewall", "firewall", "delete", "rule", "name=" + name}, []string{}...)...).Run()
	cmdArgs := append([]string{"advfirewall", "firewall", "add", "rule", "name=" + name}, args...)
	if out, err := command("netsh", cmdArgs...).CombinedOutput(); err != nil {
		log.Printf("Warning: firewall rule %q: %v (%s)", name, err, strings.TrimSpace(string(out)))
	}
}

func sanitizeName(s string) string {
	s = strings.ReplaceAll(s, "'", "")
	s = strings.ReplaceAll(s, "`", "")
	s = strings.ReplaceAll(s, ";", "")
	return s
}

func wintunHint(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	lower := strings.ToLower(msg)
	if strings.Contains(lower, "wintun") ||
		strings.Contains(lower, "specified procedure could not be found") ||
		strings.Contains(lower, "the specified module could not be found") ||
		strings.Contains(lower, "cannot find") ||
		strings.Contains(lower, "error creating interface") {
		exe, _ := os.Executable()
		dir := "."
		if exe != "" {
			dir = filepath.Dir(exe)
		}
		return fmt.Errorf("%w\n\nWintun is required on Windows. Place wintun.dll next to burrow.exe (%s) and run as Administrator.\nDownload: https://www.wintun.net/", err, dir)
	}
	return err
}

func init() { enableUTF8Console() }

func hostsPath() string {
	return filepath.Join(firstNonEmpty(os.Getenv("SystemRoot"), `C:\Windows`), "System32", "drivers", "etc", "hosts")
}

// Windows has no sudo-style privilege switch: files are created by the current
// user already, so there is nothing to chown.
func chownToInvoker(string) {}

func invokerHome() string {
	home, err := os.UserHomeDir()
	if err != nil {
		if p := os.Getenv("USERPROFILE"); p != "" {
			return p
		}
		return "."
	}
	return home
}

func adminHint(cmd string) string {
	return hint(
		"Open PowerShell as Administrator (right-click -> Run as administrator),",
		"then run:  burrow "+cmd,
	)
}

func createTUN(name string) (tun.Device, error) {
	dev, err := tun.CreateTUN(name, tunMTU())
	return dev, wintunHint(err)
}

func configureAdapter(dev tun.Device, iface, ip string, port int) error {
	err := forceConfigureInterface(dev, ip)
	applyAdapterTweaks(iface)
	ensureFirewallRule(port)
	return err
}

// removeAdapter closes the Wintun adapter. Windows removes it when the owning
// process exits, so there is nothing to do without a handle.
func removeAdapter(dev tun.Device, _ string) {
	if dev != nil {
		_ = dev.Close()
	}
}

// The status channel is a loopback TCP port, published in ~/.burrow/ipc.port.
func ipcPortPath() string { return filepath.Join(scaleDir(), "ipc.port") }

func ipcListen() (net.Listener, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	if err := os.WriteFile(ipcPortPath(), []byte(strconv.Itoa(port)+"\n"), 0644); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return ln, nil
}

func ipcDial(timeout time.Duration) (net.Conn, error) {
	data, err := os.ReadFile(ipcPortPath())
	if err != nil {
		return nil, err
	}
	return net.DialTimeout("tcp", "127.0.0.1:"+strings.TrimSpace(string(data)), timeout)
}

func ipcCleanup() { _ = os.Remove(ipcPortPath()) }

func writeSystemReport(b io.StringWriter) {
	_, _ = b.WriteString("== OS ==\n" + runCapture("cmd", "/c", "ver") + runCapture("systeminfo"))
	_, _ = b.WriteString(fmt.Sprintf("admin=%v\n\n", isAdmin()))
	_, _ = b.WriteString("== Interface State ==\n" + runCapture("ipconfig", "/all") +
		runCapture("netsh", "interface", "ipv4", "show", "addresses") + runCapture("route", "print") + "\n")
}

func writeInstallReport(b io.StringWriter) {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	dll := filepath.Join(filepath.Dir(exe), "wintun.dll")
	state := "present"
	if _, err := os.Stat(dll); err != nil {
		state = "missing"
	}
	_, _ = b.WriteString(fmt.Sprintf("wintun_dll: %s (%s)\n", state, dll))
}

// startElevated runs `burrow up` as Administrator, hidden, through a UAC prompt.
// A nil result only means it was launched.
func startElevated() (<-chan error, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	quoted := "'" + strings.ReplaceAll(exe, "'", "''") + "'"
	cmd := command("powershell", "-NoProfile", "-Command",
		"$ErrorActionPreference='Stop'; Start-Process -FilePath "+quoted+" -ArgumentList 'up','--log' -Verb RunAs -WindowStyle Hidden")
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	exited := make(chan error, 1)
	go func() {
		if err := cmd.Wait(); err != nil {
			exited <- fmt.Errorf("permission was not granted")
			return
		}
		exited <- nil
	}()
	return exited, nil
}

// openWindow prefers a chromeless Edge window (present on Windows 10/11).
func openWindow(url string) error {
	for _, root := range []string{os.Getenv("ProgramFiles(x86)"), os.Getenv("ProgramFiles")} {
		edge := filepath.Join(root, "Microsoft", "Edge", "Application", "msedge.exe")
		if _, err := os.Stat(edge); root != "" && err == nil {
			return command(edge, "--app="+url).Start()
		}
	}
	return command("rundll32", "url.dll,FileProtocolHandler", url).Start()
}

func openFolder(dir string) error { return command("explorer", dir).Start() }

// The address and user name are validated before they reach these.
func openSSH(login string) error {
	return command("cmd", "/c", "start", "SSH", "cmd", "/k", "ssh", login).Start()
}

func openRemoteDesktop(ip string) error { return command("mstsc", "/v:"+ip).Start() }

func openMoonlight() error {
	for _, root := range []string{os.Getenv("ProgramFiles"), os.Getenv("ProgramFiles(x86)")} {
		exe := filepath.Join(root, "Moonlight Game Streaming", "Moonlight.exe")
		if _, err := os.Stat(exe); root != "" && err == nil {
			return command(exe).Start()
		}
	}
	return errors.New("Moonlight is not installed")
}
