# Burrow VPN — Windows Client

The Windows client is built from the same code as the Linux one (`cmd/burrow`), so Windows and Linux nodes join one overlay (`100.64.0.0/16`).

Requires **Windows 10/11**, **64-bit**, and **Administrator** for `burrow up` / `burrow down`.

## Architecture

Same three-piece mesh as Linux:

- **Control server** — auth, `/16` IP allocation, peer discovery
- **Relay** — DERP-style WebSocket fallback when UDP is blocked
- **This client** — userspace WireGuard + `HybridBind` (UDP + WSS) on a **Wintun** adapter named `Burrow`

Windows-specific pieces:

| Linux | Windows |
|---|---|
| kernel TUN `wg0` | Wintun adapter `Burrow` |
| `ip addr` / `ip link` | `winipcfg` (IP Helper) |
| UNIX socket `~/.burrow/burrow.sock` | localhost TCP port in `%USERPROFILE%\.burrow\ipc.port` |
| `sudo` / euid 0 | Administrator token |
| `ip link delete` | closing the Wintun session removes the adapter |

## Install

### 1. Prerequisites

- [Go 1.23+](https://go.dev/dl/)
- PowerShell 5+ (Windows 10/11)

### 2. Build and fetch Wintun

From this directory, in PowerShell:

```powershell
.\install.ps1
```

This builds `burrow.exe` and copies `wintun.dll` next to it. Wintun is required at runtime; without it `burrow up` will fail.

Cross-compile from Linux:

```bash
GOOS=windows GOARCH=amd64 go build -o burrow.exe ./cmd/burrow
```

Then copy an official `wintun.dll` (amd64) from https://www.wintun.net/ beside `burrow.exe`.

### 3. Register or log in

```powershell
.\burrow.exe register
.\burrow.exe login
```

Credentials are stored in `%USERPROFILE%\.burrow\` (`token`, `wg.key`, `config.json`).

### 4. Connect

Open **Command Prompt or PowerShell as Administrator**:

```powershell
.\burrow.exe up
```

In another window (no admin needed):

```powershell
.\burrow.exe status
.\burrow.exe peers
ping 100.64.x.x
```

### 5. Disconnect

```powershell
.\burrow.exe down
```

## CLI

```
burrow <command>

register    Create a new user account & log in
login       Interactive login; saves JWT to %USERPROFILE%\.burrow\token
up          Start VPN tunnel, poller, and health monitor
status      Show client status, assigned IP, and relay state
peers       Table of mesh peers and ping status
down        Stop VPN session and remove the Burrow adapter
logout      Clear local token and credentials
bugreport   Write a redacted diagnostic snapshot
version     Show build version, git commit, and architecture
```

Flags for `login` / `register`:

```
--server http://host:8080
--relay  wss://host:8443/derp?auth=...
```

## Local state

| Path | Purpose |
|---|---|
| `%USERPROFILE%\.burrow\token` | JWT |
| `%USERPROFILE%\.burrow\wg.key` | WireGuard private key |
| `%USERPROFILE%\.burrow\config.json` | Control / relay URLs |
| `%USERPROFILE%\.burrow\burrow.pid` | Daemon PID |
| `%USERPROFILE%\.burrow\status.json` | Runtime snapshot |
| `%USERPROFILE%\.burrow\ipc.port` | Localhost IPC port |

## Notes

- `burrow up` creates a Windows Firewall inbound allow rule for UDP `51820`.
- Overlay route is `100.64.0.0/16` on-link on the `Burrow` adapter (MTU 1420).
- Direct P2P uses UDP; Symmetric NAT / CGNAT falls back to the WebSocket relay automatically.
- `wintun.dll` must sit next to `burrow.exe` (same folder).
- Compatible with Linux Burrow clients on the same control plane.

## License

MIT — see [LICENSE](LICENSE).
