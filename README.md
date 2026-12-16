<div align="center">

<img src="assets/icon.svg" width="110" alt="Burrow icon">

# Burrow

**Your own private network. Reach your computers from anywhere, as if they sat on the same desk.**

[![Latest release](https://img.shields.io/github/v/release/Sankalprai224/burrow-app?style=for-the-badge&color=f5b942&label=download)](https://github.com/Sankalprai224/burrow-app/releases/latest)
![Platforms](https://img.shields.io/badge/Windows%20%7C%20Linux-16130f?style=for-the-badge)
[![CI](https://img.shields.io/github/actions/workflow/status/Sankalprai224/burrow-app/ci.yml?branch=main&style=for-the-badge&label=CI)](https://github.com/Sankalprai224/burrow-app/actions)
![License](https://img.shields.io/github/license/Sankalprai224/burrow-app?style=for-the-badge&color=16130f)
![Built with Go](https://img.shields.io/badge/Go-00ADD8?style=for-the-badge&logo=go&logoColor=white)
![WireGuard](https://img.shields.io/badge/WireGuard-88171A?style=for-the-badge&logo=wireguard&logoColor=white)

<img src="assets/home.png" width="860" alt="Burrow home screen with a map of connected devices">

</div>

## What is Burrow?

Burrow is a mesh VPN. Sign in on your computers, press one button, and each gets a private address and a name. No port forwarding, no public IP, no router settings.

Traffic is encrypted end to end with **WireGuard**. Devices connect **directly to each other** whenever the networks allow it, and fall back to a relay when they don't. The relay only passes encrypted packets along.

## Features

| | |
|---|---|
| 🔌 **One-click connect** | A small window with a connect button and a live map of your network |
| ⚡ **Direct connections** | IPv6 and UDP hole punching, so traffic takes the short way when it can |
| 🏷️ **Device names** | `ping gaming-pc.burrow` instead of memorising addresses |
| 📁 **File sharing** | Drag, drop or paste files and text to another of your devices |
| 🤝 **Share with a friend** | Let them reach one device, only on the ports you choose, for as long as you choose |
| 📊 **Live stats** | Speed, latency, packet loss, uptime and whether you are direct or relayed |
| 🚀 **Speed test** | Measure the link between two devices and get a suggested streaming bitrate |
| 🩺 **Diagnostics** | Plain-language health checks and a bug report with secrets removed |
| 🖱️ **Quick actions** | Open Remote Desktop, SSH or Moonlight for a device |
| 🎨 **Themes** | Light, dark, and a handful of easy-on-the-eyes colour sets |

<div align="center">
<img src="assets/stats.png" width="430" alt="Statistics page">
<img src="assets/files.png" width="430" alt="File sharing page">
<br>
<sub>Screenshots use sample data.</sub>
</div>

## What people use it for

- **Remote desktop** into your PC from anywhere
- **Game streaming** from your own machine with Moonlight and Sunshine
- **SSH** and development on a home server
- **LAN-style games** with friends
- Opening a **private web app** or database without exposing it to the internet

## Benchmarks

Real transfers between two laptops, one on Linux sending to one on Windows.

| Setup | Path | Median delay | File transfer |
|---|---|---|---|
| Both on one 5 GHz phone hotspot | Direct, local | 6 ms | 126 to 157 Mbit/s |
| Two separate mobile hotspots | Direct, over the internet | 88 ms | about 7 Mbit/s |
| Two separate mobile hotspots | Through the relay | 156 ms | about 4.5 Mbit/s |

<sub>Measured in December 2026. On separate hotspots the sender's mobile upload was only about 10 Mbit/s, which set the ceiling. The relay row forces only the sending side through the relay. The last two rows are averages of three alternating runs and speeds varied widely between runs. Your results will depend on your networks.</sub>

## Install

Get the files from the **[latest release](https://github.com/Sankalprai224/burrow-app/releases/latest)**.

### Windows 10 / 11 (64-bit)
1. Download `Burrow-windows.zip`, right-click it and choose **Extract All**.
2. Double-click **Install Burrow.cmd** and approve the prompt.
3. Open **Burrow** from the Start menu and sign in.

> The app is not code-signed, so Windows may warn you. Choose **More info → Run anyway**.

### Linux (64-bit Intel / AMD)
```sh
tar -xzf Burrow-linux.tar.gz
sh Burrow-linux/install.sh
burrow gui
```

### Updating
Install the new release over the old one, then switch Burrow **off and on again** so the new version takes over. Your login and device keys are kept.

## Build it yourself

The source has no built-in server. [Run your own](deploy/README.md), then build the client with Go 1.23 or later:

```sh
go build -o burrow ./cmd/burrow
./burrow login --server https://vpn.example.com:8080 --relay wss://vpn.example.com:8443/derp
```

To make builds that already point at your server, put these in `release.env` (ignored by git) and run `scripts/package-linux.sh` or `scripts/package-windows.sh`:

```sh
BURROW_SERVER=https://vpn.example.com:8080
BURROW_RELAY=wss://vpn.example.com:8443/derp
```

## Good to know

- The released builds connect to a private server where **new sign-ups are closed**.
- Burrow runs on Windows and Linux. There are no phone apps.
- Speed between two devices is limited by the slower of the sender's upload and the receiver's download.
- Some networks block direct connections; the relay is used then.
- The backup-link setting works on Linux only.

---

<div align="center"><sub>MIT licensed. See <a href="LICENSE">LICENSE</a>. Contributions welcome: <a href="CONTRIBUTING.md">CONTRIBUTING.md</a>. Security issues: <a href="SECURITY.md">SECURITY.md</a>.</sub></div>
