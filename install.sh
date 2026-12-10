#!/usr/bin/env bash
set -e

echo "Installing Burrow VPN..."

ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"

VERSION="$(git describe --tags --always --dirty 2>/dev/null || echo "v1.0.0")"
COMMIT="$(git rev-parse --short HEAD 2>/dev/null || echo "unknown")"

# 1. Locate Go binary
GO_BIN="$(command -v go || true)"
if [ -z "${GO_BIN}" ] && [ -x "/usr/local/go/bin/go" ]; then
  GO_BIN="/usr/local/go/bin/go"
fi
if [ -z "${GO_BIN}" ] && [ -n "${SUDO_USER}" ]; then
  USER_HOME="$(eval echo "~${SUDO_USER}")"
  for cand in "${USER_HOME}/go/bin/go" "${USER_HOME}/.local/go/bin/go" "/usr/local/go/bin/go" "/snap/bin/go"; do
    if [ -x "$cand" ]; then
      GO_BIN="$cand"
      break
    fi
  done
fi

if [ -z "${GO_BIN}" ]; then
  echo "Error: 'go' binary not found. Please install Go or ensure it is in your PATH."
  exit 1
fi

# Build binary
. ./scripts/server.sh
"${GO_BIN}" build -ldflags "-X main.Version=${VERSION} -X main.GitCommit=${COMMIT} ${server_ld}" -o burrow ./cmd/burrow

# 2. Move to system PATH
sudo mv burrow /usr/local/bin/burrow
sudo chmod +x /usr/local/bin/burrow

# 3. Create secure state directory
TARGET_HOME="${HOME}"
if [ -n "${SUDO_USER}" ]; then
  TARGET_HOME="$(eval echo "~${SUDO_USER}")"
fi
mkdir -p "${TARGET_HOME}/.burrow"
chmod 700 "${TARGET_HOME}/.burrow"
if [ -n "${SUDO_USER}" ]; then
  chown "${SUDO_USER}:${SUDO_USER}" "${TARGET_HOME}/.burrow"
fi

# App menu entry for the window
ICONS="${TARGET_HOME}/.local/share/icons/hicolor/scalable/apps"
mkdir -p "${ICONS}"
cp cmd/burrow/gui/icon.svg "${ICONS}/burrow.svg"
[ -n "${SUDO_USER}" ] && chown "${SUDO_USER}:${SUDO_USER}" "${ICONS}/burrow.svg"
APPS="${TARGET_HOME}/.local/share/applications"
mkdir -p "${APPS}"
cat > "${APPS}/burrow.desktop" <<DESKTOP
[Desktop Entry]
Type=Application
Name=Burrow
Comment=Private mesh VPN
Exec=/usr/local/bin/burrow gui
Icon=burrow
Categories=Network;
Terminal=false
DESKTOP
if [ -n "${SUDO_USER}" ]; then
  chown "${SUDO_USER}:${SUDO_USER}" "${APPS}/burrow.desktop"
fi

echo "Burrow installed successfully! Run 'burrow login' to get started."
