#!/usr/bin/env bash
set -e

echo "Uninstalling Burrow VPN..."

# Stop any running interface
sudo ip link delete wg0 2>/dev/null || true

# Remove binary and state
sudo rm -f /usr/local/bin/burrow

TARGET_HOME="${HOME}"
if [ -n "${SUDO_USER}" ]; then
  TARGET_HOME="$(eval echo "~${SUDO_USER}")"
fi
rm -rf "${TARGET_HOME}/.burrow"
rm -f "${TARGET_HOME}/.local/share/applications/burrow.desktop"
rm -f "${TARGET_HOME}/.local/share/icons/hicolor/scalable/apps/burrow.svg"

echo "Burrow VPN uninstalled completely."
