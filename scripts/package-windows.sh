#!/bin/sh
# Builds dist/Burrow-windows.zip: the app, the command line tool, the Wintun
# driver and an installer. Usage: scripts/package-windows.sh [version]
set -eu
cd "$(dirname "$0")/.."
version=${1:-v1.0.0}
. scripts/server.sh
if [ -z "$server_ld" ]; then
  echo "Set BURROW_SERVER and BURROW_RELAY, or create release.env (see README)." >&2
  exit 1
fi
commit=$(git rev-parse --short HEAD)
out=dist/Burrow
rm -rf dist && mkdir -p "$out"

ld="-X main.Version=$version -X main.GitCommit=$commit $server_ld"
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "$ld" -o "$out/burrow.exe" ./cmd/burrow
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "$ld -H=windowsgui -X main.guiBuild=1" -o "$out/burrow-gui.exe" ./cmd/burrow

# Official Wintun release, checked against the fingerprint published on wintun.net.
curl -fsSL -o dist/wintun.zip https://www.wintun.net/builds/wintun-0.14.1.zip
echo "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51  dist/wintun.zip" | sha256sum -c -
unzip -q -j dist/wintun.zip wintun/bin/amd64/wintun.dll -d "$out"
unzip -q -p dist/wintun.zip wintun/LICENSE.txt > "$out/WINTUN-LICENSE.txt"

cp cmd/burrow/gui/burrow.ico packaging/windows/install-burrow.ps1 "packaging/windows/Install Burrow.cmd" "packaging/windows/Uninstall Burrow.cmd" "$out/"
# Windows scripts need CRLF line endings.
sed -i 's/$/\r/' "$out"/*.cmd "$out"/*.ps1
(cd dist && zip -qr Burrow-windows.zip Burrow && rm wintun.zip)
ls -l dist/Burrow-windows.zip
