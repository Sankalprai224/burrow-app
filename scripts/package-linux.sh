#!/bin/sh
# Builds dist/Burrow-linux.tar.gz (64-bit Intel/AMD). Usage: scripts/package-linux.sh [version]
set -eu
cd "$(dirname "$0")/.."
version=${1:-v1.0.0}
. scripts/server.sh
if [ -z "$server_ld" ]; then
  echo "Set BURROW_SERVER and BURROW_RELAY, or create release.env (see README)." >&2
  exit 1
fi
out=dist/Burrow-linux
rm -rf "$out" && mkdir -p "$out"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-X main.Version=$version -X main.GitCommit=$(git rev-parse --short HEAD) $server_ld" -o "$out/burrow" ./cmd/burrow
cp packaging/linux/install.sh "$out/"
chmod 755 "$out/burrow" "$out/install.sh"
(cd dist && tar -czf Burrow-linux.tar.gz Burrow-linux)
ls -l dist/Burrow-linux.tar.gz
