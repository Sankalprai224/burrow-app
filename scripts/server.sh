# Sourced by the build scripts. Sets $server_ld, the linker flags that give a
# build its default server, from BURROW_SERVER and BURROW_RELAY (environment, or
# the untracked file release.env). Run from the repository root.
if [ -f release.env ]; then . ./release.env; fi
server_ld=""
if [ -n "${BURROW_SERVER:-}" ] && [ -n "${BURROW_RELAY:-}" ]; then
  server_ld="-X main.DefaultControlServer=$BURROW_SERVER -X main.DefaultRelayURL=$BURROW_RELAY"
fi
