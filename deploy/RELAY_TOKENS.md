# Relay authentication: per-device tokens

Before: one shared key (`DERP_AUTH_KEY`), passed in the
URL. Anyone with the code could use the relay, and any holder could register *any* device's
key and take over its relay connection.

Now: the control server signs a short-lived (15 min) token bound to ONE device's WireGuard
public key. The relay holds only the public verification key, so it can verify tokens but
can never mint them. A token cannot be used for another device, expires on its own, and the
relay drops the connection / registration when it expires. Clients get a fresh token on every
poll. The relay also now caps message size, connections (per IP and total), registration
time, and unauthenticated UDP control packets.

## Keys
    go run ./cmd/relaykeys
    RELAY_TOKEN_KEY=...      -> CONTROL server only (secret, can mint tokens)
    RELAY_TOKEN_PUBKEY=...   -> relay (public, can only verify)

Keep the two in SEPARATE env files. systemd reads `EnvironmentFile=` as root, so the secret
file can be `root:root 0600` while the service still runs as `ubuntu`:

    /etc/scale/control.env   root:root 0600   JWT_SECRET, DEVICE_AUTH_SECRET, DB_*, RELAY_TOKEN_KEY
    /etc/scale/relay.env     root:root 0600   RELAY_TOKEN_PUBKEY, RELAY_ALLOW_LEGACY_KEY, DERP_AUTH_KEY

## Migrating from a shared key
New installs only need the two token keys. To move off `DERP_AUTH_KEY` without breaking clients:
1. Deploy the control server with `RELAY_TOKEN_KEY` (clients start receiving `relay_token`).
2. Deploy the relay with `RELAY_TOKEN_PUBKEY` and `RELAY_ALLOW_LEGACY_KEY=1`
   (tokens AND the old key accepted - old clients keep working).
3. Update every client (Linux and Windows builds).
4. Set `RELAY_ALLOW_LEGACY_KEY=0` (or remove `DERP_AUTH_KEY`) and restart the relay.

## Relay environment
    RELAY_TOKEN_PUBKEY        base64 ed25519 public key (enables tokens)
    DERP_AUTH_KEY             legacy shared key (migration only)
    RELAY_ALLOW_LEGACY_KEY=1  accept the legacy key while a token key is set
    RELAY_UDP=0 / RELAY_UDP_ADDR   UDP relay switches
