#!/usr/bin/env bash
#
# A/B benchmark of the Burrow WebSocket relay path on ONE machine.
#
# Two network namespaces (A and B) each run a Burrow client. Direct paths between
# them are blocked, so every packet A -> B goes through the real relay server:
#
#   ns A  --(NAT)-->  this laptop's uplink  -->  relay (Mumbai)  <--  ns B
#
# The same tests run once per client build (OLD and NEW), interleaved over
# several rounds so uplink noise hits both builds equally.
#
# Usage (needs root; log in first WITHOUT sudo so ~/.burrow/token is fresh):
#   burrow login
#   sudo ./benchmark/relay_ab.sh benchmark/bin/burrow-old benchmark/bin/burrow-new
#
# Env: ROUNDS=2  RELAY_IP=203.0.113.10  UPLINK=<auto>  KEEP_NS=0
#
set -u
set -o pipefail

OLD_BIN=${1:-}
NEW_BIN=${2:-}
ROUNDS=${ROUNDS:-3}
RELAY_IP=${RELAY_IP:?set RELAY_IP to your relay address}
WORK=/var/tmp/scale_bench
HOME_A=$WORK/home_A
HOME_B=$WORK/home_B
RESULTS=$WORK/results.jsonl
IPERF_PID=$WORK/iperf3.pid
SUBNET_A=10.200.1.0/24
SUBNET_B=10.200.2.0/24

die() { echo "ERROR: $*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run as root: sudo $0 OLD_BIN NEW_BIN"
[ -x "$OLD_BIN" ] || die "old client binary not executable: '$OLD_BIN'"
[ -x "$NEW_BIN" ] || die "new client binary not executable: '$NEW_BIN'"
for t in ip iptables iperf3 jq python3; do
  command -v "$t" >/dev/null || die "missing tool: $t"
done

OLD_BIN=$(readlink -f "$OLD_BIN")
NEW_BIN=$(readlink -f "$NEW_BIN")

# ---- credentials: copy the invoking user's login, never their WireGuard key ----
INVOKER=${SUDO_USER:-}
[ -n "$INVOKER" ] || die "run with sudo from your normal user (SUDO_USER is empty)"
SRC=$(getent passwd "$INVOKER" | cut -d: -f6)/.burrow
[ -f "$SRC/token" ] || die "no $SRC/token - run 'burrow login' (without sudo) first"
[ -f "$SRC/config.json" ] || die "no $SRC/config.json - run 'burrow login' first"

python3 - "$SRC/token" <<'EOF' || die "login token expired or unreadable - run 'burrow login' again"
import base64, json, sys, time
t = open(sys.argv[1]).read().strip()
p = t.split('.')[1]; p += '=' * (-len(p) % 4)
exp = json.loads(base64.urlsafe_b64decode(p)).get('exp', 0)
sys.exit(0 if exp > time.time() + 600 else 1)
EOF

UPLINK=${UPLINK:-$(ip route get 1.1.1.1 | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -1)}
[ -n "$UPLINK" ] || die "could not detect uplink interface; set UPLINK=..."

mkdir -p "$WORK/logs" "$HOME_A/.burrow" "$HOME_B/.burrow"
for h in "$HOME_A" "$HOME_B"; do
  install -m 600 "$SRC/token" "$h/.burrow/token"
  install -m 600 "$SRC/config.json" "$h/.burrow/config.json"
done
: > "$RESULTS"

PIDS=()
ORIG_FWD=$(cat /proc/sys/net/ipv4/ip_forward)

nsA() { ip netns exec A env -u SUDO_USER HOME="$HOME_A" "$@"; }
nsB() { ip netns exec B env -u SUDO_USER HOME="$HOME_B" "$@"; }

ipt() { iptables -w "$@"; }

cleanup() {
  set +e
  for p in "${PIDS[@]:-}"; do [ -n "$p" ] && kill -TERM "$p" 2>/dev/null; done
  sleep 2
  for p in "${PIDS[@]:-}"; do [ -n "$p" ] && kill -KILL "$p" 2>/dev/null; done
  [ -f "$IPERF_PID" ] && kill "$(cat "$IPERF_PID")" 2>/dev/null
  ipt -D FORWARD -s $SUBNET_A -d $SUBNET_B -j DROP 2>/dev/null
  ipt -D FORWARD -s $SUBNET_B -d $SUBNET_A -j DROP 2>/dev/null
  ipt -D FORWARD -s 10.200.0.0/16 -j ACCEPT 2>/dev/null
  ipt -D FORWARD -d 10.200.0.0/16 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null
  ipt -t nat -D POSTROUTING -s 10.200.0.0/16 -o "$UPLINK" -j MASQUERADE 2>/dev/null
  if [ "${KEEP_NS:-0}" != 1 ]; then
    ip netns del A 2>/dev/null
    ip netns del B 2>/dev/null
    ip link del vA-h 2>/dev/null
    ip link del vB-h 2>/dev/null
  fi
  rm -rf /etc/netns/A /etc/netns/B
  echo "$ORIG_FWD" > /proc/sys/net/ipv4/ip_forward
}
# INT/TERM must EXIT (a bare trap would resume the script); EXIT then runs cleanup once.
trap 'exit 130' INT TERM
trap cleanup EXIT

# ---- namespaces, veth pairs, NAT, and the "no direct A<->B" firewall ----
setup_net() {
  ip netns del A 2>/dev/null; ip netns del B 2>/dev/null
  ip netns add A; ip netns add B
  mkdir -p /etc/netns/A /etc/netns/B
  for d in A B; do printf 'nameserver 1.1.1.1\nnameserver 8.8.8.8\n' > /etc/netns/$d/resolv.conf; done

  ip link add vA-h type veth peer name vA-n; ip link set vA-n netns A
  ip link add vB-h type veth peer name vB-n; ip link set vB-n netns B
  ip addr add 10.200.1.1/24 dev vA-h; ip link set vA-h up
  ip addr add 10.200.2.1/24 dev vB-h; ip link set vB-h up
  ip netns exec A ip addr add 10.200.1.2/24 dev vA-n
  ip netns exec A ip link set vA-n up; ip netns exec A ip link set lo up
  ip netns exec A ip route add default via 10.200.1.1
  ip netns exec B ip addr add 10.200.2.2/24 dev vB-n
  ip netns exec B ip link set vB-n up; ip netns exec B ip link set lo up
  ip netns exec B ip route add default via 10.200.2.1

  echo 1 > /proc/sys/net/ipv4/ip_forward
  # Inserted at the top of FORWARD so Docker/ufw default-drop policies do not matter.
  ipt -I FORWARD 1 -s $SUBNET_A -d $SUBNET_B -j DROP
  ipt -I FORWARD 2 -s $SUBNET_B -d $SUBNET_A -j DROP
  ipt -I FORWARD 3 -s 10.200.0.0/16 -j ACCEPT
  ipt -I FORWARD 4 -d 10.200.0.0/16 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
  ipt -t nat -A POSTROUTING -s 10.200.0.0/16 -o "$UPLINK" -j MASQUERADE

  ip netns exec A ping -c 2 -W 3 1.1.1.1 >/dev/null || die "namespace A has no internet (uplink $UPLINK)"
  ip netns exec B ping -c 2 -W 3 1.1.1.1 >/dev/null || die "namespace B has no internet (uplink $UPLINK)"
}

snapshot() { # $1 = home dir  -> prints status.json or {}
  cat "$1/.burrow/status.json" 2>/dev/null || echo '{}'
}

start_clients() { # $1 = binary, $2 = label
  local bin=$1 label=$2
  : > "$WORK/logs/$label.A.log"; : > "$WORK/logs/$label.B.log"
  rm -f "$HOME_A/.burrow/status.json" "$HOME_B/.burrow/status.json" "$HOME_A/.burrow/burrow.pid" "$HOME_B/.burrow/burrow.pid"
  # exec chain keeps $! equal to the client's own PID so we can signal it.
  bash -c 'cd "$1" && exec ip netns exec A env -u SUDO_USER HOME="$2" "$3" up >"$4" 2>&1' _ \
    "$WORK" "$HOME_A" "$bin" "$WORK/logs/$label.A.log" & PIDS+=($!)
  sleep 2
  bash -c 'cd "$1" && exec ip netns exec B env -u SUDO_USER HOME="$2" "$3" up >"$4" 2>&1' _ \
    "$WORK" "$HOME_B" "$bin" "$WORK/logs/$label.B.log" & PIDS+=($!)
}

stop_clients() {
  for p in "${PIDS[@]:-}"; do [ -n "$p" ] && kill -TERM "$p" 2>/dev/null; done
  sleep 3
  for p in "${PIDS[@]:-}"; do [ -n "$p" ] && kill -KILL "$p" 2>/dev/null; done
  wait 2>/dev/null
  PIDS=()
  [ -f "$IPERF_PID" ] && kill "$(cat "$IPERF_PID")" 2>/dev/null
  sleep 1
}

# Wait until each client sees the other and both are on the relay path.
# Sets A_IP / B_IP.
wait_for_relay() {
  local deadline=$((SECONDS + 150))
  A_IP=""; B_IP=""
  while [ $SECONDS -lt $deadline ]; do
    local p
    for p in "${PIDS[@]:-}"; do
      if [ -n "$p" ] && ! kill -0 "$p" 2>/dev/null; then
        echo "  a client process exited early; last log lines:"
        tail -n 4 "$WORK"/logs/*"$CUR_LABEL".*.log 2>/dev/null | sed 's/^/    /'
        return 1
      fi
    done
    A_IP=$(snapshot "$HOME_A" | jq -r '.overlay_ip // empty' | cut -d/ -f1)
    B_IP=$(snapshot "$HOME_B" | jq -r '.overlay_ip // empty' | cut -d/ -f1)
    if [ -n "$A_IP" ] && [ -n "$B_IP" ]; then
      local ta tb
      ta=$(snapshot "$HOME_A" | jq -r --arg ip "$B_IP" '[.peers[]? | select(.overlay_ip|startswith($ip))][0].transport // empty')
      tb=$(snapshot "$HOME_B" | jq -r --arg ip "$A_IP" '[.peers[]? | select(.overlay_ip|startswith($ip))][0].transport // empty')
      if [[ "$ta" == *Relay ]] && [[ "$tb" == *Relay ]]; then
        RELAY_KIND="$ta"
        if nsA ping -c 2 -W 2 -q "$B_IP" >/dev/null 2>&1; then
          return 0
        fi
      fi
    fi
    sleep 3
  done
  return 1
}

ping_stats() { # $1 = extra ping args... -> "loss min avg max mdev"
  local out
  out=$(nsA ping -q "$@" 2>&1 || true)
  local loss stats
  loss=$(grep -oP '\d+(\.\d+)?(?=% packet loss)' <<<"$out" | head -1)
  stats=$(grep -oP 'rtt min/avg/max/mdev = \K[0-9./]+' <<<"$out" | head -1)
  if [ -z "$stats" ]; then echo "${loss:-100} null null null null"; return; fi
  IFS=/ read -r mn av mx md <<<"$stats"
  echo "${loss:-0} $mn $av $mx $md"
}

iperf_json() { # args to iperf3 client -> raw json (or {})
  # hard timeout: when the relay path collapses iperf3's own control connection
  # stalls too and the client would otherwise wait forever.
  timeout -k 5 60 ip netns exec A env -u SUDO_USER HOME="$HOME_A" iperf3 -c "$B_IP" -J --connect-timeout 5000 "$@" 2>/dev/null || echo '{}'
}

run_tests() { # $1 = label, $2 = round
  local label=$1 round=$2
  echo "  [$label r$round] iperf3 server on $B_IP"
  nsB iperf3 -s -B "$B_IP" -D -I "$IPERF_PID"
  sleep 1

  echo "  [$label r$round] idle latency (100 pings)"
  read -r p_loss p_min p_avg p_max p_mdev <<<"$(ping_stats -c 100 -i 0.2 "$B_IP")"

  echo "  [$label r$round] full-size packets (1392 B payload, DF set)"
  read -r m_loss _ _ _ _ <<<"$(ping_stats -c 20 -i 0.2 -s 1392 -M do "$B_IP")"

  echo "  [$label r$round] UDP 20 Mbit/s, 1200 B datagrams, 15 s"
  local u20; u20=$(iperf_json -u -b 20M -l 1200 -t 15)

  echo "  [$label r$round] UDP 40 Mbit/s, 1200 B datagrams, 15 s"
  local u40; u40=$(iperf_json -u -b 40M -l 1200 -t 15)

  echo "  [$label r$round] latency UNDER LOAD (UDP 30 Mbit/s + 80 pings)"
  timeout -k 5 60 ip netns exec A env -u SUDO_USER HOME="$HOME_A" iperf3 -c "$B_IP" -u -b 30M -l 1200 -t 20 --connect-timeout 5000 >/dev/null 2>&1 &
  local ip_pid=$!
  sleep 2
  read -r l_loss l_min l_avg l_max l_mdev <<<"$(ping_stats -c 80 -i 0.2 "$B_IP")"
  wait "$ip_pid" 2>/dev/null || true

  echo "  [$label r$round] latency under SUSTAINABLE load (UDP 6 Mbit/s + 80 pings)"
  timeout -k 5 60 ip netns exec A env -u SUDO_USER HOME="$HOME_A" iperf3 -c "$B_IP" -u -b 6M -l 1200 -t 20 --connect-timeout 5000 >/dev/null 2>&1 &
  ip_pid=$!
  sleep 2
  read -r s_loss s_min s_avg s_max s_mdev <<<"$(ping_stats -c 80 -i 0.2 "$B_IP")"
  wait "$ip_pid" 2>/dev/null || true

  echo "  [$label r$round] TCP throughput, 15 s"
  local tcp; tcp=$(iperf_json -t 15)

  [ -f "$IPERF_PID" ] && kill "$(cat "$IPERF_PID")" 2>/dev/null

  python3 - "$label" "$round" "$p_loss" "$p_min" "$p_avg" "$p_max" "$p_mdev" "$m_loss" \
            "$l_loss" "$l_min" "$l_avg" "$l_max" "$l_mdev" "$s_loss" "$s_min" "$s_avg" "$s_max" "$s_mdev" >>"$RESULTS" \
            3<<<"$u20" 4<<<"$u40" 5<<<"$tcp" <<'EOF'
import json, os, sys
a = sys.argv[1:]
def f(x):
    try: return float(x)
    except Exception: return None
def load(fd):
    try: return json.load(os.fdopen(fd))
    except Exception: return {}
def udp(j):
    s = j.get('end', {}).get('sum', {})
    loss = (s.get('lost_percent') or 0)
    # iperf3 reports the sender's rate; scale by delivered fraction.
    return {"mbps": (s.get('bits_per_second') or 0) / 1e6 * (1 - loss / 100.0),
            "jitter_ms": s.get('jitter_ms'), "loss_pct": s.get('lost_percent')}
tcp = load(5).get('end', {})
rec = {
  "variant": a[0], "round": int(a[1]),
  "idle": {"loss": f(a[2]), "min": f(a[3]), "avg": f(a[4]), "max": f(a[5]), "mdev": f(a[6])},
  "mtu_loss": f(a[7]),
  "udp20": udp(load(3)), "udp40": udp(load(4)),
  "loaded": {"loss": f(a[8]), "min": f(a[9]), "avg": f(a[10]), "max": f(a[11]), "mdev": f(a[12])},
  "sustained": {"loss": f(a[13]), "min": f(a[14]), "avg": f(a[15]), "max": f(a[16]), "mdev": f(a[17])},
  "tcp_mbps": (tcp.get('sum_received', {}).get('bits_per_second') or 0) / 1e6,
  "tcp_retrans": tcp.get('sum_sent', {}).get('retransmits'),
}
print(json.dumps(rec))
EOF
}

echo "== uplink: $UPLINK | relay: $RELAY_IP | rounds: $ROUNDS =="
echo "== baseline TCP connect RTT to relay port 8443 (this laptop -> server) =="
python3 - "$RELAY_IP" <<'EOF'
import socket, statistics, sys, time
ts = []
for _ in range(15):
    t = time.perf_counter()
    try:
        s = socket.create_connection((sys.argv[1], 8443), timeout=3); s.close()
        ts.append((time.perf_counter() - t) * 1000)
    except Exception:
        pass
    time.sleep(0.2)
if ts:
    print("  n=%d  min %.1f  median %.1f  max %.1f ms  (expect relay path RTT ~ 2x this)" % (len(ts), min(ts), statistics.median(ts), max(ts)))
else:
    print("  could not connect to %s:8443 (security group / relay down?)" % sys.argv[1])
EOF

echo "== relay TLS certificate check =="
RELAY_HOST=${RELAY_HOST:?set RELAY_HOST to your relay domain}
if ! timeout 15 openssl s_client -connect "$RELAY_IP:8443" -servername "$RELAY_HOST" </dev/null 2>/dev/null \
     | openssl x509 -noout -enddate -checkend 0; then
  die "relay certificate at $RELAY_IP:8443 is expired or unreachable - clients cannot connect to the relay. Renew it on the server first."
fi

setup_net

for r in $(seq 1 "$ROUNDS"); do
  for variant in old new; do
    bin=$OLD_BIN; [ "$variant" = new ] && bin=$NEW_BIN
    echo "== round $r: $variant client ($bin) =="
    CUR_LABEL="$variant-r$r"
    start_clients "$bin" "$variant-r$r"
    if wait_for_relay; then
      echo "  both clients on ${RELAY_KIND:-relay}: A=$A_IP B=$B_IP"
      sleep 5
      run_tests "$variant" "$r"
    else
      echo "  FAILED to reach relay-only steady state. Logs: $WORK/logs/$variant-r$r.{A,B}.log"
      echo "  A snapshot: $(snapshot "$HOME_A" | jq -c '{overlay_ip,control_ok,relay_connected,peers}' 2>/dev/null)"
    fi
    stop_clients
  done
done

echo
echo "== SUMMARY (mean over rounds; lower is better except Mbit/s) =="
python3 - "$RESULTS" <<'EOF'
import json, statistics as st, sys
rows = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
if not rows:
    print("no results recorded"); sys.exit(1)
def vals(v, path):
    out = []
    for r in rows:
        if r["variant"] != v: continue
        x = r
        for k in path: x = x.get(k) if isinstance(x, dict) else None
        if x is not None: out.append(x)
    return out
metrics = [
 ("idle ping avg (ms)",        ["idle","avg"]),
 ("idle ping max (ms)",        ["idle","max"]),
 ("idle jitter mdev (ms)",     ["idle","mdev"]),
 ("idle ping loss (%)",        ["idle","loss"]),
 ("1392 B ping loss (%)",      ["mtu_loss"]),
 ("6M-LOAD ping avg (ms)",     ["sustained","avg"]),
 ("6M-LOAD ping max (ms)",     ["sustained","max"]),
 ("6M-LOAD ping loss (%)",     ["sustained","loss"]),
 ("30M-LOAD ping avg (ms)",    ["loaded","avg"]),
 ("30M-LOAD ping max (ms)",    ["loaded","max"]),
 ("30M-LOAD ping loss (%)",    ["loaded","loss"]),
 ("UDP 20M achieved (Mbit/s)", ["udp20","mbps"]),
 ("UDP 20M jitter (ms)",       ["udp20","jitter_ms"]),
 ("UDP 20M loss (%)",          ["udp20","loss_pct"]),
 ("UDP 40M achieved (Mbit/s)", ["udp40","mbps"]),
 ("UDP 40M jitter (ms)",       ["udp40","jitter_ms"]),
 ("UDP 40M loss (%)",          ["udp40","loss_pct"]),
 ("TCP (Mbit/s)",              ["tcp_mbps"]),
 ("TCP retransmits",           ["tcp_retrans"]),
]
print("%-28s %12s %12s %10s   n(old/new)" % ("metric", "OLD", "NEW", "change"))
for name, path in metrics:
    o, n = vals("old", path), vals("new", path)
    if not o or not n:
        print("%-28s %12s %12s" % (name, "-" if not o else "%.2f" % st.mean(o), "-" if not n else "%.2f" % st.mean(n)))
        continue
    mo, mn = st.mean(o), st.mean(n)
    ch = ("%+.0f%%" % ((mn - mo) / mo * 100)) if mo else "n/a"
    print("%-28s %12.2f %12.2f %10s   %d/%d" % (name, mo, mn, ch, len(o), len(n)))
print("\nraw per-round results: %s" % sys.argv[1])
EOF
