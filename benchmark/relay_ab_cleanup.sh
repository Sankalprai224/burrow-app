#!/usr/bin/env bash
# Undo everything relay_ab.sh sets up (use if it was killed or got stuck).
# Usage: sudo ./benchmark/relay_ab_cleanup.sh
[ "$(id -u)" -eq 0 ] || { echo "run as root: sudo $0"; exit 1; }
pkill -f relay_ab.sh 2>/dev/null
pkill -TERM -f 'burrow-(old|new) up' 2>/dev/null
sleep 2
pkill -KILL -f 'burrow-(old|new) up' 2>/dev/null
[ -f /var/tmp/scale_bench/iperf3.pid ] && kill "$(cat /var/tmp/scale_bench/iperf3.pid)" 2>/dev/null
# delete every copy of each rule (repeated runs may have left duplicates)
while iptables -w -D FORWARD -s 10.200.1.0/24 -d 10.200.2.0/24 -j DROP 2>/dev/null; do :; done
while iptables -w -D FORWARD -s 10.200.2.0/24 -d 10.200.1.0/24 -j DROP 2>/dev/null; do :; done
while iptables -w -D FORWARD -s 10.200.0.0/16 -j ACCEPT 2>/dev/null; do :; done
while iptables -w -D FORWARD -d 10.200.0.0/16 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null; do :; done
UPLINK=$(ip route get 1.1.1.1 | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -1)
while iptables -w -t nat -D POSTROUTING -s 10.200.0.0/16 -o "$UPLINK" -j MASQUERADE 2>/dev/null; do :; done
ip netns del A 2>/dev/null; ip netns del B 2>/dev/null
ip link del vA-h 2>/dev/null; ip link del vB-h 2>/dev/null
rm -rf /etc/netns/A /etc/netns/B
echo "cleaned up"
