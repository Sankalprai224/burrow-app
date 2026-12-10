// direct_probe tests DIRECT UDP between two real hosts (no relay): a laptop behind
// NAT and a VM with a public IP. Each side runs a userspace WireGuard device on
// an in-process netstack TUN (no root) using the real HybridBind. The VM side
// echoes UDP datagrams; the laptop side measures round-trip time, loss and which
// datagram sizes survive the path.
//
//	VM:     direct_probe -role b -seed-a S1 -seed-b S2 -dur 120s
//	laptop: direct_probe -role a -seed-a S1 -seed-b S2 -vm 203.0.113.10:51820 -sizes 200,1000,1252
//
// The seeds only derive throwaway keys for this one test run.
package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	newvpn "burrow/internal/vpn"
)

func keyFromSeed(seed string) wgtypes.Key {
	h := sha256.Sum256([]byte("direct-probe:" + seed))
	h[0] &= 248
	h[31] = (h[31] & 127) | 64
	k, _ := wgtypes.NewKey(h[:])
	return k
}

type node struct {
	dev  *device.Device
	tnet *netstack.Net
	bind *newvpn.HybridBind
	priv wgtypes.Key
}

func newNode(priv wgtypes.Key, ip netip.Addr, listen, mtu int) (*node, error) {
	pub := priv.PublicKey()
	b, err := newvpn.NewHybridBind(listen, "", hex.EncodeToString(pub[:])) // no relay at all
	if err != nil {
		return nil, err
	}
	tun, tnet, err := netstack.CreateNetTUN([]netip.Addr{ip}, nil, mtu)
	if err != nil {
		return nil, err
	}
	dev := device.NewDevice(tun, b, device.NewLogger(device.LogLevelError, "wg "))
	if err := dev.Up(); err != nil {
		return nil, err
	}
	return &node{dev, tnet, b, priv}, nil
}

func (n *node) addPeer(peer wgtypes.Key, allowed netip.Addr, endpoint string) error {
	cfg := fmt.Sprintf("private_key=%s\npublic_key=%s\nallowed_ip=%s/32\npersistent_keepalive_interval=15\n",
		hex.EncodeToString(n.priv[:]), hex.EncodeToString(peer[:]), allowed)
	if endpoint != "" {
		cfg += "endpoint=" + endpoint + "\n"
	}
	return n.dev.IpcSet(cfg)
}

func pct(d []time.Duration, p float64) float64 {
	if len(d) == 0 {
		return 0
	}
	return float64(d[int(float64(len(d)-1)*p)].Microseconds()) / 1000
}

func main() {
	role := flag.String("role", "a", "a (laptop, initiates) | b (VM, echoes)")
	seedA := flag.String("seed-a", "", "shared test seed for node A")
	seedB := flag.String("seed-b", "", "shared test seed for node B")
	vm := flag.String("vm", "", "role a: VM host:port, e.g. 203.0.113.10:51820")
	port := flag.Int("port", 51820, "role b: UDP listen port")
	mtu := flag.Int("mtu", 1280, "tunnel MTU")
	sizes := flag.String("sizes", "200,1000,1252", "role a: UDP payload sizes to test")
	rate := flag.Float64("rate", 2, "role a: Mbit/s per size")
	dur := flag.Duration("dur", 120*time.Second, "role b: how long to serve; role a: per-size duration")
	flag.Parse()
	if *seedA == "" || *seedB == "" {
		fmt.Println("need -seed-a and -seed-b")
		os.Exit(2)
	}
	privA, privB := keyFromSeed(*seedA), keyFromSeed(*seedB)
	ipA, ipB := netip.MustParseAddr("100.64.251.1"), netip.MustParseAddr("100.64.251.2")

	if *role == "b" {
		n, err := newNode(privB, ipB, *port, *mtu)
		if err != nil {
			fmt.Println("b:", err)
			os.Exit(1)
		}
		if err := n.addPeer(privA.PublicKey(), ipA, ""); err != nil {
			fmt.Println("b peer:", err)
			os.Exit(1)
		}
		lis, err := n.tnet.ListenUDP(&net.UDPAddr{IP: net.IP(ipB.AsSlice()), Port: 9000})
		if err != nil {
			fmt.Println("b listen:", err)
			os.Exit(1)
		}
		fmt.Printf("b: serving echo on overlay %s:9000, wireguard udp :%d, for %s\n", ipB, *port, *dur)
		var echoed int
		go func() {
			buf := make([]byte, 4096)
			for {
				k, from, err := lis.ReadFrom(buf)
				if err != nil {
					return
				}
				lis.WriteTo(buf[:k], from)
				echoed++
			}
		}()
		time.Sleep(*dur)
		fmt.Printf("b: echoed %d datagrams\n", echoed)
		return
	}

	// role a
	n, err := newNode(privA, ipA, 0, *mtu)
	if err != nil {
		fmt.Println("a:", err)
		os.Exit(1)
	}
	defer n.bind.Shutdown()
	if err := n.addPeer(privB.PublicKey(), ipB, *vm); err != nil {
		fmt.Println("a peer:", err)
		os.Exit(1)
	}
	conn, err := n.tnet.DialUDP(nil, &net.UDPAddr{IP: net.IP(ipB.AsSlice()), Port: 9000})
	if err != nil {
		fmt.Println("a dial:", err)
		os.Exit(1)
	}
	var mu sync.Mutex
	type rx struct {
		size int
		rtt  time.Duration
	}
	var got []rx
	go func() {
		buf := make([]byte, 4096)
		for {
			k, err := conn.Read(buf)
			if err != nil {
				return
			}
			if k < 16 {
				continue
			}
			ts := int64(binary.BigEndian.Uint64(buf[0:8]))
			mu.Lock()
			got = append(got, rx{k, time.Since(time.Unix(0, ts))})
			mu.Unlock()
		}
	}()

	// establish the handshake (and the NAT hole) before measuring
	warm := make([]byte, 64)
	up := false
	for i := 0; i < 20 && !up; i++ {
		binary.BigEndian.PutUint64(warm[0:8], uint64(time.Now().UnixNano()))
		conn.Write(warm)
		time.Sleep(500 * time.Millisecond)
		mu.Lock()
		up = len(got) > 0
		mu.Unlock()
	}
	if !up {
		fmt.Println("RESULT: no echo from the VM after 10 s - UDP to", *vm, "is blocked (security group / ufw) or the VM side is not running")
		os.Exit(1)
	}
	fmt.Println("direct UDP path is up (WireGuard handshake completed over direct UDP, no relay)")

	for _, ss := range strings.Split(*sizes, ",") {
		size, _ := strconv.Atoi(strings.TrimSpace(ss))
		if size < 16 {
			continue
		}
		mu.Lock()
		got = nil
		mu.Unlock()
		pkt := make([]byte, size)
		iv := time.Duration(float64(size*8) / (*rate * 1e6) * 1e9)
		var sent int
		nx := time.Now()
		end := nx.Add(*dur)
		for time.Now().Before(end) {
			binary.BigEndian.PutUint64(pkt[0:8], uint64(time.Now().UnixNano()))
			if _, err := conn.Write(pkt); err == nil {
				sent++
			}
			nx = nx.Add(iv)
			if d := time.Until(nx); d > 0 {
				time.Sleep(d)
			}
		}
		time.Sleep(2 * time.Second)
		mu.Lock()
		var d []time.Duration
		for _, r := range got {
			if r.size == size {
				d = append(d, r.rtt)
			}
		}
		mu.Unlock()
		sort.Slice(d, func(i, j int) bool { return d[i] < d[j] })
		loss := 0.0
		if sent > 0 {
			loss = 100 * (1 - float64(len(d))/float64(sent))
		}
		fmt.Printf("RESULT direct-udp size=%4dB (IP pkt %4dB, wire %4dB) sent=%d echoed=%d loss=%.1f%% RTT p50=%.0f p95=%.0f p99=%.0f max=%.0f ms\n",
			size, size+28, size+28+60, sent, len(d), loss, pct(d, .5), pct(d, .95), pct(d, .99), pct(d, 1))
	}
}
