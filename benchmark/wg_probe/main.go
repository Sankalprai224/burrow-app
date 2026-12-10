// wg_probe: like transport_probe but through the REAL WireGuard stack. Two
// wireguard-go devices on in-process (gVisor netstack) TUNs, each with the
// selected HybridBind, talk through the real relay. No root, no namespaces.
// Measures one-way delay of UDP datagrams A -> B (shared clock), including
// WireGuard handshakes/keepalives/rekeys.
//
//	go run ./benchmark/wg_probe -impl old|new -rate 30 -dur 10s -rate2 6 -dur2 15s
package main

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	oldvpn "burrow/benchmark/transport_probe/oldvpn"
	newvpn "burrow/internal/vpn"
)

type bindIface interface {
	conn.Bind
	Shutdown()
}

func mkBind(impl, relay, pubHex string) (bindIface, error) {
	if impl == "old" {
		return oldvpn.NewHybridBind(0, relay, pubHex)
	}
	return newvpn.NewHybridBind(0, relay, pubHex)
}

type side struct {
	dev  *device.Device
	tnet *netstack.Net
	bind bindIface
	priv wgtypes.Key
	ip   netip.Addr
}

func newSide(impl, relay string, ip netip.Addr) (*side, error) {
	priv, _ := wgtypes.GeneratePrivateKey()
	pub := priv.PublicKey()
	b, err := mkBind(impl, relay, hex.EncodeToString(pub[:]))
	if err != nil {
		return nil, err
	}
	tun, tnet, err := netstack.CreateNetTUN([]netip.Addr{ip}, nil, 1420)
	if err != nil {
		return nil, err
	}
	dev := device.NewDevice(tun, b, device.NewLogger(device.LogLevelError, "wg "))
	if err := dev.Up(); err != nil {
		return nil, err
	}
	return &side{dev: dev, tnet: tnet, bind: b, priv: priv, ip: ip}, nil
}

func (s *side) peer(other *side) error {
	pk := other.priv.PublicKey()
	cfg := fmt.Sprintf("private_key=%s\npublic_key=%s\nallowed_ip=%s/32\nendpoint=%s\npersistent_keepalive_interval=15\n",
		hex.EncodeToString(s.priv[:]), hex.EncodeToString(pk[:]), other.ip, hex.EncodeToString(pk[:]))
	return s.dev.IpcSet(cfg)
}

func pct(d []time.Duration, p float64) time.Duration {
	if len(d) == 0 {
		return 0
	}
	return d[int(float64(len(d)-1)*p)]
}

type sample struct {
	seq   uint64
	recv  time.Time
	delay time.Duration
}

func main() {
	impl := flag.String("impl", "new", "old|new")
	rate := flag.Float64("rate", 6, "Mbit/s")
	size := flag.Int("size", 1200, "payload bytes")
	dur := flag.Duration("dur", 15*time.Second, "phase 1 duration")
	rate2 := flag.Float64("rate2", 0, "phase 2 Mbit/s (0 = none)")
	dur2 := flag.Duration("dur2", 15*time.Second, "phase 2 duration")
	flag.Parse()

	h, _ := os.UserHomeDir()
	raw, err := os.ReadFile(filepath.Join(h, ".burrow", "config.json"))
	if err != nil {
		fmt.Println("cannot read ~/.burrow/config.json")
		os.Exit(1)
	}
	var cfg struct {
		Relay string `json:"relay_url"`
	}
	json.Unmarshal(raw, &cfg)
	_ = rand.Reader

	ipA, ipB := netip.MustParseAddr("100.64.250.1"), netip.MustParseAddr("100.64.250.2")
	A, err := newSide(*impl, cfg.Relay, ipA)
	if err != nil {
		fmt.Println("A:", err)
		os.Exit(1)
	}
	B, err := newSide(*impl, cfg.Relay, ipB)
	if err != nil {
		fmt.Println("B:", err)
		os.Exit(1)
	}
	defer A.bind.Shutdown()
	defer B.bind.Shutdown()
	time.Sleep(1500 * time.Millisecond)
	if nb, ok := A.bind.(*newvpn.HybridBind); ok {
		nb.AddRelayPeer(B.priv.PublicKey())
		B.bind.(*newvpn.HybridBind).AddRelayPeer(A.priv.PublicKey())
	}
	if err := A.peer(B); err != nil {
		fmt.Println("peer A:", err)
		os.Exit(1)
	}
	if err := B.peer(A); err != nil {
		fmt.Println("peer B:", err)
		os.Exit(1)
	}

	lis, err := B.tnet.ListenUDP(&net.UDPAddr{IP: net.IP(ipB.AsSlice()), Port: 9000})
	if err != nil {
		fmt.Println("listen:", err)
		os.Exit(1)
	}
	snd, err := A.tnet.DialUDP(nil, &net.UDPAddr{IP: net.IP(ipB.AsSlice()), Port: 9000})
	if err != nil {
		fmt.Println("dial:", err)
		os.Exit(1)
	}

	var mu sync.Mutex
	var got []sample
	go func() {
		buf := make([]byte, 4096)
		for {
			n, _, err := lis.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 16 {
				continue
			}
			now := time.Now()
			ts := int64(binary.BigEndian.Uint64(buf[0:8]))
			seq := binary.BigEndian.Uint64(buf[8:16])
			if seq == ^uint64(0) {
				continue // warm-up marker
			}
			mu.Lock()
			got = append(got, sample{seq, now, now.Sub(time.Unix(0, ts))})
			mu.Unlock()
		}
	}()

	// warm-up: wait for the WireGuard handshake to complete over the relay
	warm := make([]byte, 64)
	binary.BigEndian.PutUint64(warm[8:16], ^uint64(0))
	t0 := time.Now()
	for time.Since(t0) < 20*time.Second {
		snd.Write(warm)
		time.Sleep(300 * time.Millisecond)
		if len(got) == 0 { // markers are not recorded; approximate by handshake time
		}
		if time.Since(t0) > 3*time.Second {
			break
		}
	}
	time.Sleep(1 * time.Second)

	pkt := make([]byte, *size)
	var sent, boundary uint64
	var p2start time.Time
	phase := func(r float64, d time.Duration) {
		iv := time.Duration(float64(*size*8) / (r * 1e6) * 1e9)
		nx := time.Now()
		en := nx.Add(d)
		for time.Now().Before(en) {
			binary.BigEndian.PutUint64(pkt[0:8], uint64(time.Now().UnixNano()))
			binary.BigEndian.PutUint64(pkt[8:16], sent)
			snd.Write(pkt)
			sent++
			nx = nx.Add(iv)
			if dl := time.Until(nx); dl > 0 {
				time.Sleep(dl)
			}
		}
	}
	phase(*rate, *dur)
	boundary = sent
	p2start = time.Now()
	if *rate2 > 0 {
		phase(*rate2, *dur2)
	}
	time.Sleep(4 * time.Second)

	mu.Lock()
	defer mu.Unlock()
	ms := func(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }
	var all []time.Duration
	for _, s := range got {
		all = append(all, s.delay)
	}
	sort.Slice(all, func(i, j int) bool { return all[i] < all[j] })
	fmt.Printf("RESULT impl=%s sent=%d recv=%d loss=%.1f%% p50=%.0f p95=%.0f max=%.0f ms\n", *impl, sent, len(got),
		100*(1-float64(len(got))/float64(sent)), ms(pct(all, .5)), ms(pct(all, .95)), ms(pct(all, 1)))
	if *rate2 > 0 {
		per := map[int][]time.Duration{}
		for _, s := range got {
			if s.seq < boundary {
				continue
			}
			k := int(s.recv.Add(-s.delay).Sub(p2start) / time.Second)
			per[k] = append(per[k], s.delay)
		}
		perSent := *rate2 * 1e6 / 8 / float64(*size)
		fmt.Printf("  phase2 (%.0fM after %.0fM) by send second: sec recv%%  p50  max\n", *rate2, *rate)
		for k := 0; k < int(*dur2/time.Second); k++ {
			v := per[k]
			sort.Slice(v, func(i, j int) bool { return v[i] < v[j] })
			fmt.Printf("    %3d %5.0f %5.0f %5.0f\n", k, 100*float64(len(v))/perSent, ms(pct(v, .5)), ms(pct(v, 1)))
		}
	}
}
