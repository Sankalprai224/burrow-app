// burrow-bw measures how much bandwidth a path (usually the Burrow tunnel) can
// carry cleanly, and recommends a streaming bitrate.
//
//	peer A (receiver):  burrow-bw serve
//	peer B (sender):    burrow-bw probe -server 100.64.0.X:5202
//
// Run it over the tunnel IPs to measure the tunnel, or over public IPs to
// measure the raw path. Probe traffic is real load: run it when nobody is
// streaming. Whole run takes about 30 seconds.
package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strings"
	"time"

	"burrow/internal/bwest"
	"burrow/internal/netbind"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "serve":
		serve(os.Args[2:])
	case "probe":
		probe(os.Args[2:])
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: burrow-bw serve [-listen :5202]\n       burrow-bw probe -server host:5202 [-max 50] [-step 2s] [-size 1200]")
	os.Exit(2)
}

func serve(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	listen := fs.String("listen", ":5202", "UDP listen address")
	fs.Parse(args)
	pc, err := net.ListenPacket("udp", *listen)
	if err != nil {
		fmt.Fprintln(os.Stderr, "listen:", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	fmt.Println("burrow-bw server listening on", pc.LocalAddr(), "(Ctrl+C to stop)")
	if err := bwest.Serve(ctx, pc); err != nil {
		fmt.Fprintln(os.Stderr, "serve:", err)
		os.Exit(1)
	}
}

func probe(args []string) {
	fs := flag.NewFlagSet("probe", flag.ExitOnError)
	server := fs.String("server", "", "host:port of `burrow-bw serve` (required)")
	maxMbit := fs.Float64("max", 50, "highest rate to try, Mbit/s")
	step := fs.Duration("step", 2*time.Second, "time spent at each rate")
	size := fs.Int("size", 1200, "UDP payload bytes; keep below tunnel MTU minus 28")
	safety := fs.Float64("safety", 0.7, "recommended bitrate = capacity x this")
	maxDelay := fs.Duration("maxdelay", 40*time.Millisecond, "a rate fails when p95 queue delay grows beyond this")
	frac := fs.Float64("frac", 0.9, "bond test: load each link at this fraction of its solo capacity")
	via := fs.String("via", "", "bond test: two links, comma separated (Linux: interface names, e.g. usb0,wlan0; Windows: local IPs)")
	fs.Parse(args)
	if *server == "" {
		usage()
	}
	addr, err := net.ResolveUDPAddr("udp", *server)
	if err != nil {
		fmt.Fprintln(os.Stderr, "bad -server:", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if *via != "" && !strings.Contains(*via, ",") {
		pc, err := netbind.ListenOn(strings.TrimSpace(*via))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		defer pc.Close()
		runSolo(ctx, pc, addr, bwest.Config{StepDur: *step, PktSize: *size, Safety: *safety, MaxInflation: *maxDelay}, *maxMbit)
		return
	}
	if *via != "" {
		bond(ctx, addr, strings.Split(*via, ","), *frac, bwest.Config{StepDur: *step, PktSize: *size, Safety: *safety, MaxInflation: *maxDelay}, *maxMbit)
		return
	}
	pc, err := net.ListenPacket("udp", ":0")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer pc.Close()

	cfg := bwest.Defaults(bwest.Config{StepDur: *step, PktSize: *size, Safety: *safety, MaxInflation: *maxDelay}, *maxMbit)
	fmt.Printf("probing %s, up to %.0f Mbit/s, %v per step\n\n", addr, *maxMbit, *step)
	fmt.Printf("%9s %10s %7s %12s  %s\n", "offered", "delivered", "loss", "queue delay", "")
	res, err := bwest.Probe(ctx, pc, addr, cfg, func(s bwest.StepResult) {
		verdict := "ok"
		if !s.OK {
			verdict = "STOP: " + s.Why
		}
		fmt.Printf("%6.1f Mb %7.2f Mb %6.1f%% %9d ms  %s\n",
			s.OfferedMbit, s.DeliveredMbit, s.Loss*100, s.InflationP95.Milliseconds(), verdict)
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "\nprobe failed:", err)
		os.Exit(1)
	}

	fmt.Println()
	if res.AtLeast {
		fmt.Printf("Path carried every rate tried: capacity is AT LEAST %.1f Mbit/s (raise -max to find the limit).\n", res.CapacityMbit)
	} else {
		fmt.Printf("Usable capacity: about %.1f Mbit/s\n", res.CapacityMbit)
	}
	rec := res.RecommendedMbit
	fmt.Printf("Recommended stream bitrate: %.1f Mbit/s (%.0f%% of capacity, leaves room for bursts and FEC)\n", rec, *safety*100)
	fmt.Printf("\nSunshine: set in sunshine.conf   max_bitrate = %d\n", int(rec*1000))
	fmt.Printf("Moonlight: choose a bitrate of about %.0f Mbps in the client settings.\n", rec)
	fmt.Println("(Sunshine fixes the bitrate when a session starts, so restart the stream after changing it.)")
}

// bond measures each link alone, then both at once, to show whether their
// capacities add up (i.e. whether bonding them would help).
func bond(ctx context.Context, server net.Addr, links []string, frac float64, base bwest.Config, maxMbit float64) {
	if len(links) != 2 {
		fmt.Fprintln(os.Stderr, "-via needs exactly two links, e.g. -via usb0,wlan0")
		os.Exit(2)
	}
	conns := make([]net.PacketConn, 2)
	caps := make([]float64, 2)
	atLeast := make([]bool, 2)
	for i, l := range links {
		pc, err := netbind.ListenOn(strings.TrimSpace(l))
		if err != nil {
			fmt.Fprintf(os.Stderr, "link %q: %v\n", l, err)
			os.Exit(1)
		}
		defer pc.Close()
		conns[i] = pc
		fmt.Printf("== link %d alone (%s)\n", i+1, l)
		cfg := bwest.Defaults(base, maxMbit)
		res, err := bwest.Probe(ctx, pc, server, cfg, func(s bwest.StepResult) {
			v := "ok"
			if !s.OK {
				v = "STOP: " + s.Why
			}
			fmt.Printf("  %6.1f -> %6.2f Mb  loss %4.1f%%  delay +%3d ms  %s\n", s.OfferedMbit, s.DeliveredMbit, s.Loss*100, s.InflationP95.Milliseconds(), v)
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, "probe failed:", err)
			os.Exit(1)
		}
		caps[i], atLeast[i] = res.CapacityMbit, res.AtLeast
		fmt.Printf("  capacity %s%.1f Mbit/s\n\n", map[bool]string{true: "at least ", false: "about "}[res.AtLeast], res.CapacityMbit)
	}

	fmt.Printf("== both links at once (each at %.0f%% of its own capacity, 3 steps long)\n", frac*100)
	cfg := bwest.Defaults(base, maxMbit)
	dur := 3 * cfg.StepDur
	type out struct {
		r   bwest.StepResult
		err error
	}
	ch := make(chan out, 2)
	for i := range conns {
		go func(i int) {
			r, err := bwest.Fixed(ctx, conns[i], server, cfg, caps[i]*frac, dur)
			ch <- out{r, err}
		}(i)
	}
	var sumOff, sumDel float64
	slow := false
	for i := 0; i < 2; i++ {
		o := <-ch
		if o.err != nil {
			fmt.Fprintln(os.Stderr, "combined run failed:", o.err)
			os.Exit(1)
		}
		fmt.Printf("  link offered %5.1f -> delivered %5.2f Mb  loss %4.1f%%  delay +%3d ms\n",
			o.r.OfferedMbit, o.r.DeliveredMbit, o.r.Loss*100, o.r.InflationP95.Milliseconds())
		if o.r.InflationP95 > 150*time.Millisecond {
			slow = true
		}
		sumOff += o.r.OfferedMbit
		sumDel += o.r.DeliveredMbit
	}
	single := caps[0]
	if caps[1] > single {
		single = caps[1]
	}
	fmt.Printf("\nBest single link: %.1f Mbit/s.  Both together carried: %.1f of %.1f offered.\n", single, sumDel, sumOff)
	switch {
	case sumDel >= 0.85*sumOff && sumDel > 1.4*single:
		fmt.Printf("VERDICT: the links ADD UP (+%.0f%% over the best one). Bonding is worth building.\n", (sumDel/single-1)*100)
	case sumDel > 1.15*single:
		fmt.Printf("VERDICT: partial gain (+%.0f%% over the best link). They share some bottleneck; bonding helps a little.\n", (sumDel/single-1)*100)
	default:
		fmt.Println("VERDICT: no real gain. The links share a bottleneck (same tower or same adapter); bonding for speed would not help.")
	}
	if slow {
		fmt.Println("WARNING: a link had 150+ ms of queue delay. It adds throughput but would hurt real-time traffic like game streaming.")
	}
	if atLeast[0] || atLeast[1] {
		fmt.Println("(A link passed every rate tried; raise -max for a truer capacity.)")
	}
}

func runSolo(ctx context.Context, pc net.PacketConn, server net.Addr, base bwest.Config, maxMbit float64) {
	cfg := bwest.Defaults(base, maxMbit)
	res, err := bwest.Probe(ctx, pc, server, cfg, func(s bwest.StepResult) {
		v := "ok"
		if !s.OK {
			v = "STOP: " + s.Why
		}
		fmt.Printf("  %6.1f -> %6.2f Mb  loss %4.1f%%  delay p50 +%3d ms p95 +%3d ms  %s\n", s.OfferedMbit, s.DeliveredMbit, s.Loss*100, s.InflationP50.Milliseconds(), s.InflationP95.Milliseconds(), v)
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "probe failed:", err)
		os.Exit(1)
	}
	fmt.Printf("capacity about %.1f Mbit/s\n", res.CapacityMbit)
}
