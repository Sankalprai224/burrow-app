package udprelay

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"burrow/internal/bwest"
)

func TestProbeOffByDefaultIgnored(t *testing.T) {
	_, addr := startServer(t)
	c, _ := net.ListenPacket("udp", "127.0.0.1:0")
	defer c.Close()
	if _, err := bwest.Ping(context.Background(), c, addr, 300*time.Millisecond); err == nil {
		t.Fatal("probe answered although EnableProbe was not called")
	}
}

func TestProbeAndRelayTrafficCoexist(t *testing.T) {
	s, err := NewServer("127.0.0.1:0", testKey)
	if err != nil {
		t.Fatal(err)
	}
	s.EnableProbe()
	go s.Serve()
	t.Cleanup(s.Close)
	addr := s.Addr()

	a, b := newCli(t, addr, 1), newCli(t, addr, 2)
	for _, c := range []*cli{a, b} {
		if r := c.register(); len(r) != 9 || r[0] != TypeOK {
			t.Fatalf("registration failed: %x", r)
		}
	}
	// Ping works on the relay port.
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	defer pc.Close()
	if rtt, err := bwest.Ping(context.Background(), pc, addr, time.Second); err != nil || rtt <= 0 {
		t.Fatalf("ping: %v %v", rtt, err)
	}
	// A full short probe also works while two clients exchange data.
	done := make(chan error, 1)
	go func() {
		_, err := bwest.Fixed(context.Background(), pc, addr, bwest.Config{StepDur: 300 * time.Millisecond}, 4, 300*time.Millisecond)
		done <- err
	}()
	idB, idA := ID(b.key), ID(a.key)
	for i := 0; i < 20; i++ {
		a.c.Write(append(append([]byte{TypeData}, idB[:]...), []byte("hello-b")...))
		got := b.read(time.Second)
		want := append(append([]byte{TypeData}, idA[:]...), []byte("hello-b")...)
		if !bytes.Equal(got, want) {
			t.Fatalf("relay traffic broken during probe: %x", got)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := <-done; err != nil {
		t.Fatalf("probe over relay port: %v", err)
	}
}

// A flood of probe packets must not stop the relay forwarding.
func TestProbeFloodDoesNotBlockRelay(t *testing.T) {
	s, _ := NewServer("127.0.0.1:0", testKey)
	s.EnableProbe()
	go s.Serve()
	t.Cleanup(s.Close)
	addr := s.Addr()
	a, b := newCli(t, addr, 1), newCli(t, addr, 2)
	a.register()
	b.register()

	fl, _ := net.DialUDP("udp", nil, addr)
	defer fl.Close()
	stop := make(chan struct{})
	go func() {
		p := make([]byte, 1200)
		p[0], p[1], p[2] = 0x53, 0x42, 1
		for {
			select {
			case <-stop:
				return
			default:
				fl.Write(p)
				fl.Write([]byte{0x53, 0x42, 2, 0})
			}
		}
	}()
	defer close(stop)
	idB := ID(b.key)
	a.c.Write(append(append([]byte{TypeData}, idB[:]...), []byte("x")...))
	if got := b.read(2 * time.Second); got == nil {
		t.Fatal("relay stalled under probe flood")
	}
}
