package bwest

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func udpAddr(i int) net.Addr {
	return &net.UDPAddr{IP: net.IPv4(10, 0, byte(i/250), byte(i%250+1)), Port: 4000 + i}
}

func pktOf(typ, step byte, size int, sendNs int64) []byte {
	p := make([]byte, size)
	binary.BigEndian.PutUint16(p[0:2], magic)
	p[2], p[3] = typ, step
	if size >= hdrLen {
		binary.BigEndian.PutUint64(p[8:16], uint64(sendNs))
	}
	return p
}

type sink struct{ out [][]byte }

func (s *sink) f(b []byte) { s.out = append(s.out, append([]byte(nil), b...)) }

func TestResponderHelloAckIs4BytesAndEchoes(t *testing.T) {
	r := NewResponder()
	var s sink
	r.Handle(pktOf(tHello, 7, 4, 0), udpAddr(1), time.Now(), s.f)
	if len(s.out) != 1 || len(s.out[0]) != 4 || s.out[0][2] != tHelloOK || s.out[0][3] != 7 {
		t.Fatalf("bad ack %v", s.out)
	}
}

func TestResponderNoAmplification(t *testing.T) {
	r := NewResponder()
	now := time.Now()
	a := udpAddr(2)
	var s sink
	// Unknown source: END and DATA get no answer at all.
	r.Handle(pktOf(tEnd, 0, 4, 0), a, now, s.f)
	r.Handle(pktOf(tData, 0, 1200, now.UnixNano()), a, now, s.f)
	r.Handle([]byte{0x53, 0x42}, a, now, s.f)
	r.Handle([]byte("garbage garbage"), a, now, s.f)
	if len(s.out) != 0 {
		t.Fatalf("unexpected replies: %v", s.out)
	}
	for _, req := range [][]byte{pktOf(tHello, 0, 4, 0), pktOf(tEnd, 0, 4, 0)} {
		s.out = nil
		r.Handle(req, a, now, s.f)
		for _, o := range s.out {
			if len(o) > 11*len(req) {
				t.Fatalf("reply %d bytes for %d byte request", len(o), len(req))
			}
		}
	}
}

func TestResponderSessionCapAndExpiry(t *testing.T) {
	r := NewResponder()
	now := time.Now()
	var s sink
	for i := 0; i < MaxSessions+30; i++ {
		r.Handle(pktOf(tHello, 0, 4, 0), udpAddr(i), now, s.f)
	}
	if r.Sessions() != MaxSessions || len(s.out) != MaxSessions {
		t.Fatalf("sessions=%d replies=%d, want %d", r.Sessions(), len(s.out), MaxSessions)
	}
	// An existing client may re-HELLO when full.
	s.out = nil
	r.Handle(pktOf(tHello, 0, 4, 0), udpAddr(0), now.Add(time.Second), s.f)
	if len(s.out) != 1 {
		t.Fatal("existing session could not re-hello")
	}
	// After the idle time everything is swept and new clients fit again.
	s.out = nil
	later := now.Add(SessionIdle + 5*time.Second)
	r.Handle(pktOf(tHello, 0, 4, 0), udpAddr(500), later, s.f)
	if len(s.out) != 1 || r.Sessions() != 1 {
		t.Fatalf("expiry failed: sessions=%d replies=%d", r.Sessions(), len(s.out))
	}
}

func TestResponderPerIPRateLimit(t *testing.T) {
	r := NewResponder()
	now := time.Now()
	var s sink
	for i := 0; i < 100; i++ {
		r.Handle(pktOf(tHello, 0, 4, 0), udpAddr(3), now, s.f)
	}
	if len(s.out) != ctrlPerSec {
		t.Fatalf("answered %d of 100 in one second, want %d", len(s.out), ctrlPerSec)
	}
	// Another IP is unaffected; and the next second is allowed again.
	s.out = nil
	r.Handle(pktOf(tHello, 0, 4, 0), udpAddr(900), now, s.f)
	r.Handle(pktOf(tHello, 0, 4, 0), udpAddr(3), now.Add(1100*time.Millisecond), s.f)
	if len(s.out) != 2 {
		t.Fatalf("got %d replies, want 2", len(s.out))
	}
}

func TestResponderSampleAndStepCaps(t *testing.T) {
	r := NewResponder()
	now := time.Now()
	a := udpAddr(4)
	var s sink
	r.Handle(pktOf(tHello, 0, 4, 0), a, now, s.f)
	d := pktOf(tData, 0, 64, now.UnixNano())
	for i := 0; i < MaxSamplesPerStep+5000; i++ {
		r.Handle(d, a, now, s.f)
	}
	sess := r.sessions[a.String()]
	if got := len(sess.steps[0].owds); got != MaxSamplesPerStep {
		t.Fatalf("kept %d samples, want %d", got, MaxSamplesPerStep)
	}
	// Report still counts every packet.
	r.Handle(pktOf(tEnd, 0, 4, 0), a, now, s.f)
	rep := s.out[len(s.out)-1]
	if n := binary.BigEndian.Uint32(rep[4:8]); n != uint32(MaxSamplesPerStep+5000) {
		t.Fatalf("report n=%d", n)
	}
	// Total samples per session are capped across steps.
	for st := 1; st < MaxStepsPerSess+10; st++ {
		dd := pktOf(tData, byte(st), 64, now.UnixNano())
		for i := 0; i < 20000; i++ {
			r.Handle(dd, a, now, s.f)
		}
	}
	if sess.samples > MaxSamplesSession {
		t.Fatalf("session samples %d > cap", sess.samples)
	}
	if len(sess.steps) > MaxStepsPerSess {
		t.Fatalf("steps %d > cap", len(sess.steps))
	}
}

func TestPingAndServe(t *testing.T) {
	srv, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go Serve(ctx, srv)
	cl, _ := net.ListenPacket("udp", "127.0.0.1:0")
	defer cl.Close()
	for i := 0; i < 5; i++ {
		rtt, err := Ping(ctx, cl, srv.LocalAddr(), time.Second)
		if err != nil || rtt <= 0 || rtt > 500*time.Millisecond {
			t.Fatalf("ping %d: %v %v", i, rtt, err)
		}
		time.Sleep(60 * time.Millisecond)
	}
	// Nothing listening: Ping times out.
	dead, _ := net.ListenPacket("udp", "127.0.0.1:0")
	addr := dead.LocalAddr()
	dead.Close()
	if _, err := Ping(ctx, cl, addr, 150*time.Millisecond); err == nil {
		t.Fatal("expected timeout")
	}
}
