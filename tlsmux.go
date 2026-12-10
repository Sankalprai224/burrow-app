package main

import (
	"crypto/tls"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

// muxListener lets ONE port serve both HTTPS and plain HTTP. The first byte of
// a connection tells them apart: a TLS ClientHello starts with 0x16, an HTTP
// request starts with an ASCII method letter. This keeps old http:// clients
// working while new clients use https:// on the same address.
type muxListener struct {
	net.Listener
	cfg *tls.Config
}

func (l muxListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &muxConn{Conn: c, cfg: l.cfg}, nil // the sniff happens on first Read, not here, so a slow client cannot stall Accept
}

type muxConn struct {
	net.Conn
	cfg  *tls.Config
	once sync.Once
	rw   io.ReadWriter
	err  error
}

type prefixConn struct {
	net.Conn
	pre []byte
}

func (p *prefixConn) Read(b []byte) (int, error) {
	if len(p.pre) > 0 {
		n := copy(b, p.pre)
		p.pre = p.pre[n:]
		return n, nil
	}
	return p.Conn.Read(b)
}

func (c *muxConn) init() {
	_ = c.Conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	first := make([]byte, 1)
	if _, err := io.ReadFull(c.Conn, first); err != nil {
		c.err = err
		return
	}
	pc := &prefixConn{Conn: c.Conn, pre: first}
	if first[0] == 0x16 { // TLS handshake record
		t := tls.Server(pc, c.cfg)
		if err := t.Handshake(); err != nil {
			c.err = err
			return
		}
		c.rw = t
	} else {
		c.rw = pc
	}
	_ = c.Conn.SetReadDeadline(time.Time{})
}

func (c *muxConn) Read(b []byte) (int, error) {
	c.once.Do(c.init)
	if c.err != nil {
		return 0, c.err
	}
	return c.rw.Read(b)
}

func (c *muxConn) Write(b []byte) (int, error) {
	c.once.Do(c.init)
	if c.err != nil {
		return 0, c.err
	}
	return c.rw.Write(b)
}

// certReloader serves cert.pem/key.pem and picks up renewals (certbot replaces
// the files) without a restart.
type certReloader struct {
	certFile, keyFile string
	mu                sync.Mutex
	cert              *tls.Certificate
	loaded            time.Time
	mod               time.Time
}

func (r *certReloader) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cert != nil && time.Since(r.loaded) < time.Minute {
		return r.cert, nil
	}
	st, err := os.Stat(r.certFile)
	if err == nil && r.cert != nil && st.ModTime().Equal(r.mod) {
		r.loaded = time.Now()
		return r.cert, nil
	}
	c, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		if r.cert != nil {
			return r.cert, nil // keep serving the old one rather than failing handshakes
		}
		return nil, err
	}
	r.cert, r.loaded = &c, time.Now()
	if st != nil {
		r.mod = st.ModTime()
	}
	return r.cert, nil
}

func newMuxListener(addr, certFile, keyFile string) (net.Listener, error) {
	rl := &certReloader{certFile: certFile, keyFile: keyFile}
	if _, err := rl.get(nil); err != nil { // fail at startup if the cert is unusable
		return nil, err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	return muxListener{Listener: ln, cfg: &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: rl.get}}, nil
}
