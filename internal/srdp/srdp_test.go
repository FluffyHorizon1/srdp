package srdp

import (
	"crypto/tls"
	"io"
	"net"
	"path/filepath"
	"testing"
	"time"
)

type env struct {
	d1, d2 string
	addr   string
	srv    *Server
	ln     net.Listener
}

func p(d, f string) string { return filepath.Join(d, f) }

func setup(t *testing.T, allowCN string) *env {
	t.Helper()
	e := &env{d1: t.TempDir(), d2: t.TempDir()}
	for _, d := range []string{e.d1, e.d2} {
		if _, err := InitCerts(InitOptions{OutDir: d, ServerSANs: []string{"127.0.0.1", "srdp.test"}, ClientName: "tester"}); err != nil {
			t.Fatal(err)
		}
	}
	// echo backend
	bl, _ := net.Listen("tcp", "127.0.0.1:0")
	t.Cleanup(func() { bl.Close() })
	go func() {
		for {
			c, err := bl.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	scfg, err := ServerTLS(p(e.d1, "ca.crt"), p(e.d1, "server.crt"), p(e.d1, "server.key"))
	if err != nil {
		t.Fatal(err)
	}
	e.srv = &Server{TLS: scfg, Target: bl.Addr().String(), AllowCN: []string{allowCN}}
	e.ln, _ = net.Listen("tcp", "127.0.0.1:0")
	t.Cleanup(func() { e.ln.Close() })
	go e.srv.Serve(e.ln)
	e.addr = e.ln.Addr().String()
	return e
}

func (e *env) client(t *testing.T, d string) *tls.Config {
	c, err := ClientTLS(p(e.d1, "ca.crt"), p(d, "client.crt"), p(d, "client.key"), "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestHandshakeAndTunnel(t *testing.T) {
	e := setup(t, "tester")
	c, a, err := Dial(e.addr, e.client(t, e.d1), ServiceRDPNative, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if a.Caps&CapTunnelRDP == 0 {
		t.Fatal("missing capability")
	}
	if c.ConnectionState().Version != tls.VersionTLS13 {
		t.Fatal("not TLS 1.3")
	}
	c.Write([]byte("hello-rdp"))
	b := make([]byte, 9)
	if _, err := io.ReadFull(c, b); err != nil || string(b) != "hello-rdp" {
		t.Fatalf("tunnel echo failed: %v %q", err, b)
	}
}

func TestRejectsNoClientCert(t *testing.T) {
	e := setup(t, "tester")
	cfg := e.client(t, e.d1)
	cfg.Certificates = nil
	c, err := tls.Dial("tcp", e.addr, cfg)
	if err == nil {
		defer c.Close()
		c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Read(make([]byte, 1)); err == nil {
			t.Fatal("client without certificate was accepted")
		}
	}
}

func TestRejectsRogueCAClient(t *testing.T) {
	e := setup(t, "tester")
	if c, _, err := Dial(e.addr, e.client(t, e.d2), ServiceRDPNative, 2*time.Second); err == nil {
		c.Close()
		t.Fatal("client from another CA accepted")
	}
}

func TestRejectsNotAllowlisted(t *testing.T) {
	e := setup(t, "someone-else")
	_, _, err := Dial(e.addr, e.client(t, e.d1), ServiceRDPNative, 2*time.Second)
	pe, ok := err.(*ProtoError)
	if !ok || pe.Code != ErrNotAllowed {
		t.Fatalf("want ERR %d, got %v", ErrNotAllowed, err)
	}
}

func TestRejectsUnknownService(t *testing.T) {
	e := setup(t, "tester")
	_, _, err := Dial(e.addr, e.client(t, e.d1), "vnc", 2*time.Second)
	if pe, ok := err.(*ProtoError); !ok || pe.Code != ErrBadService {
		t.Fatalf("want bad service, got %v", err)
	}
}

func TestRejectsBadMagicAndFingerprint(t *testing.T) {
	e := setup(t, "tester")
	cfg := e.client(t, e.d1)
	// bad magic
	c, err := tls.Dial("tcp", e.addr, cfg)
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
	if _, err := ReadReply(c, [32]byte{}); err == nil {
		t.Fatal("expected error for garbage")
	} else if pe, ok := err.(*ProtoError); !ok || pe.Code != ErrBadMagic {
		t.Fatalf("want bad magic, got %v", err)
	}
	c.Close()
	// wrong fingerprint
	c, _ = tls.Dial("tcp", e.addr, cfg)
	h := Hello{Nonce: NewNonce(), Service: ServiceRDPNative, Identity: "tester"}
	WriteHello(c, h)
	if _, err := ReadReply(c, h.Nonce); err == nil {
		t.Fatal("wrong fingerprint accepted")
	} else if pe, ok := err.(*ProtoError); !ok || pe.Code != ErrFingerprint {
		t.Fatalf("want fingerprint error, got %v", err)
	}
	c.Close()
}

func TestClientRefusesRogueServerAndTLS12(t *testing.T) {
	e := setup(t, "tester")
	// rogue server signed by other CA
	rs, _ := ServerTLS(p(e.d2, "ca.crt"), p(e.d2, "server.crt"), p(e.d2, "server.key"))
	rln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer rln.Close()
	go (&Server{TLS: rs, Target: "127.0.0.1:1", AllowCN: []string{"tester"}}).Serve(rln)
	if c, _, err := Dial(rln.Addr().String(), e.client(t, e.d1), ServiceRDPNative, 2*time.Second); err == nil {
		c.Close()
		t.Fatal("client trusted rogue server")
	}
	old := e.client(t, e.d1)
	old.MinVersion, old.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
	if c, err := tls.Dial("tcp", e.addr, old); err == nil {
		c.Close()
		t.Fatal("TLS 1.2 accepted")
	}
}
