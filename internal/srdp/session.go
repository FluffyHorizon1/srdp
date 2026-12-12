package srdp

import (
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"time"
)

// Server accepts SRDP sessions on a TLS listener and tunnels them to Target.
type Server struct {
	TLS       *tls.Config
	Target    string   // backend, e.g. 127.0.0.1:3389
	AllowCN   []string // allowed client certificate CNs
	AllowFP   []string // allowed client cert SHA-256 fingerprints (hex); optional
	Logger    *log.Logger
	Handshake time.Duration
}

func (s *Server) logf(f string, a ...any) {
	if s.Logger != nil {
		s.Logger.Printf(f, a...)
	}
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if strings.EqualFold(strings.TrimSpace(x), v) {
			return true
		}
	}
	return false
}

// Serve accepts connections from a plain TCP listener, wrapping them in TLS.
func (s *Server) Serve(ln net.Listener) error {
	tl := tls.NewListener(ln, s.TLS)
	for {
		c, err := tl.Accept()
		if err != nil {
			return err
		}
		go s.Handle(c)
	}
}

// Handle runs the TLS handshake, SRDP handshake and the tunnel for one connection.
func (s *Server) Handle(c net.Conn) {
	defer c.Close()
	peer := c.RemoteAddr().String()
	hs := s.Handshake
	if hs == 0 {
		hs = 10 * time.Second
	}
	c.SetDeadline(time.Now().Add(hs))
	tc, ok := c.(*tls.Conn)
	if !ok {
		return
	}
	if err := tc.Handshake(); err != nil {
		s.logf("TLS FAIL peer=%s err=%v", peer, err)
		return
	}
	st := tc.ConnectionState()
	if len(st.PeerCertificates) == 0 {
		return
	}
	leaf := st.PeerCertificates[0]
	cn, fp := leaf.Subject.CommonName, Fingerprint(leaf)
	h, err := ReadHello(tc)
	if err != nil {
		code := ErrMalformed
		if pe, ok := err.(*ProtoError); ok {
			code = pe.Code
		}
		WriteErr(tc, code)
		s.logf("SRDP FAIL peer=%s cn=%s err=%v", peer, cn, err)
		return
	}
	fail := func(code int, why string) {
		WriteErr(tc, code)
		s.logf("SRDP DENY peer=%s cn=%s code=%02d %s", peer, cn, code, why)
	}
	switch {
	case h.Service != ServiceRDPNative:
		fail(ErrBadService, "unknown service")
		return
	case subtle.ConstantTimeCompare(h.Fingerprint[:], fp[:]) != 1 || h.Identity != cn:
		fail(ErrFingerprint, "identity/fingerprint does not match TLS certificate")
		return
	case !contains(s.AllowCN, cn) && !contains(s.AllowFP, hex.EncodeToString(fp[:])):
		fail(ErrNotAllowed, "identity not on allowlist")
		return
	}
	up, err := net.DialTimeout("tcp", s.Target, 5*time.Second)
	if err != nil {
		fail(ErrBackend, "backend unavailable")
		return
	}
	defer up.Close()
	sid, err := WriteOK(tc, h.Nonce, CapTunnelRDP)
	if err != nil {
		return
	}
	c.SetDeadline(time.Time{})
	s.logf("SRDP OK peer=%s cn=%s session=%x", peer, cn, sid[:8])
	Pipe(tc, up.(*net.TCPConn))
	s.logf("SRDP CLOSED session=%x", sid[:8])
}

// Dial opens an mTLS connection to addr and performs the SRDP client handshake.
func Dial(addr string, cfg *tls.Config, service string, timeout time.Duration) (*tls.Conn, Accept, error) {
	d := &net.Dialer{Timeout: timeout}
	c, err := tls.DialWithDialer(d, "tcp", addr, cfg)
	if err != nil {
		return nil, Accept{}, err
	}
	c.SetDeadline(time.Now().Add(timeout))
	me := cfg.Certificates[0].Leaf
	if me == nil {
		// parse leaf
		me, err = parseLeaf(cfg.Certificates[0].Certificate[0])
		if err != nil {
			c.Close()
			return nil, Accept{}, err
		}
	}
	h := Hello{Nonce: NewNonce(), Service: service, Identity: me.Subject.CommonName, Fingerprint: Fingerprint(me)}
	if err := WriteHello(c, h); err != nil {
		c.Close()
		return nil, Accept{}, err
	}
	a, err := ReadReply(c, h.Nonce)
	if err != nil {
		c.Close()
		return nil, Accept{}, err
	}
	c.SetDeadline(time.Time{})
	return c, a, nil
}

// Pipe copies both directions until both sides finish.
func Pipe(a io.ReadWriteCloser, b io.ReadWriteCloser) {
	var wg sync.WaitGroup
	wg.Add(2)
	cp := func(dst, src io.ReadWriteCloser) {
		defer wg.Done()
		io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		} else {
			dst.Close()
		}
	}
	go cp(a, b)
	go cp(b, a)
	wg.Wait()
	a.Close()
	b.Close()
}
