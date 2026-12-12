// Package srdp implements the SRDP/1.0 control handshake that runs inside a
// TLS 1.3 mutual-TLS connection. See PROTOCOL.md.
package srdp

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
)

const (
	// Magic opens every client hello.
	Magic = "SRDP/1.0\n"
	// ReplyOK / ReplyErr are the fixed 12-byte reply prefixes.
	ReplyOK  = "SRDP/1.0 OK\n"
	ReplyErr = "SRDP/1.0 ERR"
	// ServiceRDPNative tunnels a local RDP endpoint.
	ServiceRDPNative = "rdp-native"
	// CapTunnelRDP is the server capability bit for the rdp-native service.
	CapTunnelRDP uint32 = 1 << 0

	maxField = 255
)

// Error codes carried in "SRDP/1.0 ERR NN".
const (
	ErrBadMagic    = 1 // bad magic or unsupported version
	ErrBadService  = 2 // unknown service
	ErrNotAllowed  = 3 // identity not on server allowlist
	ErrFingerprint = 4 // hello fingerprint != TLS client certificate
	ErrBackend     = 5 // backend (RDP) unavailable
	ErrMalformed   = 6 // malformed or oversized hello
)

// ProtoError is a handshake failure with a wire error code.
type ProtoError struct {
	Code int
	Msg  string
}

func (e *ProtoError) Error() string { return fmt.Sprintf("SRDP error %02d: %s", e.Code, e.Msg) }

// Hello is the client's first message after the TLS handshake.
type Hello struct {
	Nonce       [32]byte
	Service     string
	Identity    string   // client certificate CN
	Fingerprint [32]byte // SHA-256 of the client certificate (DER)
}

// Accept is the server's successful reply.
type Accept struct {
	SessionID [16]byte
	Caps      uint32
	NonceHash [32]byte // SHA-256(client nonce)
}

// NewNonce returns a fresh random nonce.
func NewNonce() (n [32]byte) { rand.Read(n[:]); return }

// WriteHello serialises h.
func WriteHello(w io.Writer, h Hello) error {
	if len(h.Service) == 0 || len(h.Service) > maxField || len(h.Identity) == 0 || len(h.Identity) > maxField {
		return errors.New("srdp: bad hello field length")
	}
	b := []byte(Magic)
	b = append(b, h.Nonce[:]...)
	b = append(b, byte(len(h.Service)))
	b = append(b, h.Service...)
	b = append(b, byte(len(h.Identity)))
	b = append(b, h.Identity...)
	b = append(b, h.Fingerprint[:]...)
	_, err := w.Write(b)
	return err
}

// ReadHello parses a client hello. Failures are *ProtoError.
func ReadHello(r io.Reader) (h Hello, err error) {
	bad := func(c int, m string) (Hello, error) { return Hello{}, &ProtoError{c, m} }
	magic := make([]byte, len(Magic))
	if _, e := io.ReadFull(r, magic); e != nil {
		return bad(ErrMalformed, "short hello")
	}
	if string(magic) != Magic {
		return bad(ErrBadMagic, "bad magic or unsupported version")
	}
	if _, e := io.ReadFull(r, h.Nonce[:]); e != nil {
		return bad(ErrMalformed, "short nonce")
	}
	field := func() (string, bool) {
		l := make([]byte, 1)
		if _, e := io.ReadFull(r, l); e != nil || l[0] == 0 {
			return "", false
		}
		v := make([]byte, l[0])
		if _, e := io.ReadFull(r, v); e != nil {
			return "", false
		}
		return string(v), true
	}
	var ok bool
	if h.Service, ok = field(); !ok {
		return bad(ErrMalformed, "bad service field")
	}
	if h.Identity, ok = field(); !ok {
		return bad(ErrMalformed, "bad identity field")
	}
	if _, e := io.ReadFull(r, h.Fingerprint[:]); e != nil {
		return bad(ErrMalformed, "short fingerprint")
	}
	return h, nil
}

// WriteOK sends a success reply for nonce.
func WriteOK(w io.Writer, nonce [32]byte, caps uint32) (sid [16]byte, err error) {
	rand.Read(sid[:])
	nh := sha256.Sum256(nonce[:])
	b := []byte(ReplyOK)
	b = append(b, sid[:]...)
	b = append(b, byte(caps>>24), byte(caps>>16), byte(caps>>8), byte(caps))
	b = append(b, nh[:]...)
	_, err = w.Write(b)
	return
}

// WriteErr sends "SRDP/1.0 ERR NN\n".
func WriteErr(w io.Writer, code int) error {
	_, err := fmt.Fprintf(w, "%s %02d\n", ReplyErr, code)
	return err
}

// ReadReply parses the server reply and checks the nonce echo against nonce.
func ReadReply(r io.Reader, nonce [32]byte) (a Accept, err error) {
	p := make([]byte, len(ReplyOK))
	if _, e := io.ReadFull(r, p); e != nil {
		return a, fmt.Errorf("srdp: no reply: %w", e)
	}
	switch {
	case string(p) == ReplyOK:
		rest := make([]byte, 16+4+32)
		if _, e := io.ReadFull(r, rest); e != nil {
			return a, fmt.Errorf("srdp: short OK reply: %w", e)
		}
		copy(a.SessionID[:], rest[:16])
		a.Caps = uint32(rest[16])<<24 | uint32(rest[17])<<16 | uint32(rest[18])<<8 | uint32(rest[19])
		copy(a.NonceHash[:], rest[20:])
		want := sha256.Sum256(nonce[:])
		if subtle.ConstantTimeCompare(want[:], a.NonceHash[:]) != 1 {
			return a, errors.New("srdp: nonce confirmation mismatch")
		}
		return a, nil
	case string(p) == ReplyErr:
		tail := make([]byte, 4) // " NN\n"
		code := 0
		if _, e := io.ReadFull(r, tail); e == nil && tail[1] >= '0' && tail[1] <= '9' && tail[2] >= '0' && tail[2] <= '9' {
			code = int(tail[1]-'0')*10 + int(tail[2]-'0')
		}
		return a, &ProtoError{Code: code, Msg: "server rejected the session"}
	}
	return a, errors.New("srdp: unrecognised reply")
}
