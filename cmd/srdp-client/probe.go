package main

import (
	"crypto/tls"
	"fmt"
	"io"
	"time"

	"github.com/FluffyHorizon1/srdp/internal/srdp"
)

// probe performs the SRDP handshake, then an RDP X.224 Connection Request
// through the tunnel and checks for a TPKT-framed answer.
func probe(server string, cfg *tls.Config) error {
	c, _, err := srdp.Dial(server, cfg, srdp.ServiceRDPNative, 8*time.Second)
	if err != nil {
		return fmt.Errorf("connect to %s: %w", server, err)
	}
	defer c.Close()
	if c.ConnectionState().Version != tls.VersionTLS13 {
		return fmt.Errorf("TLS 1.3 not negotiated")
	}
	req := []byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0, 0, 0, 0, 0, 0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00}
	c.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err := c.Write(req); err != nil {
		return fmt.Errorf("RDP probe write: %w", err)
	}
	resp := make([]byte, 4)
	if _, err := io.ReadFull(c, resp); err != nil {
		return fmt.Errorf("no RDP answer through tunnel: %w", err)
	}
	if resp[0] != 0x03 || resp[1] != 0x00 {
		return fmt.Errorf("unexpected reply (not RDP/TPKT)")
	}
	return nil
}
