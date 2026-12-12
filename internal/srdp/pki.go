package srdp

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// InitOptions controls certificate generation (--init-certs).
type InitOptions struct {
	OutDir     string   // output directory
	ServerSANs []string // IPs and/or DNS names the client will connect to
	ClientName string   // client certificate CN (this is the identity the server allows)
}

func serial() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	return n
}

func savePEM(path, typ string, der []byte, mode os.FileMode) error {
	return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), mode)
}

// InitCerts creates a private ECDSA P-256 CA plus one server and one client
// certificate. Key material is never printed. Returns the files written.
func InitCerts(o InitOptions) ([]string, error) {
	if len(o.ServerSANs) == 0 {
		return nil, errors.New("at least one --server-san (IP or DNS name) is required")
	}
	if o.ClientName == "" {
		o.ClientName = "srdp-client"
	}
	if err := os.MkdirAll(o.OutDir, 0o700); err != nil {
		return nil, err
	}
	now := time.Now().Add(-time.Hour)
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caT := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: "SRDP Root CA"},
		NotBefore: now, NotAfter: now.AddDate(5, 0, 0), IsCA: true, BasicConstraintsValid: true,
		MaxPathLen: 0, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caT, caT, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	caCert, _ := x509.ParseCertificate(caDER)
	var files []string
	write := func(name, typ string, der []byte, mode os.FileMode) error {
		p := filepath.Join(o.OutDir, name)
		files = append(files, p)
		return savePEM(p, typ, der, mode)
	}
	kb, _ := x509.MarshalECPrivateKey(caKey)
	if err := write("ca.crt", "CERTIFICATE", caDER, 0o644); err != nil {
		return nil, err
	}
	if err := write("ca.key", "EC PRIVATE KEY", kb, 0o600); err != nil {
		return nil, err
	}
	issue := func(name, cn string, eku x509.ExtKeyUsage, dns []string, ips []net.IP) error {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		t := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: cn},
			NotBefore: now, NotAfter: now.AddDate(2, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{eku}, DNSNames: dns, IPAddresses: ips}
		der, err := x509.CreateCertificate(rand.Reader, t, caCert, &k.PublicKey, caKey)
		if err != nil {
			return err
		}
		b, _ := x509.MarshalECPrivateKey(k)
		if err := write(name+".crt", "CERTIFICATE", der, 0o644); err != nil {
			return err
		}
		return write(name+".key", "EC PRIVATE KEY", b, 0o600)
	}
	var dns []string
	var ips []net.IP
	for _, s := range o.ServerSANs {
		s = strings.TrimSpace(s)
		if ip := net.ParseIP(s); ip != nil {
			ips = append(ips, ip)
		} else if s != "" {
			dns = append(dns, s)
		}
	}
	if err := issue("server", "srdp-server", x509.ExtKeyUsageServerAuth, dns, ips); err != nil {
		return nil, err
	}
	if err := issue("client", o.ClientName, x509.ExtKeyUsageClientAuth, nil, nil); err != nil {
		return nil, err
	}
	return files, nil
}

// Fingerprint returns the SHA-256 of a certificate's DER encoding.
func Fingerprint(c *x509.Certificate) [32]byte { return sha256.Sum256(c.Raw) }

// FingerprintHex returns lower-case hex of Fingerprint.
func FingerprintHex(c *x509.Certificate) string { f := Fingerprint(c); return hex.EncodeToString(f[:]) }

// LoadCAPool loads a PEM CA bundle.
func LoadCAPool(path string) (*x509.CertPool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("no CA certificate in %s", path)
	}
	return p, nil
}

// ServerTLS is a TLS 1.3-only config that requires a client cert from the pinned CA.
func ServerTLS(ca, cert, key string) (*tls.Config, error) {
	pool, err := LoadCAPool(ca)
	if err != nil {
		return nil, err
	}
	kp, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return nil, err
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{kp},
		ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert}, nil
}

// ClientTLS is a TLS 1.3-only config that trusts only the pinned CA.
func ClientTLS(ca, cert, key, serverName string) (*tls.Config, error) {
	pool, err := LoadCAPool(ca)
	if err != nil {
		return nil, err
	}
	kp, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return nil, err
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool,
		Certificates: []tls.Certificate{kp}, ServerName: serverName}, nil
}
