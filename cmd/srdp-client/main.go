// srdp-client connects to an srdp-server over SRDP/1.0 and exposes a local port for mstsc.
package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/FluffyHorizon1/srdp/internal/srdp"
)

var version = "1.0.0"

func main() {
	dir := exeDir()
	cfgPath := flag.String("config", "", "JSON config file (default: config.json next to the executable, if present)")
	initCerts := flag.Bool("init-certs", false, "generate a private CA + server + client certificates and exit")
	out := flag.String("out", "certs", "with --init-certs: output directory")
	sans := flag.String("server-san", "", "with --init-certs: comma-separated IPs/DNS names the server is reached by")
	clientName := flag.String("client-name", "srdp-client", "with --init-certs: client identity (certificate CN)")
	server := flag.String("server", "", "SRDP server host:port (required unless set in config)")
	sname := flag.String("server-name", "", "name/IP expected in the server certificate (default: host of --server)")
	local := flag.String("local", "", "local listener for the RDP client (default 127.0.0.1:13389)")
	ca := flag.String("ca", "", "CA certificate (default ca.crt next to the executable)")
	cert := flag.String("cert", "", "client certificate (default client.crt)")
	key := flag.String("key", "", "client private key (default client.key)")
	test := flag.Bool("test", false, "run the SRDP handshake + RDP probe, print PASS/FAIL, exit")
	launch := flag.Bool("launch", true, "start the local listener and launch mstsc.exe (Windows)")
	ver := flag.Bool("version", false, "print version")
	flag.Parse()
	if *ver {
		fmt.Println("srdp-client", version, "(SRDP/1.0)")
		return
	}
	if *initCerts {
		files, err := srdp.InitCerts(srdp.InitOptions{OutDir: *out, ServerSANs: strings.Split(*sans, ","), ClientName: *clientName})
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
		fmt.Println("Generated (keep *.key files private; never share ca.key):")
		for _, f := range files {
			fmt.Println("  ", f)
		}
		return
	}
	set := map[string]bool{}
	flag.Visit(func(f *flag.Flag) { set[f.Name] = true })
	var c srdp.Config
	cp := *cfgPath
	if cp == "" {
		if _, err := os.Stat(filepath.Join(dir, "config.json")); err == nil {
			cp = filepath.Join(dir, "config.json")
		}
	}
	if cp != "" {
		l, err := srdp.LoadConfig(cp)
		if err != nil {
			fatal("config: %v", err)
		}
		c = *l
	}
	pick := func(name, fv, cv, def string) string {
		if set[name] {
			return fv
		}
		if cv != "" {
			return cv
		}
		return def
	}
	S := pick("server", *server, c.Server, "")
	if S == "" {
		fatal("--server host:port is required (or \"server\" in config.json)")
	}
	host, _, err := net.SplitHostPort(S)
	if err != nil {
		fatal("bad --server: %v", err)
	}
	N := pick("server-name", *sname, c.ServerName, host)
	LO := pick("local", *local, c.Local, "127.0.0.1:13389")
	cfg, err := srdp.ClientTLS(pick("ca", *ca, c.CA, filepath.Join(dir, "ca.crt")),
		pick("cert", *cert, c.Cert, filepath.Join(dir, "client.crt")),
		pick("key", *key, c.Key, filepath.Join(dir, "client.key")), N)
	if err != nil {
		fatal("tls config: %v", err)
	}
	if *test {
		if err := probe(S, cfg); err != nil {
			fmt.Println("FAIL:", err)
			os.Exit(1)
		}
		fmt.Println("PASS: SRDP/1.0 handshake OK over TLS 1.3 mTLS and the remote RDP endpoint answered through the tunnel")
		return
	}
	if err := probe(S, cfg); err != nil {
		fatal("pre-check failed: %v", err)
	}
	ln, err := net.Listen("tcp", LO)
	if err != nil {
		fatal("listen %s: %v", LO, err)
	}
	log.Printf("srdp-client %s: %s -> %s (SRDP/1.0)", version, LO, S)
	go func() {
		for {
			cc, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				up, _, err := srdp.Dial(S, cfg, srdp.ServiceRDPNative, 8*time.Second)
				if err != nil {
					log.Printf("connect: %v", err)
					cc.Close()
					return
				}
				srdp.Pipe(cc, up)
			}()
		}
	}()
	if *launch && runtime.GOOS == "windows" {
		cmd := exec.Command("mstsc.exe", "/v:"+LO)
		if err := cmd.Start(); err != nil {
			fatal("mstsc: %v", err)
		}
		cmd.Wait()
		return
	}
	fmt.Printf("Point your RDP client at %s. Ctrl+C to stop.\n", LO)
	select {}
}

func fatal(f string, a ...any) {
	fmt.Fprintf(os.Stderr, f+"\n", a...)
	os.Exit(1)
}

func exeDir() string {
	p, err := os.Executable()
	if err != nil {
		return "."
	}
	return filepath.Dir(p)
}
