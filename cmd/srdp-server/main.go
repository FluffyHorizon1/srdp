// srdp-server accepts SRDP/1.0 sessions (TLS 1.3 mutual TLS) and tunnels them to a local RDP endpoint.
package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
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
	sans := flag.String("server-san", "", "with --init-certs: comma-separated IPs/DNS names clients will connect to")
	clientName := flag.String("client-name", "srdp-client", "with --init-certs: client identity (certificate CN)")
	listen := flag.String("listen", "", "listen address (default 0.0.0.0:3390)")
	target := flag.String("target", "", "backend RDP address (default 127.0.0.1:3389)")
	ca := flag.String("ca", "", "CA certificate (default ca.crt next to the executable)")
	cert := flag.String("cert", "", "server certificate (default server.crt)")
	key := flag.String("key", "", "server private key (default server.key)")
	allowCN := flag.String("allow-cn", "", "comma-separated client certificate CNs allowed to connect")
	allowFP := flag.String("allow-fp", "", "comma-separated client certificate SHA-256 fingerprints (hex) allowed to connect")
	logp := flag.String("log", "", "log file (default srdp-server.log next to the executable)")
	ver := flag.Bool("version", false, "print version")
	flag.Parse()
	if *ver {
		fmt.Println("srdp-server", version, "(SRDP/1.0)")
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
		fmt.Printf("Server needs: ca.crt server.crt server.key. Client needs: ca.crt client.crt client.key.\nStart the server with --allow-cn %s\n", *clientName)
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
		loaded, err := srdp.LoadConfig(cp)
		if err != nil {
			log.Fatalf("config: %v", err)
		}
		c = *loaded
	}
	pick := func(name, flagv, cfgv, def string) string {
		if set[name] {
			return flagv
		}
		if cfgv != "" {
			return cfgv
		}
		return def
	}
	L := pick("listen", *listen, c.Listen, "0.0.0.0:3390")
	T := pick("target", *target, c.Target, "127.0.0.1:3389")
	CA := pick("ca", *ca, c.CA, filepath.Join(dir, "ca.crt"))
	CE := pick("cert", *cert, c.Cert, filepath.Join(dir, "server.crt"))
	KE := pick("key", *key, c.Key, filepath.Join(dir, "server.key"))
	LG := pick("log", *logp, c.Log, filepath.Join(dir, "srdp-server.log"))
	cns := splitList(pick("allow-cn", *allowCN, strings.Join(c.AllowCN, ","), ""))
	fps := splitList(pick("allow-fp", *allowFP, strings.Join(c.AllowFP, ","), ""))
	if len(cns) == 0 && len(fps) == 0 {
		log.Fatal("no client allowlist: set --allow-cn and/or --allow-fp (or allow_cn / allow_fp in config)")
	}
	logger := log.New(os.Stderr, "", log.LstdFlags)
	if f, err := os.OpenFile(LG, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		logger.SetOutput(io.MultiWriter(os.Stderr, f))
	}
	tcfg, err := srdp.ServerTLS(CA, CE, KE)
	if err != nil {
		logger.Fatalf("tls config: %v", err)
	}
	var ln net.Listener
	for {
		ln, err = net.Listen("tcp", L)
		if err == nil {
			break
		}
		logger.Printf("listen %s failed: %v (retry in 5s)", L, err)
		time.Sleep(5 * time.Second)
	}
	logger.Printf("srdp-server %s listening on %s -> %s (SRDP/1.0, TLS1.3 mTLS)", version, L, T)
	s := &srdp.Server{TLS: tcfg, Target: T, AllowCN: cns, AllowFP: fps, Logger: logger}
	logger.Fatal(s.Serve(ln))
}

func splitList(s string) (out []string) {
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return
}

func exeDir() string {
	p, err := os.Executable()
	if err != nil {
		return "."
	}
	return filepath.Dir(p)
}
