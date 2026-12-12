# SRDP — Secure Remote Desktop Protocol

**⬇️ Download: [srdp-v1.0.0-windows-amd64.zip](https://github.com/FluffyHorizon1/srdp/releases/download/v1.0.0/srdp-v1.0.0-windows-amd64.zip)** · [All releases & SHA256SUMS](https://github.com/FluffyHorizon1/srdp/releases)

**Licence: SCS Non-Commercial Open Source License v1.0** — free to use, study, modify and share for
non-commercial purposes. Nobody may use it commercially or profit from it, **including Secured Cyber Solutions Ltd**.
See [LICENSE](LICENSE).

SRDP wraps Windows Remote Desktop (RDP) in a mandatory **TLS 1.3 + mutual-TLS** tunnel with pinned
ECDSA P-256 certificates and a small framed control handshake (**SRDP/1.0**). Nothing speaks to your RDP
port unless it holds a certificate from *your* private CA **and** is on your allowlist.

```
mstsc -> 127.0.0.1:13389 [srdp-client] ==SRDP/1.0 over TLS 1.3 mTLS==> [srdp-server]:3390 -> 127.0.0.1:3389
```

Because SRDP is an ordinary outbound/inbound TCP connection it works alongside full-tunnel VPNs and kill
switches without changing them. See [PROTOCOL.md](PROTOCOL.md) for the wire format and threat model.

## Quick start
1. Create certificates (once, on any machine; keep `ca.key` private and off the machines you deploy to):
   `srdp-server.exe --init-certs --out certs --server-san 192.0.2.10,rdp.example.net --client-name my-laptop`
2. Server (the PC being controlled): copy `srdp-server.exe`, `ca.crt`, `server.crt`, `server.key` to one folder and run
   `srdp-server.exe --allow-cn my-laptop` (allow TCP 3390 in your firewall; Remote Desktop must be enabled on the PC).
3. Client: copy `srdp-client.exe`, `ca.crt`, `client.crt`, `client.key` to one folder and run
   `srdp-client.exe --server 192.0.2.10:3390` — it verifies the tunnel, then opens `mstsc.exe`. Log in with the PC's Windows account.
   `srdp-client.exe --server 192.0.2.10:3390 --test` prints PASS/FAIL.

Everything can also be set in a `config.json` next to the executable (see QUICKSTART.md); flags override it.

## Build
`go test ./... && GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o srdp-server.exe ./cmd/srdp-server` (same for `srdp-client`).

## Security notes
Windows NLA still authenticates the RDP user on top of SRDP. No keys, certificates or hosts are shipped in this repo.
Report vulnerabilities privately to the maintainer via GitHub security advisories.
