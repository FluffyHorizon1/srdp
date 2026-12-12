# SRDP/1.0 — Secure Remote Desktop Protocol

Status: v1.0 (stable wire format). Default TCP port: **3390**.

## 1. Layering
```
TCP  ->  TLS 1.3 (mutual auth, pinned CA)  ->  SRDP/1.0 control handshake  ->  tunnelled service stream
```
SRDP v1.0 tunnels a native RDP endpoint (service `rdp-native`, server side `127.0.0.1:3389`, client side a local
listener, default `127.0.0.1:13389`, to which `mstsc.exe` is auto-launched).

## 2. Transport security (mandatory)
* TLS **1.3 only** (`MinVersion = 1.3`). No renegotiation, no downgrade; TLS 1.2 and older are refused.
* **Mutual TLS**: the server requires and verifies a client certificate; the client verifies the server certificate.
* **Pinned trust**: both sides trust *only* a deployment-specific private CA (ECDSA P-256) — never the system store.
* Server certificate must carry the connect address as an IP/DNS SAN; client certificates use EKU clientAuth.
* Any peer that fails TLS never reaches the SRDP layer or the backend.

## 3. Control handshake (immediately after TLS)
All multi-byte integers are big-endian. Both messages must complete within 10 s.

**Client hello**
| Field | Size | Meaning |
|---|---|---|
| magic | 9 | ASCII `SRDP/1.0\n` (major.minor; a different major is rejected) |
| nonce | 32 | random, fresh per session |
| service_len, service | 1 + n | e.g. `rdp-native` (1..255 bytes) |
| identity_len, identity | 1 + n | client certificate Subject CN |
| fingerprint | 32 | SHA-256 of the client certificate (DER) |

**Server checks** (in order): magic/version, service known, identity+fingerprint equal the *actual* TLS client
certificate (binds the hello to the TLS identity), identity CN or fingerprint is on the server allowlist, backend reachable.

**Server reply**
* Success: ASCII `SRDP/1.0 OK\n` (12 B) | session_id (16 B random) | capabilities (u32) | SHA-256(nonce) (32 B, proves the reply is for this hello).
  Capability bit 0 = rdp-native tunnel.
* Failure: ASCII `SRDP/1.0 ERR NN\n` then close. Codes: 01 bad magic/version, 02 unknown service, 03 not allowed,
  04 identity/fingerprint mismatch, 05 backend unavailable, 06 malformed hello.

After `OK` the connection becomes a transparent full-duplex byte stream to the backend (RDP, protected by TLS 1.3 and,
inside it, Windows NLA).

## 4. Threat model
Defends against: unauthenticated network peers (rejected in TLS), stolen/foreign certificates (wrong CA), identity
spoofing within the hello (fingerprint binding), downgrade (TLS 1.3 only), port scanners (no banner before mutual auth),
and exposure of port 3389 (the backend only listens on loopback).
Does **not** defend against: compromise of a client private key (revoke by changing the allowlist / re-issuing the CA),
a compromised endpoint, or denial of service by connection flooding (firewall the port to known client addresses).
There is no CRL/OCSP in 1.0; rotate certificates (default validity 2 years) and use the allowlist as the revocation lever.

## 5. VPN / kill-switch compatibility
SRDP is plain TCP to a single host:port, so it needs no change to a full-tunnel VPN, WireGuard `AllowedIPs` or kill
switch: reach the server by whatever address your VPN already routes. Do not weaken your VPN to use SRDP.

## 6. Roadmap
* Native frame codec (video/input/clipboard channels) as additional services negotiated via capability flags.
* Linux/macOS server backends and clients, Wayland/X11 capture.
* Certificate revocation list support, short-lived client certificates, optional hardware-key client auth.
