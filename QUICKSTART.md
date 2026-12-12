# SRDP quick start (Windows amd64)

Files: `srdp-server.exe`, `srdp-client.exe`, LICENSE, README.md, PROTOCOL.md.

## 1. Make your certificates (once)
```
srdp-server.exe --init-certs --out certs --server-san <server IP or DNS name> --client-name <client name>
```
Produces `ca.crt ca.key server.crt server.key client.crt client.key`. Keep `ca.key` somewhere safe and offline.

## 2. Server (the PC you want to control)
Enable Remote Desktop in Windows. Put `srdp-server.exe`, `ca.crt`, `server.crt`, `server.key` in a folder, then:
```
srdp-server.exe --allow-cn <client name>
```
Allow inbound TCP 3390 from your client only (Windows Firewall). Optional `config.json`:
```json
{ "listen": "0.0.0.0:3390", "target": "127.0.0.1:3389", "allow_cn": ["<client name>"] }
```
Run it at logon with a Scheduled Task if you want it always on. Logs go to `srdp-server.log`.

## 3. Client
Put `srdp-client.exe`, `ca.crt`, `client.crt`, `client.key` in a folder, then:
```
srdp-client.exe --server <server host>:3390 --test
srdp-client.exe --server <server host>:3390
```
Optional `config.json`: `{ "server": "<server host>:3390", "server_name": "<name in server cert>" }`.

Verify downloads with `SHA256SUMS.txt`.
