# Secure remote control (module N) and the phone app

Remote access is **off by default**. While it is off, every `/api/remote/*` path answers 404 and the server listens on `127.0.0.1` only.

## Threat model in one paragraph

The phone is a *remote control with narrow scopes*, not a remote desktop.
- **It cannot:**
  - type into the PC or move the mouse (no such code exists)
  - start external transfers, change permissions, export memory, release quarantine, enable external notifications or invoke providers (`remote_denied_actions`)
  - pair or revoke devices
  - clear an emergency stop
- **It can:**
  - see status
  - receive notifications
  - pause/resume missions (resume needs confirmation)
  - decide approvals that are marked remote-decidable (with confirmation)
  - trigger an E-STOP
  - optionally view a browser screenshot

## How requests are protected

| Layer | Mechanism |
|---|---|
| Pairing | Generated on the desktop only (operator token). One-time code `XXXX-XXXX-XX`: 300 s lifetime, 5 attempts, then burned. Per-IP throttle: 20 failures / 15 min → 429. |
| Device identity | A 256-bit per-device key, given to the phone once at pairing. The phone imports it as a **non-extractable** WebCrypto HMAC key, stores only that CryptoKey in IndexedDB and drops the raw bytes. The server does **not** store device keys. It derives each one as HMAC-SHA256(master key, device id) from `state/remote/master.key` (32 random bytes, created exclusively with mode 0600). Rotating the master key invalidates every paired device at once. |
| Request authentication | `X-AQ-Device`, `X-AQ-Ts`, `X-AQ-Nonce`, `X-AQ-Session`, `X-AQ-Sig` = HMAC-SHA256 over `METHOD\npath\nts\nnonce\nsession\nsha256(body)` |
| Replay | Nonces are stored until expiry; clock skew limit ±120 s |
| Sessions | 1 h; devices 30 d. Revocation is immediate and purges the device's notification queue. |
| Brute force | 10 failures → device locked for 900 s, even with the right key |
| Sensitive actions | Two-step: the server returns `confirm_required` and a `confirm_id` valid for 90 s, which the phone must send back |
| Transport | **TLS is mandatory for any non-loopback bind.** The server refuses to start otherwise (`server.allow_plain_http_non_loopback` exists only for TLS-terminating reverse proxies such as the sandbox preview). |
| Audit | Every pairing, session, call, rejection and revocation is written to the hash-chained audit log |

## Enabling it (home Wi-Fi or VPN; recommended setup)

1. **Do not expose the port to the internet.** Do not use port forwarding. For access away from home, use a private VPN such as WireGuard or Tailscale, so the phone reaches the PC's private VPN address.
2. Create a certificate the phone trusts, for example with `mkcert` (installs a local CA that you then install on the phone):
   ```bash
   mkcert -install && mkcert 192.168.1.20 my-pc.local
   ```
3. In `secretary.json`:
   ```json
   "server": {"host": "192.168.1.20", "port": 8728, "allowed_hosts": ["192.168.1.20:8728", "my-pc.local:8728"]},
   "tls": {"cert_file": "certs/192.168.1.20+1.pem", "key_file": "certs/192.168.1.20+1-key.pem"},
   "remote": {"enabled": true, "default_scopes": ["view", "notifications", "estop"]}
   ```
   Windows Firewall will ask whether to allow Python. Allow **Private networks only**.
4. Desktop UI → **Remote & Mobile** → choose scopes → **Create pairing code**.
5. On the phone open `https://192.168.1.20:8728/mobile`. It redirects to `/ui/mobile/index.html`. Enter the code, then use "Add to Home Screen" or "Install app".
6. Revoke a phone at any time: Desktop UI → Remote & Mobile → **Revoke**. Sessions die immediately.

## Status

- Tested over loopback HTTP and over real TLS (`test_tls_server`).
- Tested end to end in headless Chromium, including WebCrypto signing (`tests/ui/ui-smoke.js`).
- **Physical phones and VPN/LAN setups: PENDING** until the owner runs them.
