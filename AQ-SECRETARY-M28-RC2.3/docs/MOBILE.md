# AQ-PET Mobile (module M): PWA and the Android/iOS compatibility assessment

`ui/mobile/` is an installable **Progressive Web App** served by the Secretary itself at `/mobile`, which redirects to `/ui/mobile/index.html`. It has:
- no framework, no build step and no third-party scripts
- CSP `default-src 'self'`
- **no AI model**: all intelligence stays on the PC, and the phone only displays and confirms

## Features

| Feature | Notes |
|---|---|
| Pairing | One-time code from the desktop. The device key is imported as a non-extractable WebCrypto HMAC key, and every request is signed. See `REMOTE-ACCESS.md`. |
| Alerts | Test completion, security/errors, file deliveries, human-intervention requests and approvals. Each alert is acknowledged with a receipt. Delivery is at least once: an un-receipted alert is offered again after 60 s. |
| Dashboards | Status (missions, jobs, unknown outcomes, open challenges, approvals, E-STOP), missions, agents |
| Approvals | Approve/reject for remote-decidable approvals, with a second confirmation step. Everything else shows "Desktop decision required". |
| Mission control | Pause/resume (resume needs confirmation), challenge re-check |
| Emergency stop | Big STOP button, with confirmation |
| Sounds | Per priority (normal/high/critical): off, soft, default, chime or alarm. Generated with WebAudio, so no audio files are shipped. Includes a test button. |
| Sleep mode | Time window plus minimum priority, saved per device on the Secretary (`settings.update`). The gateway holds non-critical alerts during the window. **Critical alerts always break through.** |
| History | Local IndexedDB history with a "clear local history" button |
| Replaceable character | Built-in characters, any uploaded image (stored locally as a data URL), or the Secretary's PET theme (default) |
| Offline | The service worker caches the shell. Alerts queue on the server until the phone receives them. |

## Push notifications: what works without an external provider

- **Works now (local only):** while the PWA is open or in the recent-apps list, it polls the Secretary (signed) and shows system notifications through the service worker (`Notification` permission). This covers "I am using the phone, alert me".
- **PLANNED — Web Push** (wake-up while the app is fully closed). This needs:
  - VAPID keys
  - the browser vendor's push service: FCM for Chrome/Android, APNs/Web Push for Safari/iOS, Mozilla autopush
  - an RFC 8291 payload encryption implementation

  Those push services are **external providers**, which RC2 may not use. The gateway already has a transport interface, so a `webpush` transport can be added once the owner authorizes it.

## Compatibility assessment

| Topic | Android (Chrome 120+) | iOS / iPadOS (Safari 16.4+) |
|---|---|---|
| Install to home screen | Yes: install prompt (HTTPS + manifest + SW, all present) | Yes: Share → "Add to Home Screen" (no automatic prompt) |
| Service worker / offline shell | Yes | Yes |
| Local notifications while the app is open | Yes, after permission | **Only for home-screen installed apps** (iOS 16.4+), after a permission prompt triggered by a tap |
| Web Push when closed | Possible with FCM via Web Push (PLANNED) | Possible on 16.4+ for installed apps via Apple Web Push (PLANNED) |
| Background polling | Paused by Doze or when the tab is frozen; resumes when opened | Suspended in the background; resumes when opened |
| Sounds | WebAudio after the first tap | WebAudio after the first tap; silent switch respected |
| WebCrypto HMAC (signing) | Yes (secure context) | Yes (secure context) |
| Trusting a local CA (mkcert) | Settings → Security → Encryption & credentials → Install a certificate → CA. Chrome trusts user CAs. | Install the profile, then Settings → General → About → Certificate Trust Settings → enable full trust |
| Storage persistence | Persistent once installed | Home-screen apps are exempt from Safari's 7-day storage eviction. Opening the app in a plain Safari tab is **not** exempt. |
| Native app needed? | No | No. A native wrapper (Capacitor) is an option later only if APNs push without a PWA is required. |

**Verdict:** the PWA approach meets the RC2 requirements on both platforms. The one functional gap is *push while the app is closed*, which is PLANNED and needs owner authorization for a push provider. Everything else works with a local HTTPS Secretary on the same Wi-Fi or a private VPN.

## Status

- **TESTED-REAL in headless Chromium with mobile emulation** (`tests/ui/ui-smoke.js`, 390×844, touch):
  - pairing and signed calls
  - service worker controls the page
  - all 5 tabs render
  - status and alerts load
  - E-STOP from the phone reaches the desktop
  - zero console or HTTP errors
- **Physical Android and iOS devices: PENDING.** Not executed. Real notifications and sounds have not been observed on a phone.
