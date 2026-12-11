# Signing and compatibility assessment (R3)

This is the honest boundary of the mission. It separates four questions that
must never be merged into one conclusion.

| # | Question | Answer | Evidence |
|---|---|---|---|
| Q1 | Is a *functional* USB network interface for TD-8817 technically possible on Windows? | **Yes, if the firmware implements RNDIS or CDC-ECM.** Structure is not the obstacle: the in-box stack (`usb80236.sys`, `rndismp6.sys` 10.0.19041.4291, both Microsoft-signed) is present and healthy on the owner's machine, and the device declares the canonical RNDIS interface triple `02/02/FF`. | `evidence/src/inbox-evidence.json`, `usb-descriptors.json` |
| Q2 | Can *we* build the package? | **Yes.** `packages/B/td8817rndis.inf` is a 4.2 kB text file that binds the in-box driver to `USB\VID_12A7&PID_3160`. `tools/inf_lint.py` passes it (only the not-yet-built catalog is flagged). The catalog itself must be produced with `Inf2Cat`, which exists only on Windows. | `tools/build_package.py` → `out/BUILD-PLAN.json` |
| Q3 | Can it install under *normal* Windows security? | **No** — and this is the only real blocker. Windows requires the INF's catalog to chain to a trust anchor it accepts. Two ways exist, neither available inside this mission's constraints: WHQL/attestation submission (paid) and an enterprise-managed root. | this file §1 |
| Q4 | Does that make USB networking impossible? | **No.** Path D (`packages/D-user-mode-bridge`) needs no driver installation at all: user-mode RNDIS over the existing `usbser.sys` COM port. Signing only gates *kernel* components, and this design has none. | 34/34 automated checks |

## 1. Why the catalog is the whole problem

`td8817rndis.cat` produced by `Inf2Cat` + `signtool` with a self-signed
certificate verifies **on the build machine only**, and only after the root is
added to Trusted Root. On any other machine Windows rejects the chain
(`0x800B0100` — "No signature was present in the subject"), exactly as it
rejects the vendor's own catalog today. That is not a defect of our package; it
is how Authenticode works.

Ranked options, with their true cost:

| option | works in production? | cost | verdict |
|---|---|---|---|
| WHQL / Partner Center attestation submission | yes | paid (excluded by mission rule) | **not available** — documented only |
| Enterprise root + Group Policy "trusted publishers" | yes, inside a managed domain | organisational, not technical | not applicable to a single workstation |
| Self-signed catalog + `testsigning` boot mode | no — persistent, weakens the machine | free | **prohibited**: mission forbids weakening the owner's workstation |
| Self-signed catalog + one-session "Disable driver signature enforcement" | yes, for that boot only | free | **permitted only inside an isolated test VM** with separate owner approval |
| Install-once with `pnputil /add-driver ... /install` on an unsigned INF | no | free | fails by design, do not try |
| **No driver at all — user-mode bridge (Path D)** | yes | free | **recommended** |

## 2. What `tools/build_package.py` actually produces

* Linux/macOS host (this sandbox): `out/BUILD-PLAN.json` — the full command
  sequence with preconditions. Exit code 3 (`PLANNED-ONLY`). Nothing is faked.
* Windows + WDK: stampinf → Inf2Cat → ephemeral self-signed cert → signtool
  sign → signtool verify → `out/SHA256SUMS.txt`. Exit code 0 only if
  `signtool verify /pa` succeeds, so a green run is machine-checked.

The script never adds the certificate to Trusted Root; that is a deliberate
manual step for the isolated-VM experiment (`docs/PHYSICAL-ACCEPTANCE-FA.md`).

## 3. Compatibility matrix of the in-box driver

| item | value | source |
|---|---|---|
| `usb80236.sys` | 10.0.19041.4291, Microsoft-signed, AMD64 | owner probe |
| `rndismp6.sys` | 10.0.19041.4291, Microsoft-signed, AMD64 | owner probe |
| `netrndis.inf` sha256 | `F9C117D9…76F9` | owner probe |
| sections we reference | `[usbrndis6.ndi]`, `[usbrndis6.ndi.Services]` | present in `netrndis.inf` per owner's dump; **not** in NDIS-5.1 `Netrndis.inf` |
| device class triple | 02/02/FF + data 0A/00/00 | descriptor dump |
| OS descriptor string | absent | descriptor dump (no 0xEE request, CDC 1.10 only) |

**Design decision.** Because the in-box file the owner probed defines
`usbrndis6.*` but **not** `usb_rndis.ndi`, the package must use the NDIS 6.0
`needs=` names. TP-LINK's 2009 INF used the NDIS 5.1 names — correct for Vista,
wrong for Windows 10/11. `tools/inf_lint.py` encodes this rule and flags the
vendor INF for it, which is reproducible evidence rather than an assertion.

## 4. What would change this assessment

1. A capture (or the `--probe` output) showing the firmware answers
   `INITIALIZE_MSG` → Path D becomes physically meaningful immediately, with no
   signing question at all.
2. An owner decision to fund attestation → package B becomes installable
   everywhere, no further engineering needed.
3. A capture showing the firmware ignores RNDIS → no driver, Microsoft's
   included, can help; Path D/C are then dead ends and the answer to the
   original question is a documented, evidence-backed no.
