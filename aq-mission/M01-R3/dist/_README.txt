AQ-INFRA-USB-DRIVER-M01-R3
TD-8817 V7.1 — USB network interface, implementation package

Built: 2026-12-11T16:38:47+00:00
Files: 32

START HERE
  1. Read REPORT-FA.md            (Persian engineering report)
  2. Read docs/CHANNEL-ANALYSIS-FA.md  (why a COM probe cannot answer the question)
  3. Run  launcher\aq-diag.cmd    (Windows, read-only, no install)

WHAT IS IN HERE
  src/rndis/        full RNDIS implementation (protocol, session, channels,
                    control channel via UsbDk, TAP bridge, capture, simulator)
  src/tests/        48-check automated harness
  packages/B-*/     INF that binds in-box usb80236.sys to this device
  packages/D-*/     no-driver user-mode bridge
  launcher/         Windows diagnostic launcher + read-only collector
  docs/             channel analysis, dependencies, signing, acceptance, approval
  tools/            INF linter, package builder, ZIP builder

WHAT THIS PACKAGE DOES NOT CONTAIN
  * no kernel binary of ours (package B uses Microsoft's signed usb80236.sys)
  * no UsbDk / Npcap / TAP installers (they must come from their own vendors,
    and installing them is a separate owner decision)
  * no signature, no certificate, no test-mode switch
  * no claim that the firmware speaks RNDIS — that is still unverified

VERIFY THE DOWNLOAD
  Windows : certutil -hashfile <this.zip> SHA256
  Any OS  : see AQ-INFRA-USB-DRIVER-M01-R3-20261211.zip.sha256
