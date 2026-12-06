AQ-M28-MULTI-SECRETARY-FOUNDATION-20261206
Prototype package — mission AQ-M28-MULTI-SECRETARY-FOUNDATION-20261206-V1
Extension: multisec 1.0.0-msec-rc1 · Baseline: AQ-Secretary M28 RC2.3 (0.29.0-rc2.3)

CONTENTS
  baseline/            the verified RC2.3 baseline zip (+ .sha256 sidecar, SHA-256
                       478d3917577fe6b3879e951f7d55cc61f058ed81efcd53a103ee20b0608ea79b)
  multisec/            the additive extension package (one lightweight runtime,
                       five logical secretaries, enforced profile boundaries)
  multisec_config/     SECRETARY-PROFILES.json (canonical) + agents.seed.json
  multisec_tests/      34 regression tests (extension behaviour + baseline integrity)
  deliverables/        EXISTING-CAPABILITY-MATRIX, MULTI-SECRETARY-ARCHITECTURE,
                       SECRETARY-PROFILES.json, PERMISSION-MATRIX, WORKFLOW-VALIDATION,
                       RESOURCE-CONSUMPTION-REPORT, INTEGRATION-AND-ROLLBACK,
                       REPORT-FA.md (Persian delivery report),
                       evidence/ (raw demo + benchmark JSON/logs), manifest + sums

QUICK VERIFY (Python >= 3.10, stdlib only, no network needed)
  1. unzip this package into any directory
  2. cd AQ-M28-MULTI-SECRETARY-FOUNDATION-20261206
     sha256sum baseline/AQ-SECRETARY-M28-RC2.3.zip   # must equal the sidecar value
  3. python3 -m unittest discover -s multisec_tests -t .      # 34 tests OK
  4. python3 -m multisec demo --evidence deliverables/evidence  # 16/16 checks PASS
  5. python3 -m multisec benchmark --counts 1,3,5 --jobs 24   # resource report
  6. python3 -m multisec init --agents multisec_config/agents.seed.json
     python3 -m multisec serve --host 127.0.0.1 --port 8739   # dashboard /multisec
     (operator token: state-multisec/operator.token)

SCOPE AND GATES
  isolated / offline / mock-only. No real provider calls. No credentials.
  No browser automation. No commercial release authorization.
  AQ-CORE-LOCK-001 ACTIVE. F-01 LIVE / PILOT / Integrated Core LIVE = NO-GO.
  Delivery is for INDEPENDENT ACCEPTANCE AND OWNER APPROVAL; it must not be
  merged into the operational release before that gate.

ROLLBACK
  Delete multisec/, multisec_config/, multiset_tests/ and state-multisec/.
  RC2.3 is vendored byte-identical and never modified (see
  deliverables/INTEGRATION-AND-ROLLBACK.md).
