"""Locate or materialize the AQ-Secretary M28 RC2.3 baseline (aqsec) without modifying it.

The Multi-Secretary extension is a strictly ADDITIVE layer: it imports the
verified RC2.3 implementation from the vendored tree next to this package.
The RC2.3 sources must remain byte-identical to the accepted baseline.

Lookup order (fail-closed):
  1. AQ_RC23_HOME environment variable (a directory containing aqsec/)
  2. sibling directory AQ-SECRETARY-M28-RC2.3/ (package parent or its parent)
  3. sibling baseline zip baseline/AQ-SECRETARY-M28-RC2.3.zip — verified against
     ACCEPTED_BASELINE_SHA256, then extracted once into .rc23-vendor/ next to it.

The hash check is mandatory: an unverified baseline is never imported.
"""

from __future__ import annotations

import hashlib
import os
import sys
import zipfile
from pathlib import Path

RC23_DIRNAME = "AQ-SECRETARY-M28-RC2.3"
BASELINE_ZIP_NAME = "AQ-SECRETARY-M28-RC2.3.zip"
ACCEPTED_BASELINE_SHA256 = "478d3917577fe6b3879e951f7d55cc61f058ed81efcd53a103ee20b0608ea79b"
VENDOR_DIRNAME = ".rc23-vendor"


def _is_rc23(path: Path) -> bool:
    return (path / "aqsec" / "__init__.py").is_file()


def _candidates() -> list[Path]:
    here = Path(__file__).resolve().parent.parent
    return [here / RC23_DIRNAME, here.parent / RC23_DIRNAME]


def _extract_verified_baseline(zip_path: Path, target: Path) -> Path:
    digest = hashlib.sha256(zip_path.read_bytes()).hexdigest()
    if digest != ACCEPTED_BASELINE_SHA256:
        raise ImportError(
            f"baseline zip {zip_path} has SHA-256 {digest}; refusing to import an "
            f"unverified baseline (expected {ACCEPTED_BASELINE_SHA256})")
    target.mkdir(parents=True, exist_ok=True)
    marker = target / ".verified-sha256"
    if _is_rc23(target / RC23_DIRNAME) and marker.is_file() and \
            marker.read_text(encoding="utf-8").strip() == digest:
        return target / RC23_DIRNAME
    with zipfile.ZipFile(zip_path) as zf:
        for name in zf.namelist():
            if name.startswith(RC23_DIRNAME + "/"):
                zf.extract(name, target)
    if not _is_rc23(target / RC23_DIRNAME):
        raise ImportError(f"extracted baseline at {target} is incomplete")
    marker.write_text(digest + "\n", encoding="utf-8")
    try:
        marker.chmod(0o444)
    except OSError:
        pass
    return target / RC23_DIRNAME


def rc23_home() -> Path:
    env = os.environ.get("AQ_RC23_HOME")
    if env:
        p = Path(env).expanduser().resolve()
        if _is_rc23(p):
            return p
        raise ImportError(f"AQ_RC23_HOME={env} does not contain aqsec/")
    for cand in _candidates():
        if _is_rc23(cand):
            return cand.resolve()
    # last resort: verify + extract the packaged baseline zip (hash-enforced)
    here = Path(__file__).resolve().parent.parent
    for zp in (here / "baseline" / BASELINE_ZIP_NAME, here.parent / "baseline" / BASELINE_ZIP_NAME):
        if zp.is_file():
            return _extract_verified_baseline(zp, zp.parent / VENDOR_DIRNAME).resolve()
    raise ImportError(
        "RC2.3 baseline not found: expected a directory containing aqsec/ or the verified "
        "baseline zip (baseline/AQ-SECRETARY-M28-RC2.3.zip). Set AQ_RC23_HOME to override."
    )


RC23_HOME = rc23_home()
if str(RC23_HOME) not in sys.path:
    sys.path.insert(0, str(RC23_HOME))
