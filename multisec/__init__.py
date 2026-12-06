"""AQ Multi-Secretary Foundation — extension layer on AQ-Secretary M28 RC2.3.

Strictly additive: the RC2.3 baseline (aqsec) is imported unchanged and stays
byte-identical to the accepted baseline. This package adds a single lightweight
runtime that hosts five logical secretary profiles (SEC-00 .. SEC-04) with
implementation-enforced profile boundaries, department-scoped permissions,
private departmental memory, shared authorized knowledge, a shared agent
registry view, write-conflict prevention, resource governance and a central
owner dashboard.

Scope: ISOLATED / OFFLINE / MOCK-ONLY. No real provider calls. No credentials.
AQ-CORE-LOCK-001 remains ACTIVE; LIVE / PILOT / Integrated Core LIVE stay NO-GO.
"""

from ._bootstrap import RC23_HOME
from .version import MISSION_ID, SCOPE, __version__

__all__ = ["MISSION_ID", "SCOPE", "RC23_HOME", "__version__"]
