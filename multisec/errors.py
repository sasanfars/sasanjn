"""Fail-closed exception vocabulary for the Multi-Secretary extension."""

from __future__ import annotations


class MultiSecError(Exception):
    """Base class; every extension error is explicit and never silent."""


class ProfileError(MultiSecError):
    """Invalid or incomplete secretary profile configuration (refuse to start)."""


class ScopeViolation(MultiSecError):
    """A principal tried to act outside its department scope (fail-closed)."""


class UnknownPrincipal(MultiSecError):
    """Principal is not a registered secretary or the operator."""


class DuplicateMission(MultiSecError):
    """A mission with the same idempotency key already exists (dedupe)."""


class ArtifactConflict(MultiSecError):
    """Two secretaries tried to claim/write the same artifact or project."""


class Backpressure(MultiSecError):
    """Department queue is full; the submit is refused (no silent growth)."""


class BudgetExceeded(MultiSecError):
    """Department model/tool budget exhausted -> mission goes waiting-human."""


class KernelStopped(MultiSecError):
    """Emergency stop is latched; all writes are refused until the owner clears it."""


class PermissionDenied(MultiSecError):
    """Action not in the principal's profile (fail-closed, always audited)."""
