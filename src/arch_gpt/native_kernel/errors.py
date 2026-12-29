from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class ErrorCode(StrEnum):
    INVALID_REQUEST = "invalid_request"
    UNAUTHORIZED_WORKSPACE = "unauthorized_workspace"
    UNSUPPORTED_CAPABILITY = "unsupported_capability"
    DUPLICATE_OPERATION_CONFLICT = "duplicate_operation_conflict"
    LOCK_DOMAIN_QUARANTINED = "lock_domain_quarantined"
    STALE_FENCING_GENERATION = "stale_fencing_generation"
    CONTAINMENT_REJECTED = "containment_rejected"
    POLICY_REJECTED = "policy_rejected"
    BACKEND_UNAVAILABLE = "backend_unavailable"
    BACKEND_INCOMPATIBLE = "backend_incompatible"
    EXECUTION_FAILED = "execution_failed"
    CANCELLED = "cancelled"
    TIMED_OUT = "timed_out"
    OUTCOME_UNKNOWN = "outcome_unknown"
    INTERNAL_ERROR = "internal_error"


@dataclass(frozen=True, slots=True)
class KernelError(RuntimeError):
    code: ErrorCode
    message: str

    def __str__(self) -> str:
        return f"{self.code}: {self.message}"
