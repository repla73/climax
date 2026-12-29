"""Multi-user deterministic Climax control-plane foundation.

This package is repository-only/inactive until a separately governed Primary
execution deployment authorizes a live execution ingress.
"""

from .bootstrap import ExecutionComposition, compose_execution_foundation
from .coordinator import ExecutionCapacityError, ExecutionCoordinator
from .mcp import EXECUTION_TOOL_NAMES, ExecutionCatalogError, ExecutionMcpProtocol, ExecutionToolCatalog, ExecutionToolRouter
from .model import PublicCapability, TrustedExecutionContext, canonical_request_digest
from .policy import ExecutionPolicyError, PublicCapabilityPolicy
from .profile import ExecutionProductionProfile, ExecutionProfileError
from .service import DeterministicExecutionService, ExecutionServiceError
from .store import (
    Admission,
    ExecutionAuthorityError,
    ExecutionAuthorityStore,
    ExecutionOwnershipError,
    IdempotencyConflict,
    OwnedOperation,
)

__all__ = [
    "Admission",
    "DeterministicExecutionService",
    "ExecutionComposition",
    "EXECUTION_TOOL_NAMES",
    "ExecutionAuthorityError",
    "ExecutionAuthorityStore",
    "ExecutionCapacityError",
    "ExecutionCatalogError",
    "ExecutionCoordinator",
    "ExecutionMcpProtocol",
    "ExecutionOwnershipError",
    "ExecutionPolicyError",
    "ExecutionProductionProfile",
    "ExecutionProfileError",
    "ExecutionServiceError",
    "ExecutionToolCatalog",
    "ExecutionToolRouter",
    "IdempotencyConflict",
    "OwnedOperation",
    "PublicCapability",
    "PublicCapabilityPolicy",
    "TrustedExecutionContext",
    "canonical_request_digest",
    "compose_execution_foundation",
]
