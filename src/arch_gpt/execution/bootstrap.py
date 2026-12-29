from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Iterable

from .coordinator import ExecutionCoordinator

if TYPE_CHECKING:
    from arch_gpt.native_kernel.kernel import NativeExecutionKernel
from .mcp import ExecutionMcpProtocol, ExecutionToolCatalog, ExecutionToolRouter
from .model import PublicCapability
from .policy import PublicCapabilityPolicy
from .profile import ExecutionProductionProfile
from .service import DeterministicExecutionService
from .store import ExecutionAuthorityError, ExecutionAuthorityStore


@dataclass(slots=True)
class ExecutionComposition:
    """Inactive composition seam binding Climax authority to the frozen PI-N3 kernel."""

    profile: ExecutionProductionProfile
    authority: ExecutionAuthorityStore
    policy: PublicCapabilityPolicy
    coordinator: ExecutionCoordinator
    service: DeterministicExecutionService
    catalog: ExecutionToolCatalog
    protocol: ExecutionMcpProtocol

    def close(self) -> None:
        self.coordinator.close()
        self.authority.close()


def compose_execution_foundation(
    root: Path,
    *,
    database_path: Path | None = None,
    kernel: "NativeExecutionKernel",
    capabilities: Iterable[PublicCapability],
) -> ExecutionComposition:
    """Compose, but do not publish or activate, the deterministic execution plane.

    The repository profile is required to remain inactive. A later deployment task
    may use this composition behind a separately provisioned execution ingress;
    calling this function alone creates no listener, OAuth resource, tunnel, or
    execution authority registration.
    """

    profile = ExecutionProductionProfile.load(root)
    profile.require_inactive()
    kernel_store = getattr(kernel, "store", None)
    kernel_database_path = getattr(kernel_store, "path", None)
    if kernel_database_path is None:
        raise ExecutionAuthorityError(
            "execution kernel must expose its DurableStore database identity"
        )
    kernel_database_path = Path(kernel_database_path)
    if (
        database_path is not None
        and Path(database_path).resolve(strict=False)
        != kernel_database_path.resolve(strict=False)
    ):
        raise ExecutionAuthorityError(
            "execution authority database must exactly match kernel DurableStore"
        )
    authority = ExecutionAuthorityStore(kernel_database_path)
    try:
        policy = PublicCapabilityPolicy(tuple(capabilities))
        coordinator = ExecutionCoordinator(
            authority,
            kernel,
            worker_count=profile.worker_count,
            pending_capacity=profile.pending_capacity,
        )
        service = DeterministicExecutionService(
            authority,
            policy,
            coordinator,
            ingress_id=profile.ingress_id,
        )
        catalog = ExecutionToolCatalog(root)
        router = ExecutionToolRouter(catalog, service)
        protocol = ExecutionMcpProtocol(catalog, router)
        return ExecutionComposition(profile, authority, policy, coordinator, service, catalog, protocol)
    except Exception:
        authority.close()
        raise


__all__ = ["ExecutionComposition", "compose_execution_foundation"]
