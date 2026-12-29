"""Fixed-path construction and execution of reviewed P1-03 read commands."""
from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping

from arch_gpt.adapters.registry import (
    AdapterRegistry,
    ContractProfileValidator,
    RegistryError,
    load_json_object,
)

from .handlers import ReadOnlyOperationHandlers
from .models import (
    EvidenceReader,
    HandlerResult,
    NarrowCommand,
    OperationExecution,
    OperationHandler,
)
from .registry import NarrowCommandRegistry, ReusableOperationRegistry

PROFILE_PATHS = {
    "project_state_snapshot": Path("profiles/operations/project-state-snapshot.json"),
    "task_contract_snapshot": Path("profiles/operations/task-contract-snapshot.json"),
    "receipt_review_chain": Path("profiles/operations/receipt-review-chain.json"),
}


class ReadOnlyOrchestrator:
    """Combine adapter selection with predeclared operation execution."""

    def __init__(
        self,
        *,
        adapters: AdapterRegistry,
        operations: ReusableOperationRegistry,
        commands: NarrowCommandRegistry,
    ) -> None:
        self.adapters = adapters
        self.operations = operations
        self.commands = commands

    def execute_command(
        self,
        command_id: str,
        inputs: Mapping[str, Any],
    ) -> OperationExecution:
        command = self.commands.resolve(command_id)
        return self.execute(command.platform_id, command.operation_id, inputs)

    def execute(
        self,
        platform_id: str,
        operation_id: str,
        inputs: Mapping[str, Any],
    ) -> OperationExecution:
        adapter = self.adapters.resolve(platform_id, operation_id)
        if not adapter.capabilities["retrieve_evidence"]:
            raise RegistryError(
                "unsupported_operation",
                "adapter does not expose evidence retrieval",
            )
        return self.operations.execute(
            operation_id,
            inputs,
            platform_id=adapter.platform_id,
            adapter_version=adapter.adapter_version,
        )


def build_read_only_orchestrator(
    root: Path,
    *,
    validator: ContractProfileValidator,
    reader: EvidenceReader,
) -> ReadOnlyOrchestrator:
    """Build only the reviewed P1-03 profiles from fixed repository paths."""

    handlers = ReadOnlyOperationHandlers(reader)
    handler_map: dict[str, OperationHandler] = {
        "project_state_snapshot": handlers.project_state,
        "task_contract_snapshot": handlers.task_contract,
        "receipt_review_chain": handlers.receipt_review_chain,
    }
    operations = ReusableOperationRegistry(validator)
    for operation_id, relative in PROFILE_PATHS.items():
        profile = load_json_object(root / relative)
        if profile.get("operation_id") != operation_id:
            raise RegistryError(
                "authority_unverified",
                "operation profile identity did not match its fixed path",
            )
        operations.register(profile, handler_map[operation_id])

    adapter_payload = load_json_object(
        root / "profiles/adapters/climax.read-only.json"
    )
    adapters = AdapterRegistry(validator)
    adapters.register(
        adapter_payload,
        available_operations=operations.operation_ids,
    )

    command_payload = load_json_object(
        root / "profiles/commands/climax.read-only.json"
    )
    commands = NarrowCommandRegistry(validator)
    commands.load(command_payload, operations=operations)
    for command in commands.snapshot():
        adapters.resolve(command.platform_id, command.operation_id)

    return ReadOnlyOrchestrator(
        adapters=adapters,
        operations=operations,
        commands=commands,
    )


__all__ = [
    "HandlerResult",
    "NarrowCommand",
    "NarrowCommandRegistry",
    "OperationExecution",
    "PROFILE_PATHS",
    "ReadOnlyOrchestrator",
    "ReusableOperationRegistry",
    "build_read_only_orchestrator",
]
