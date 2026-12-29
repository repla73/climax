"""Data models and protocols for reusable read operations."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Mapping, Protocol

from arch_gpt.adapters.registry import ContractProfileValidator


class EvidenceReader(Protocol):
    def handle(self, operation: str, request: Mapping[str, Any]) -> dict[str, Any]: ...


@dataclass(frozen=True, slots=True)
class HandlerResult:
    data: Mapping[str, Any]
    provenance: tuple[Mapping[str, Any], ...]
    reader_calls: int


@dataclass(frozen=True, slots=True)
class OperationExecution:
    schema_version: str
    platform_id: str
    adapter_version: str
    profile_id: str
    profile_version: str
    operation_id: str
    data: Mapping[str, Any]
    provenance: tuple[Mapping[str, Any], ...]
    reader_calls: int


OperationHandler = Callable[[Mapping[str, Any]], HandlerResult]


@dataclass(frozen=True, slots=True)
class OperationDefinition:
    profile: Mapping[str, Any]
    handler: OperationHandler


@dataclass(frozen=True, slots=True)
class NarrowCommand:
    command_id: str
    platform_id: str
    operation_id: str
    input_fields: tuple[str, ...]
    output_fields: tuple[str, ...]
    max_reader_calls: int


__all__ = [
    "ContractProfileValidator",
    "EvidenceReader",
    "HandlerResult",
    "NarrowCommand",
    "OperationDefinition",
    "OperationExecution",
    "OperationHandler",
]
