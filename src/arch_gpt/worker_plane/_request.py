"""Closed request records for climax.worker/1."""
from __future__ import annotations
from dataclasses import dataclass
from typing import Any
from ._canonical import (
    MAX_ARGUMENT_BYTES, SAFE_INTEGER, WorkerProtocolError, canonical_bytes,
    capabilities, credential_ref, exact_object, identifier, parse_canonical, require,
)

PROTOCOL = "climax.worker/1"
HELLO = "climax.worker.hello/1"
CALL = "climax.worker.call/1"
CANCEL = "climax.worker.cancel/1"

@dataclass(frozen=True, slots=True)
class HelloRequest:
    request_id: str
    protocol: str
    expected_worker_id: str
    expected_generation: str
    required_capabilities: tuple[str, ...]
    def __post_init__(self) -> None:
        identifier(self.request_id, "request_id")
        require(self.protocol == PROTOCOL, "unsupported_version", "worker protocol version is not supported")
        identifier(self.expected_worker_id, "expected_worker_id")
        identifier(self.expected_generation, "expected_generation")
        capabilities(list(self.required_capabilities), allow_empty=True)

@dataclass(frozen=True, slots=True)
class CallRequest:
    request_id: str
    worker_id: str
    generation: str
    capability: str
    credential_ref: str
    deadline_ms: int
    arguments: dict[str, Any]
    def __post_init__(self) -> None:
        identifier(self.request_id, "request_id")
        identifier(self.worker_id, "worker_id")
        identifier(self.generation, "generation")
        identifier(self.capability, "capability")
        credential_ref(self.credential_ref)
        require(type(self.deadline_ms) is int and 0 <= self.deadline_ms <= SAFE_INTEGER, "schema_invalid", "deadline_ms is invalid")
        require(isinstance(self.arguments, dict), "schema_invalid", "arguments must be an object")
        require(len(canonical_bytes(self.arguments)) <= MAX_ARGUMENT_BYTES, "bounds_exceeded", "arguments exceed worker call bound")

@dataclass(frozen=True, slots=True)
class CancelRequest:
    request_id: str
    worker_id: str
    generation: str
    target_request_id: str
    def __post_init__(self) -> None:
        identifier(self.request_id, "request_id")
        identifier(self.worker_id, "worker_id")
        identifier(self.generation, "generation")
        identifier(self.target_request_id, "target_request_id")

def decode_request(raw: bytes) -> HelloRequest | CallRequest | CancelRequest:
    value = parse_canonical(raw)
    require(isinstance(value, dict), "schema_invalid", "worker message root must be an object")
    schema = value.get("schema")
    if schema == HELLO:
        obj = exact_object(value, {"schema", "request_id", "protocol", "expected_worker_id", "expected_generation", "required_capabilities"}, "hello")
        return HelloRequest(
            identifier(obj["request_id"], "request_id"), obj["protocol"],
            identifier(obj["expected_worker_id"], "expected_worker_id"),
            identifier(obj["expected_generation"], "expected_generation"),
            capabilities(obj["required_capabilities"], allow_empty=True),
        )
    if schema == CALL:
        obj = exact_object(value, {"schema", "request_id", "worker_id", "generation", "capability", "credential_ref", "deadline_ms", "arguments"}, "call")
        arguments = obj["arguments"]
        require(isinstance(arguments, dict), "schema_invalid", "arguments must be an object")
        return CallRequest(
            identifier(obj["request_id"], "request_id"), identifier(obj["worker_id"], "worker_id"),
            identifier(obj["generation"], "generation"), identifier(obj["capability"], "capability"),
            credential_ref(obj["credential_ref"]), obj["deadline_ms"], dict(arguments),
        )
    if schema == CANCEL:
        obj = exact_object(value, {"schema", "request_id", "worker_id", "generation", "target_request_id"}, "cancel")
        return CancelRequest(
            identifier(obj["request_id"], "request_id"), identifier(obj["worker_id"], "worker_id"),
            identifier(obj["generation"], "generation"), identifier(obj["target_request_id"], "target_request_id"),
        )
    if isinstance(schema, str) and schema.startswith("climax.worker."):
        raise WorkerProtocolError("unsupported_operation", "unknown worker operation")
    raise WorkerProtocolError("unsupported_version", "unknown worker schema/version")
