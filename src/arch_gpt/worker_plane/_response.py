"""Closed response records for climax.worker/1."""
from __future__ import annotations
from dataclasses import dataclass
from typing import Any, Mapping
from ._canonical import (
    MAX_ERROR_CHARS, MAX_FRAME_BYTES, MAX_RESULT_BYTES, WorkerProtocolError,
    canonical_bytes, capabilities, exact_object, identifier, parse_canonical, require,
)
from ._request import PROTOCOL

HELLO_RESULT = "climax.worker.hello-result/1"
CANCEL_RESULT = "climax.worker.cancel-result/1"
RESULT = "climax.worker.result/1"
ERROR = "climax.worker.error/1"

@dataclass(frozen=True, slots=True)
class TargetDescriptor:
    platform: str
    contract_id: str
    protocol_version: str
    observed_version: str
    native_privilege: str
    def __post_init__(self) -> None:
        for name in ("platform", "contract_id", "protocol_version", "native_privilege"):
            identifier(getattr(self, name), f"target.{name}")
        require(isinstance(self.observed_version, str) and bool(self.observed_version.strip()) and len(self.observed_version.encode("utf-8")) <= 256, "schema_invalid", "target.observed_version is invalid")
    def to_wire(self) -> dict[str, str]:
        return {"platform": self.platform, "contract_id": self.contract_id, "protocol_version": self.protocol_version, "observed_version": self.observed_version, "native_privilege": self.native_privilege}
    @classmethod
    def from_wire(cls, value: Any) -> "TargetDescriptor":
        obj = exact_object(value, {"platform", "contract_id", "protocol_version", "observed_version", "native_privilege"}, "target")
        return cls(obj["platform"], obj["contract_id"], obj["protocol_version"], obj["observed_version"], obj["native_privilege"])

@dataclass(frozen=True, slots=True)
class WorkerDescriptor:
    worker_id: str
    generation: str
    capabilities: tuple[str, ...]
    credential_kind: str
    max_call_ms: int
    target: TargetDescriptor
    def __post_init__(self) -> None:
        identifier(self.worker_id, "worker_id")
        identifier(self.generation, "generation")
        capabilities(list(self.capabilities), allow_empty=False)
        identifier(self.credential_kind, "credential_kind")
        require(type(self.max_call_ms) is int and 1 <= self.max_call_ms <= 60_000, "schema_invalid", "max_call_ms is invalid")
        require(isinstance(self.target, TargetDescriptor), "schema_invalid", "target descriptor is invalid")

@dataclass(frozen=True, slots=True)
class HelloResult:
    request_id: str
    descriptor: WorkerDescriptor
@dataclass(frozen=True, slots=True)
class CallResult:
    request_id: str
    result: dict[str, Any]
@dataclass(frozen=True, slots=True)
class CancelResult:
    request_id: str
    target_request_id: str
    accepted: bool
@dataclass(frozen=True, slots=True)
class ErrorResult:
    request_id: str | None
    code: str
    message: str

def decode_response(raw: bytes) -> HelloResult | CallResult | CancelResult | ErrorResult:
    value = parse_canonical(raw)
    require(isinstance(value, dict), "schema_invalid", "worker response root must be an object")
    schema = value.get("schema")
    if schema == HELLO_RESULT:
        obj = exact_object(value, {"schema", "request_id", "protocol", "worker_id", "generation", "capabilities", "credential_kind", "max_frame_bytes", "max_call_ms", "target"}, "hello-result")
        require(obj["protocol"] == PROTOCOL, "unsupported_version", "worker response protocol is incompatible")
        require(obj["max_frame_bytes"] == MAX_FRAME_BYTES, "bounds_mismatch", "worker frame bound is incompatible")
        desc = WorkerDescriptor(
            obj["worker_id"], obj["generation"], capabilities(obj["capabilities"], allow_empty=False),
            obj["credential_kind"], obj["max_call_ms"], TargetDescriptor.from_wire(obj["target"]),
        )
        return HelloResult(identifier(obj["request_id"], "request_id"), desc)
    if schema == RESULT:
        obj = exact_object(value, {"schema", "request_id", "result"}, "result")
        require(isinstance(obj["result"], dict), "schema_invalid", "worker result payload must be an object")
        require(len(canonical_bytes(obj["result"])) <= MAX_RESULT_BYTES, "bounds_exceeded", "worker result exceeds public response bound")
        return CallResult(identifier(obj["request_id"], "request_id"), dict(obj["result"]))
    if schema == CANCEL_RESULT:
        obj = exact_object(value, {"schema", "request_id", "target_request_id", "accepted"}, "cancel-result")
        require(type(obj["accepted"]) is bool, "schema_invalid", "cancel accepted must be boolean")
        return CancelResult(identifier(obj["request_id"], "request_id"), identifier(obj["target_request_id"], "target_request_id"), obj["accepted"])
    if schema == ERROR:
        obj = exact_object(value, {"schema", "request_id", "code", "message"}, "error")
        request_id = obj["request_id"]
        require(request_id is None or isinstance(request_id, str), "schema_invalid", "error request_id is invalid")
        if request_id is not None:
            request_id = identifier(request_id, "request_id")
        code = identifier(obj["code"], "error.code")
        message = obj["message"]
        require(isinstance(message, str) and len(message) <= MAX_ERROR_CHARS, "schema_invalid", "error message is invalid")
        return ErrorResult(request_id, code, message)
    if isinstance(schema, str) and schema.startswith("climax.worker."):
        raise WorkerProtocolError("unsupported_operation", "unknown worker response operation")
    raise WorkerProtocolError("unsupported_version", "unknown worker response schema/version")

def hello_result(request_id: str, descriptor: WorkerDescriptor) -> dict[str, Any]:
    return {"schema": HELLO_RESULT, "request_id": identifier(request_id, "request_id"), "protocol": PROTOCOL, "worker_id": descriptor.worker_id, "generation": descriptor.generation, "capabilities": list(descriptor.capabilities), "credential_kind": descriptor.credential_kind, "max_frame_bytes": MAX_FRAME_BYTES, "max_call_ms": descriptor.max_call_ms, "target": descriptor.target.to_wire()}

def result_message(request_id: str, value: Mapping[str, Any]) -> dict[str, Any]:
    body = dict(value)
    require(len(canonical_bytes(body)) <= MAX_RESULT_BYTES, "bounds_exceeded", "worker result exceeds public response bound")
    return {"schema": RESULT, "request_id": identifier(request_id, "request_id"), "result": body}

def cancel_result(request_id: str, target_request_id: str, accepted: bool) -> dict[str, Any]:
    return {"schema": CANCEL_RESULT, "request_id": identifier(request_id, "request_id"), "target_request_id": identifier(target_request_id, "target_request_id"), "accepted": bool(accepted)}

def error_message(request_id: str | None, error: WorkerProtocolError) -> dict[str, Any]:
    return {"schema": ERROR, "request_id": request_id, "code": identifier(error.code, "error.code"), "message": error.message[:MAX_ERROR_CHARS]}
