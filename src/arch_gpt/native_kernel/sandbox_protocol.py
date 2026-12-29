from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, Mapping

from .errors import ErrorCode, KernelError

_PROTOCOL_VERSION = 1
_OPERATION_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
_IMAGE_RE = re.compile(r"^[A-Za-z0-9._/:+-]+@sha256:[0-9a-f]{64}$")
_POLICY_RE = re.compile(r"^[A-Za-z0-9._:-]{1,96}$")
_ENV_KEY_RE = re.compile(r"^[A-Z_][A-Z0-9_]{0,63}$")
_ALLOWED_METHODS = frozenset({"readiness", "prepare", "start", "status", "cancel", "collect", "destroy"})


def _fail(message: str) -> KernelError:
    return KernelError(ErrorCode.POLICY_REJECTED, message)


def _safe_relative(value: str, *, allow_dot: bool = True) -> str:
    if value == "." and allow_dot:
        return value
    if not value or value.startswith("/") or "\x00" in value:
        raise _fail("broker relative path is invalid")
    parts = value.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise _fail("broker relative path escapes operation workspace")
    return value


def _safe_container_path(value: str) -> str:
    if not value.startswith("/") or value == "/" or "\x00" in value:
        raise _fail("container executable path is invalid")
    if any(part in ("", ".", "..") for part in value.split("/")[1:]):
        raise _fail("container executable path is non-canonical")
    if value == "/workspace" or value.startswith("/workspace/"):
        raise _fail("container executable may not come from writable workspace")
    return value


def _closed_keys(value: Mapping[str, Any], allowed: frozenset[str], label: str) -> None:
    extra = set(value) - allowed
    if extra:
        raise _fail(f"{label} contains unsupported fields: {','.join(sorted(extra))}")


@dataclass(frozen=True, slots=True)
class SandboxExecutionRequest:
    operation_id: str
    plan_digest: str
    execution_image_id: str
    executable_path: str
    executable_sha256: str
    argv: tuple[str, ...]
    cwd_ref: str
    environment: Mapping[str, str]
    resource_policy_id: str
    network_policy_id: str
    deadline_ms: int
    stdout_limit_bytes: int
    stderr_limit_bytes: int
    input_manifest: Mapping[str, Any]
    stdin_mode: str
    stdin_length_bytes: int
    stdin_sha256: str

    def validate(self) -> None:
        if not _OPERATION_RE.fullmatch(self.operation_id):
            raise _fail("invalid operation id")
        if not _DIGEST_RE.fullmatch(self.plan_digest):
            raise _fail("invalid plan digest")
        if not _IMAGE_RE.fullmatch(self.execution_image_id):
            raise _fail("execution image must be an immutable sha256 digest reference")
        _safe_container_path(self.executable_path)
        if not _DIGEST_RE.fullmatch(self.executable_sha256):
            raise _fail("invalid executable digest")
        if not self.argv or len(self.argv) > 256:
            raise _fail("argv is empty or exceeds fixed bound")
        for arg in self.argv:
            if not isinstance(arg, str) or "\x00" in arg or len(arg.encode("utf-8")) > 16384:
                raise _fail("argv contains an invalid value")
        if self.argv[0] != self.executable_path:
            raise _fail("argv[0] must equal immutable executable_path")
        _safe_relative(self.cwd_ref)
        if not _POLICY_RE.fullmatch(self.resource_policy_id):
            raise _fail("invalid resource policy identity")
        if self.network_policy_id != "deny-v1":
            raise _fail("PI-N3 broker supports only deny-v1 networking")
        if not (1 <= self.deadline_ms <= 3_600_000):
            raise _fail("deadline outside broker bound")
        for limit in (self.stdout_limit_bytes, self.stderr_limit_bytes):
            if not (0 <= limit <= 16 * 1024 * 1024):
                raise _fail("output limit outside broker bound")
        if len(self.environment) > 64:
            raise _fail("environment exceeds closed bound")
        env_bytes = 0
        for key, value in self.environment.items():
            if not isinstance(key, str) or not _ENV_KEY_RE.fullmatch(key):
                raise _fail("environment key is not policy-canonical")
            if not isinstance(value, str) or "\x00" in value:
                raise _fail("environment contains invalid value")
            env_bytes += len(key.encode()) + len(value.encode())
        if env_bytes > 64 * 1024:
            raise _fail("environment exceeds byte bound")
        if self.stdin_mode not in {"none", "bounded_bytes"}:
            raise _fail("unsupported stdin mode")
        if self.stdin_mode == "none":
            if self.stdin_length_bytes != 0 or self.stdin_sha256:
                raise _fail("mode=none stdin metadata is non-empty")
        else:
            if not (0 <= self.stdin_length_bytes <= 1024 * 1024):
                raise _fail("stdin exceeds broker bound")
            if not _DIGEST_RE.fullmatch(self.stdin_sha256):
                raise _fail("invalid stdin digest")
        if not isinstance(self.input_manifest, Mapping):
            raise _fail("input manifest is required")

    @property
    def sandbox_identity(self) -> str:
        self.validate()
        raw = f"{self.operation_id}\0{self.plan_digest}".encode("utf-8")
        return "arch-gpt-" + hashlib.sha256(raw).hexdigest()[:32]

    def to_payload(self) -> dict[str, Any]:
        self.validate()
        return {
            "operation_id": self.operation_id,
            "plan_digest": self.plan_digest,
            "execution_image_id": self.execution_image_id,
            "executable_path": self.executable_path,
            "executable_sha256": self.executable_sha256,
            "argv": list(self.argv),
            "cwd_ref": self.cwd_ref,
            "environment": dict(sorted(self.environment.items())),
            "resource_policy_id": self.resource_policy_id,
            "network_policy_id": self.network_policy_id,
            "deadline_ms": self.deadline_ms,
            "stdout_limit_bytes": self.stdout_limit_bytes,
            "stderr_limit_bytes": self.stderr_limit_bytes,
            "input_manifest": self.input_manifest,
            "stdin_mode": self.stdin_mode,
            "stdin_length_bytes": self.stdin_length_bytes,
            "stdin_sha256": self.stdin_sha256,
        }

    @classmethod
    def from_payload(cls, payload: Mapping[str, Any]) -> "SandboxExecutionRequest":
        allowed = frozenset({
            "operation_id", "plan_digest", "execution_image_id", "executable_path", "executable_sha256",
            "argv", "cwd_ref", "environment", "resource_policy_id", "network_policy_id",
            "deadline_ms", "stdout_limit_bytes", "stderr_limit_bytes", "input_manifest",
            "stdin_mode", "stdin_length_bytes", "stdin_sha256",
        })
        _closed_keys(payload, allowed, "prepare request")
        try:
            value = cls(
                operation_id=str(payload["operation_id"]),
                plan_digest=str(payload["plan_digest"]),
                execution_image_id=str(payload["execution_image_id"]),
                executable_path=str(payload["executable_path"]),
                executable_sha256=str(payload["executable_sha256"]),
                argv=tuple(payload["argv"]),
                cwd_ref=str(payload["cwd_ref"]),
                environment=dict(payload["environment"]),
                resource_policy_id=str(payload["resource_policy_id"]),
                network_policy_id=str(payload["network_policy_id"]),
                deadline_ms=int(payload["deadline_ms"]),
                stdout_limit_bytes=int(payload["stdout_limit_bytes"]),
                stderr_limit_bytes=int(payload["stderr_limit_bytes"]),
                input_manifest=dict(payload["input_manifest"]),
                stdin_mode=str(payload["stdin_mode"]),
                stdin_length_bytes=int(payload["stdin_length_bytes"]),
                stdin_sha256=str(payload["stdin_sha256"]),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise _fail("malformed prepare request") from exc
        value.validate()
        return value


@dataclass(frozen=True, slots=True)
class BrokerEnvelope:
    method: str
    request_id: str
    operation_id: str | None
    payload: Mapping[str, Any]

    def encode(self) -> bytes:
        if self.method not in _ALLOWED_METHODS:
            raise _fail("unsupported broker method")
        if not _OPERATION_RE.fullmatch(self.request_id):
            raise _fail("invalid request id")
        if self.operation_id is not None and not _OPERATION_RE.fullmatch(self.operation_id):
            raise _fail("invalid operation id")
        body = {
            "version": _PROTOCOL_VERSION,
            "method": self.method,
            "request_id": self.request_id,
            "operation_id": self.operation_id,
            "payload": self.payload,
        }
        encoded = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8") + b"\n"
        if len(encoded) > 256 * 1024:
            raise _fail("broker message exceeds bound")
        return encoded

    @classmethod
    def decode(cls, data: bytes) -> "BrokerEnvelope":
        if not data.endswith(b"\n") or len(data) > 256 * 1024:
            raise _fail("invalid broker message framing")
        try:
            raw = json.loads(data[:-1].decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise _fail("invalid broker JSON") from exc
        if not isinstance(raw, dict):
            raise _fail("broker message must be an object")
        _closed_keys(raw, frozenset({"version", "method", "request_id", "operation_id", "payload"}), "broker envelope")
        if raw.get("version") != _PROTOCOL_VERSION:
            raise _fail("broker protocol version mismatch")
        method = raw.get("method")
        request_id = raw.get("request_id")
        operation_id = raw.get("operation_id")
        payload = raw.get("payload")
        if method not in _ALLOWED_METHODS or not isinstance(request_id, str) or not isinstance(payload, dict):
            raise _fail("invalid broker envelope")
        value = cls(method, request_id, operation_id, payload)
        value.encode()
        return value


__all__ = ["BrokerEnvelope", "SandboxExecutionRequest"]