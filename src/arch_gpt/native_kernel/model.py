from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field, replace
from enum import StrEnum
from typing import Any, Mapping

_IMAGE_RE = re.compile(r"^[A-Za-z0-9._/:+-]+@sha256:[0-9a-f]{64}$")
_CONTAINER_PATH_RE = re.compile(r"^/(?:[^/\x00.][^/\x00]*|\.[^./\x00][^/\x00]*)(?:/(?:[^/\x00.][^/\x00]*|\.[^./\x00][^/\x00]*))*$")
_POLICY_RE = re.compile(r"^[A-Za-z0-9._:-]{1,96}$")


class EffectClass(StrEnum):
    READ_ONLY = "read_only"
    STATE_CHANGING = "state_changing"


class ReplayClass(StrEnum):
    REPLAY_NEVER = "replay_never"
    REPLAY_SAFE_PROVEN = "replay_safe_proven"


class OperationState(StrEnum):
    ADMITTED = "admitted"
    RUNNING = "running"
    CANCELLING = "cancelling"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"
    TIMED_OUT = "timed_out"
    OUTCOME_UNKNOWN = "outcome_unknown"

    @property
    def terminal(self) -> bool:
        return self in {self.SUCCEEDED, self.FAILED, self.CANCELLED, self.TIMED_OUT, self.OUTCOME_UNKNOWN}


@dataclass(frozen=True, slots=True)
class StdinDescriptor:
    mode: str = "none"
    length_bytes: int = 0
    content_sha256: str = ""

    def validate(self, payload: bytes | None) -> None:
        if self.mode == "none":
            if payload not in (None, b""):
                raise ValueError("stdin payload supplied for mode=none")
            return
        if self.mode != "bounded_bytes":
            raise ValueError("unsupported stdin mode")
        data = payload or b""
        if len(data) != self.length_bytes:
            raise ValueError("stdin length mismatch")
        if hashlib.sha256(data).hexdigest() != self.content_sha256:
            raise ValueError("stdin digest mismatch")


@dataclass(frozen=True, slots=True)
class ExecutableIdentity:
    artifact_id: str
    sha256: str
    execution_form: str = "direct_program"

    def validate(self) -> None:
        if not self.artifact_id or len(self.sha256) != 64:
            raise ValueError("invalid executable identity")
        if self.execution_form not in {"direct_program", "generic_interpreter"}:
            raise ValueError("invalid executable form")


@dataclass(frozen=True, slots=True)
class RuntimeArtifactMount:
    artifact_id: str
    sha256: str
    target_path: str

    def validate(self) -> None:
        if not self.artifact_id or len(self.sha256) != 64:
            raise ValueError("invalid runtime artifact identity")
        if not self.target_path.startswith("/") or self.target_path == "/":
            raise ValueError("runtime artifact target must be an absolute child-root file path")
        parts = self.target_path.split("/")[1:]
        if not parts or any(p in ("", ".", "..") for p in parts):
            raise ValueError("invalid runtime artifact target path")
        if self.target_path == "/workspace" or self.target_path.startswith("/workspace/"):
            raise ValueError("runtime artifact may not overlap writable workspace")

    @property
    def mount_identity(self) -> str:
        self.validate()
        return f"runtime:{self.target_path}:sha256:{self.sha256}:artifact:{self.artifact_id}"


@dataclass(frozen=True, slots=True)
class ProcessPlan:
    operation_id: str
    execution_workspace_ref: str
    workspace_binding_generation: int
    capability_id: str
    capability_schema_version: int
    canonical_typed_parameters: Mapping[str, Any]
    executable_identity: ExecutableIdentity
    execution_image_id: str
    executable_path: str
    resource_policy_id: str
    argv: tuple[str, ...]
    cwd_ref: str
    environment: Mapping[str, str]
    authorized_mount_identities: tuple[str, ...]
    stdin_descriptor: StdinDescriptor
    stdout_limit_bytes: int
    stderr_limit_bytes: int
    deadline_ms: int
    containment_policy_version: str
    network_policy_version: str
    effect_class: EffectClass
    replay_class: ReplayClass
    shared_resource_lock_keys: tuple[str, ...]
    plan_digest_sha256: str = field(default="")

    def validate_runtime_authority(self) -> None:
        if not _IMAGE_RE.fullmatch(self.execution_image_id):
            raise ValueError("execution image must be digest-pinned")
        if not _CONTAINER_PATH_RE.fullmatch(self.executable_path):
            raise ValueError("invalid immutable-image executable path")
        if self.executable_path == "/workspace" or self.executable_path.startswith("/workspace/"):
            raise ValueError("executable may not resolve from writable workspace")
        if not self.argv:
            raise ValueError("process plan argv cannot be empty")
        if any(not isinstance(arg, str) or "\x00" in arg for arg in self.argv):
            raise ValueError("process plan argv contains invalid value")
        if self.argv[0] != self.executable_path:
            raise ValueError("process plan argv[0] must equal immutable executable_path")
        if not _POLICY_RE.fullmatch(self.resource_policy_id):
            raise ValueError("invalid resource policy identity")
        if self.network_policy_version != "deny-v1":
            raise ValueError("PI-N3 network policy must be deny-v1")

    def canonical_payload(self) -> dict[str, Any]:
        self.validate_runtime_authority()
        return {
            "operation_id": self.operation_id,
            "execution_workspace_ref": self.execution_workspace_ref,
            "workspace_binding_generation": self.workspace_binding_generation,
            "capability_id": self.capability_id,
            "capability_schema_version": self.capability_schema_version,
            "canonical_typed_parameters": self.canonical_typed_parameters,
            "executable_identity": {
                "artifact_id": self.executable_identity.artifact_id,
                "sha256": self.executable_identity.sha256,
                "execution_form": self.executable_identity.execution_form,
            },
            "execution_image_id": self.execution_image_id,
            "executable_path": self.executable_path,
            "resource_policy_id": self.resource_policy_id,
            "argv": list(self.argv),
            "cwd_ref": self.cwd_ref,
            "environment": dict(sorted(self.environment.items())),
            "authorized_mount_identities": sorted(self.authorized_mount_identities),
            "stdin_descriptor": {
                "mode": self.stdin_descriptor.mode,
                "length_bytes": self.stdin_descriptor.length_bytes,
                "content_sha256": self.stdin_descriptor.content_sha256,
            },
            "stdout_limit_bytes": self.stdout_limit_bytes,
            "stderr_limit_bytes": self.stderr_limit_bytes,
            "deadline_ms": self.deadline_ms,
            "containment_policy_version": self.containment_policy_version,
            "network_policy_version": self.network_policy_version,
            "effect_class": self.effect_class.value,
            "replay_class": self.replay_class.value,
            "shared_resource_lock_keys": sorted(self.shared_resource_lock_keys),
        }

    def computed_digest(self) -> str:
        return hashlib.sha256(
            json.dumps(self.canonical_payload(), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
        ).hexdigest()

    def with_digest(self) -> "ProcessPlan":
        return replace(self, plan_digest_sha256=self.computed_digest())

    def validate_digest(self) -> None:
        if self.plan_digest_sha256 != self.computed_digest():
            raise ValueError("process plan digest mismatch")


@dataclass(frozen=True, slots=True)
class ReadinessReport:
    ready: bool
    contract_version: int = 1
    driver_id: str = "pi_kernel_driver"
    driver_version: str = "1"
    backend_id: str = "pi_sdk"
    backend_version: str = "0.84.2"
    deterministic_supported: bool = True
    agentic_supported: bool = False
    containment_mode: str = "direct_crun_broker"
    network_modes: tuple[str, ...] = ("deny",)
    resource_isolation_mode: str = "direct_crun_systemd_cgroup_v2"
    reasons: tuple[str, ...] = ()