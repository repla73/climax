from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Callable, Mapping

from .errors import ErrorCode, KernelError
from .model import (
    EffectClass,
    ExecutableIdentity,
    ProcessPlan,
    ReplayClass,
    RuntimeArtifactMount,
    StdinDescriptor,
)

_PLACEHOLDER = re.compile(r"^\{([A-Za-z_][A-Za-z0-9_]*)\}$")
_IMAGE_RE = re.compile(r"^[A-Za-z0-9._/:+-]+@sha256:[0-9a-f]{64}$")


def _validate_argv_against_template(
    template: tuple[str, ...], argv: tuple[str, ...], params: Mapping[str, Any]
) -> None:
    if len(template) != len(argv):
        raise KernelError(ErrorCode.POLICY_REJECTED, "argv diverges from reviewed template")
    for expected, actual in zip(template, argv):
        if not isinstance(actual, str) or "\x00" in actual:
            raise KernelError(ErrorCode.POLICY_REJECTED, "argv contains invalid value")
        match = _PLACEHOLDER.fullmatch(expected)
        if match:
            key = match.group(1)
            if key not in params or isinstance(params[key], (dict, list, tuple, set)) or str(params[key]) != actual:
                raise KernelError(ErrorCode.POLICY_REJECTED, f"argv placeholder mismatch: {key}")
        elif actual != expected:
            raise KernelError(ErrorCode.POLICY_REJECTED, "argv literal diverges from reviewed template")


@dataclass(frozen=True, slots=True)
class CapabilityDefinition:
    capability_id: str
    schema_version: int
    effect_class: EffectClass
    replay_class: ReplayClass
    parameter_schema: Mapping[str, Any]
    executable_identity: ExecutableIdentity
    execution_image_id: str
    executable_path: str
    resource_policy_id: str
    argv_template: tuple[str, ...]
    filesystem_policy: str
    network_policy: str
    resource_lock_keys: tuple[str, ...]
    parameter_validator: Callable[[Mapping[str, Any]], Mapping[str, Any]]
    argv_builder: Callable[[Mapping[str, Any]], tuple[str, ...]]
    cwd_builder: Callable[[Mapping[str, Any]], str] = lambda _: "."
    environment_builder: Callable[[Mapping[str, Any]], Mapping[str, str]] = lambda _: {}
    dynamic_lock_keys_builder: Callable[[Mapping[str, Any]], tuple[str, ...]] = lambda _: ()
    runtime_artifacts: tuple[RuntimeArtifactMount, ...] = ()
    stdout_limit_bytes: int = 1_048_576
    stderr_limit_bytes: int = 1_048_576
    deadline_ms: int = 30_000

    def validate_definition(self) -> None:
        if not self.capability_id or self.schema_version < 1:
            raise ValueError("invalid capability identity")
        if not isinstance(self.parameter_schema, Mapping):
            raise ValueError("parameter_schema is required")
        self.executable_identity.validate()
        if self.executable_identity.execution_form != "direct_program":
            raise ValueError("PI-N3 generic interpreter executable is forbidden")
        if not _IMAGE_RE.fullmatch(self.execution_image_id):
            raise ValueError("execution image must be a digest-pinned reviewed identity")
        if not self.executable_path.startswith("/") or self.executable_path == "/":
            raise ValueError("immutable-image executable path is required")
        parts = self.executable_path.split("/")[1:]
        if any(part in ("", ".", "..") for part in parts) or "\x00" in self.executable_path:
            raise ValueError("invalid immutable-image executable path")
        if self.executable_path == "/workspace" or self.executable_path.startswith("/workspace/"):
            raise ValueError("executable may not come from writable workspace")
        if not self.resource_policy_id:
            raise ValueError("resource policy identity is required")
        if not self.argv_template:
            raise ValueError("argv_template is required")
        if self.argv_template[0] != self.executable_path:
            raise ValueError("argv_template[0] must equal immutable executable_path")
        if not self.filesystem_policy:
            raise ValueError("filesystem_policy is required")
        if self.network_policy != "deny":
            raise ValueError("PI-N3 network_policy must be deny")
        targets: list[str] = []
        for artifact in self.runtime_artifacts:
            artifact.validate()
            for prior in targets:
                if (
                    artifact.target_path == prior
                    or artifact.target_path.startswith(prior + "/")
                    or prior.startswith(artifact.target_path + "/")
                ):
                    raise ValueError("runtime artifact target paths must be unique non-ancestors")
            targets.append(artifact.target_path)
        if self.stdout_limit_bytes < 0 or self.stderr_limit_bytes < 0 or self.deadline_ms <= 0:
            raise ValueError("invalid capability resource bounds")


class CapabilityRegistry:
    def __init__(self, definitions: tuple[CapabilityDefinition, ...]) -> None:
        for definition in definitions:
            definition.validate_definition()
        self._definitions = {(d.capability_id, d.schema_version): d for d in definitions}
        if len(self._definitions) != len(definitions):
            raise ValueError("duplicate capability definition")

    def runtime_artifacts(self, capability_id: str, schema_version: int) -> tuple[RuntimeArtifactMount, ...]:
        definition = self._definitions.get((capability_id, schema_version))
        if definition is None:
            raise KernelError(ErrorCode.UNSUPPORTED_CAPABILITY, "capability/version is not registered")
        return definition.runtime_artifacts

    def build_plan(
        self,
        *,
        operation_id: str,
        execution_workspace_ref: str,
        workspace_binding_generation: int,
        capability_id: str,
        capability_schema_version: int,
        typed_parameters: Mapping[str, Any],
        stdin_descriptor: StdinDescriptor,
        authorized_mount_identities: tuple[str, ...] = (),
    ) -> ProcessPlan:
        definition = self._definitions.get((capability_id, capability_schema_version))
        if definition is None:
            raise KernelError(ErrorCode.UNSUPPORTED_CAPABILITY, "capability/version is not registered")
        canonical = dict(definition.parameter_validator(dict(typed_parameters)))
        argv = tuple(definition.argv_builder(canonical))
        if not argv:
            raise KernelError(ErrorCode.POLICY_REJECTED, "argv cannot be empty")
        _validate_argv_against_template(definition.argv_template, argv, canonical)
        if argv[0] != definition.executable_path:
            raise KernelError(ErrorCode.POLICY_REJECTED, "argv[0] must equal immutable executable_path")
        plan = ProcessPlan(
            operation_id=operation_id,
            execution_workspace_ref=execution_workspace_ref,
            workspace_binding_generation=workspace_binding_generation,
            capability_id=capability_id,
            capability_schema_version=capability_schema_version,
            canonical_typed_parameters=canonical,
            executable_identity=definition.executable_identity,
            execution_image_id=definition.execution_image_id,
            executable_path=definition.executable_path,
            resource_policy_id=definition.resource_policy_id,
            argv=argv,
            cwd_ref=definition.cwd_builder(canonical),
            environment=dict(definition.environment_builder(canonical)),
            authorized_mount_identities=tuple(
                sorted(set(authorized_mount_identities) | {a.mount_identity for a in definition.runtime_artifacts})
            ),
            stdin_descriptor=stdin_descriptor,
            stdout_limit_bytes=definition.stdout_limit_bytes,
            stderr_limit_bytes=definition.stderr_limit_bytes,
            deadline_ms=definition.deadline_ms,
            containment_policy_version="pi-n3-direct-crun-rev008-v1",
            network_policy_version="deny-v1",
            effect_class=definition.effect_class,
            replay_class=definition.replay_class,
            shared_resource_lock_keys=tuple(
                sorted(set(definition.resource_lock_keys) | set(definition.dynamic_lock_keys_builder(canonical)))
            ),
        )
        return plan.with_digest()


__all__ = ["CapabilityDefinition", "CapabilityRegistry"]