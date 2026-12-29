"""Validated registries for predeclared operations and narrow commands."""
from __future__ import annotations

import json
from types import MappingProxyType
from typing import Any, Mapping, Sequence

from arch_gpt.adapters.registry import ContractProfileValidator, RegistryError

from .models import (
    NarrowCommand,
    OperationDefinition,
    OperationExecution,
    OperationHandler,
)

REQUIRED_QUALITY_GATES = frozenset(
    {
        "repository_allowlisted",
        "exact_head_bound",
        "evidence_provenance",
        "unchanged_head_before_state_change",
    }
)
FORBIDDEN_OUTPUT_KEYS = frozenset(
    {
        "raw_content",
        "raw_log",
        "prompt",
        "transcript",
        "credential",
        "token",
        "session_id",
    }
)


def _freeze_json(value: Any) -> Any:
    """Recursively freeze validated JSON-like profile state."""
    if isinstance(value, Mapping):
        return MappingProxyType({key: _freeze_json(child) for key, child in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze_json(child) for child in value)
    return value


class ReusableOperationRegistry:
    """Trusted profile registry; no runtime discovery or caller-provided mutation."""

    def __init__(self, validator: ContractProfileValidator) -> None:
        self._validator = validator
        self._operations: dict[str, OperationDefinition] = {}
        self._profile_ids: set[str] = set()

    @property
    def operation_ids(self) -> frozenset[str]:
        return frozenset(self._operations)

    def definition(self, operation_id: str) -> OperationDefinition:
        definition = self._operations.get(operation_id)
        if definition is None:
            raise RegistryError("unsupported_operation", "operation is not registered")
        return definition

    def register(
        self,
        profile: Mapping[str, Any],
        handler: OperationHandler,
    ) -> OperationDefinition:
        self._validate(profile)
        operation_id = profile["operation_id"]
        profile_id = profile["profile_id"]
        if operation_id in self._operations or profile_id in self._profile_ids:
            raise RegistryError(
                "execution_conflict",
                "reusable operation or profile is already registered",
            )
        if profile["authority_effect"] not in {"none", "read_only_observation"}:
            raise RegistryError(
                "forbidden",
                "reusable operations must be read-only",
            )
        allowed_tools = set(profile["allowed_tools"])
        step_tools = {step["tool"] for step in profile["steps"]}
        if not step_tools.issubset(allowed_tools):
            raise RegistryError(
                "authority_unverified",
                "operation step references a tool outside allowed_tools",
            )
        if profile["discovery_policy"] != "predeclared_profile_first":
            raise RegistryError(
                "forbidden",
                "read-only operations cannot discover tools at runtime",
            )
        if not REQUIRED_QUALITY_GATES.issubset(profile["quality_gates"]):
            raise RegistryError(
                "authority_unverified",
                "operation profile lacks mandatory quality gates",
            )
        definition = OperationDefinition(profile=_freeze_json(profile), handler=handler)
        self._operations[operation_id] = definition
        self._profile_ids.add(profile_id)
        return definition

    def execute(
        self,
        operation_id: str,
        inputs: Mapping[str, Any],
        *,
        platform_id: str,
        adapter_version: str,
    ) -> OperationExecution:
        definition = self.definition(operation_id)
        profile = definition.profile
        compatible_adapter = profile["compatibility_key"]["adapter_version"]
        if compatible_adapter is not None and compatible_adapter != adapter_version:
            raise RegistryError(
                "stale_subject",
                "operation profile is incompatible with the adapter version",
            )

        expected = set(profile["required_inputs"])
        supplied = set(inputs)
        if expected - supplied:
            raise RegistryError("invalid_request", "required operation input is missing")
        if supplied - expected:
            raise RegistryError("invalid_request", "unexpected operation input was supplied")

        result = definition.handler(dict(inputs))
        expected_calls = len(profile["steps"])
        if result.reader_calls != expected_calls:
            raise RegistryError(
                "authority_unverified",
                "actual reader calls did not match the reviewed operation budget",
            )
        self._assert_bounded_output(result.data)
        expected_outputs = set(profile["evidence_projection"]["default_fields"])
        if set(result.data) != expected_outputs:
            raise RegistryError(
                "authority_unverified",
                "handler output does not match the compact evidence projection",
            )

        provenance = self._deduplicate_provenance(result.provenance)
        if len(provenance) > profile["evidence_projection"]["max_items"]:
            raise RegistryError(
                "authority_unverified",
                "operation provenance exceeded the profile item bound",
            )
        rendered = json.dumps(
            {"data": result.data, "provenance": provenance},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )
        if len(rendered) > profile["evidence_projection"]["max_chars"]:
            raise RegistryError(
                "authority_unverified",
                "operation output exceeded the profile character bound",
            )
        return OperationExecution(
            schema_version="1.0",
            platform_id=platform_id,
            adapter_version=adapter_version,
            profile_id=profile["profile_id"],
            profile_version=profile["profile_version"],
            operation_id=operation_id,
            data=dict(result.data),
            provenance=provenance,
            reader_calls=result.reader_calls,
        )

    def snapshot(self) -> tuple[Mapping[str, Any], ...]:
        return tuple(
            self._operations[key].profile for key in sorted(self._operations)
        )

    def _validate(self, profile: Mapping[str, Any]) -> None:
        try:
            self._validator.validate(
                "schemas/v1/reusable-operation-profile.schema.json",
                profile,
                request=False,
            )
        except Exception as exc:
            code = getattr(exc, "code", "invalid_request")
            raise RegistryError(code, "operation profile failed contract validation") from exc

    @classmethod
    def _assert_bounded_output(cls, value: Any) -> None:
        if isinstance(value, Mapping):
            for key, child in value.items():
                if key in FORBIDDEN_OUTPUT_KEYS:
                    raise RegistryError(
                        "forbidden",
                        "operation output contains a forbidden field",
                    )
                cls._assert_bounded_output(child)
        elif isinstance(value, (list, tuple)):
            for child in value:
                cls._assert_bounded_output(child)

    @staticmethod
    def _deduplicate_provenance(
        values: Sequence[Mapping[str, Any]],
    ) -> tuple[Mapping[str, Any], ...]:
        seen: set[tuple[Any, ...]] = set()
        result: list[Mapping[str, Any]] = []
        for value in values:
            key = (
                value.get("repository"),
                value.get("commit_sha"),
                value.get("path"),
                value.get("sha256"),
            )
            if key in seen:
                continue
            seen.add(key)
            result.append(dict(value))
        return tuple(result)


class NarrowCommandRegistry:
    """Validated narrow commands; no shell, prompt, or tool-discovery surface."""

    def __init__(self, validator: ContractProfileValidator) -> None:
        self._validator = validator
        self._commands: dict[str, NarrowCommand] = {}

    def load(
        self,
        payload: Mapping[str, Any],
        *,
        operations: ReusableOperationRegistry,
    ) -> None:
        try:
            self._validator.validate(
                "schemas/v1/narrow-command-profile.schema.json",
                payload,
                request=False,
            )
        except Exception as exc:
            code = getattr(exc, "code", "invalid_request")
            raise RegistryError(code, "narrow command profile failed validation") from exc
        if payload["discovery_allowed"] or payload["runtime_installation_required"]:
            raise RegistryError(
                "forbidden",
                "read-only command profiles cannot enable discovery or installation",
            )

        platform_id = payload["platform_id"]
        for item in payload["commands"]:
            command_id = item["command_id"]
            operation_id = item["operation_id"]
            if command_id in self._commands:
                raise RegistryError("execution_conflict", "command is already registered")
            definition = operations.definition(operation_id)
            profile = definition.profile
            if tuple(item["input_fields"]) != tuple(profile["required_inputs"]):
                raise RegistryError(
                    "authority_unverified",
                    "command inputs do not match the operation profile",
                )
            if tuple(item["output_fields"]) != tuple(
                profile["evidence_projection"]["default_fields"]
            ):
                raise RegistryError(
                    "authority_unverified",
                    "command outputs do not match the compact evidence projection",
                )
            if item["max_reader_calls"] != len(profile["steps"]):
                raise RegistryError(
                    "authority_unverified",
                    "command reader-call bound does not match the operation steps",
                )
            if item["write_allowed"]:
                raise RegistryError("forbidden", "narrow commands cannot permit writes")
            self._commands[command_id] = NarrowCommand(
                command_id=command_id,
                platform_id=platform_id,
                operation_id=operation_id,
                input_fields=tuple(item["input_fields"]),
                output_fields=tuple(item["output_fields"]),
                max_reader_calls=item["max_reader_calls"],
            )

    def resolve(self, command_id: str) -> NarrowCommand:
        command = self._commands.get(command_id)
        if command is None:
            raise RegistryError("unsupported_operation", "command is not registered")
        return command

    def snapshot(self) -> tuple[NarrowCommand, ...]:
        return tuple(self._commands[key] for key in sorted(self._commands))


__all__ = ["NarrowCommandRegistry", "ReusableOperationRegistry"]
