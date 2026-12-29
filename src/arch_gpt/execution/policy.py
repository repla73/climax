from __future__ import annotations

from types import MappingProxyType
from typing import Iterable

from jsonschema import Draft202012Validator

from .model import PublicCapability, TrustedExecutionContext


class ExecutionPolicyError(ValueError):
    pass


class PublicCapabilityPolicy:
    """Closed public capability allowlist above the frozen native-kernel registry."""

    def __init__(self, capabilities: Iterable[PublicCapability]) -> None:
        mapping: dict[tuple[str, int], PublicCapability] = {}
        for capability in capabilities:
            key = (capability.capability_id, capability.capability_schema_version)
            if key in mapping:
                raise ExecutionPolicyError("duplicate public capability identity")
            schema = dict(capability.typed_parameters_schema)
            Draft202012Validator.check_schema(schema)
            mapping[key] = capability
        self._capabilities = MappingProxyType(mapping)

    def list_capabilities(
        self,
        context: TrustedExecutionContext,
        allowed: frozenset[tuple[str, int]] | None = None,
    ) -> tuple[dict[str, object], ...]:
        _require_context(context)
        keys = sorted(self._capabilities)
        if allowed is not None:
            keys = [key for key in keys if key in allowed]
        return tuple(self._capabilities[key].public_descriptor() for key in keys)

    def require(
        self,
        context: TrustedExecutionContext,
        capability_id: str,
        capability_schema_version: int,
        typed_parameters: object,
    ) -> PublicCapability:
        _require_context(context)
        try:
            capability = self._capabilities[(capability_id, capability_schema_version)]
        except KeyError as exc:
            raise ExecutionPolicyError("capability is not in the public execution allowlist") from exc
        errors = sorted(
            Draft202012Validator(dict(capability.typed_parameters_schema)).iter_errors(typed_parameters),
            key=lambda error: list(error.absolute_path),
        )
        if errors:
            raise ExecutionPolicyError("typed parameters failed the reviewed capability schema")
        return capability


def _require_context(context: TrustedExecutionContext) -> None:
    if not isinstance(context, TrustedExecutionContext):
        raise ExecutionPolicyError("trusted execution context is required")
    if "arch-gpt.execute" not in context.granted_scopes:
        raise ExecutionPolicyError("execution scope is absent")


__all__ = ["ExecutionPolicyError", "PublicCapabilityPolicy"]
