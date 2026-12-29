from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Mapping


@dataclass(frozen=True, slots=True)
class TrustedExecutionContext:
    principal_id: str
    connector_id: str
    ingress_id: str
    issuer: str
    resource_audience: str
    granted_scopes: frozenset[str]
    principal_epoch: int
    connector_epoch: int
    ingress_epoch: int
    token_id_digest: str | None = None


@dataclass(frozen=True, slots=True)
class PublicCapability:
    capability_id: str
    capability_schema_version: int
    effect_class: str
    replay_class: str
    policy_id: str
    policy_digest: str
    description: str
    typed_parameters_schema: Mapping[str, Any]

    def __post_init__(self) -> None:
        if not self.capability_id or len(self.capability_id) > 128:
            raise ValueError("invalid public capability id")
        if not 1 <= self.capability_schema_version <= 2**31 - 1:
            raise ValueError("invalid public capability schema version")
        if self.effect_class not in {"read_only", "state_changing"}:
            raise ValueError("invalid public capability effect class")
        if self.replay_class not in {"replay_never", "replay_safe_proven"}:
            raise ValueError("invalid public capability replay class")
        if not self.policy_id or len(self.policy_id) > 128:
            raise ValueError("invalid public capability policy id")
        if len(self.policy_digest) != 64 or any(c not in "0123456789abcdef" for c in self.policy_digest):
            raise ValueError("invalid public capability policy digest")
        if not self.description or len(self.description) > 512:
            raise ValueError("invalid public capability description")
        if not isinstance(self.typed_parameters_schema, Mapping):
            raise ValueError("typed parameter schema must be an object")
        object.__setattr__(self, "typed_parameters_schema", MappingProxyType(dict(self.typed_parameters_schema)))

    def public_descriptor(self) -> dict[str, Any]:
        return {
            "capability_id": self.capability_id,
            "capability_schema_version": self.capability_schema_version,
            "effect_class": self.effect_class,
            "replay_class": self.replay_class,
            "policy_id": self.policy_id,
            "policy_digest": self.policy_digest,
            "description": self.description,
            "typed_parameters_schema": dict(self.typed_parameters_schema),
        }


def canonical_request_digest(
    *,
    workspace_id: str,
    workspace_generation: int,
    capability_id: str,
    capability_schema_version: int,
    typed_parameters: Mapping[str, Any],
) -> str:
    payload = {
        "workspace_id": workspace_id,
        "workspace_generation": workspace_generation,
        "capability_id": capability_id,
        "capability_schema_version": capability_schema_version,
        "typed_parameters": typed_parameters,
        "stdin": {"mode": "none"},
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def digest_sensitive_identifier(value: str | None) -> str | None:
    if value is None:
        return None
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


__all__ = [
    "PublicCapability",
    "TrustedExecutionContext",
    "canonical_request_digest",
    "digest_sensitive_identifier",
]
