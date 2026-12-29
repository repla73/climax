"""Platform-neutral adapter registry for undeployed read-only integrations."""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, Mapping, Protocol

STATE_CHANGING_CAPABILITIES = frozenset(
    {"dispatch_task", "cancel_execution", "stream_events"}
)
MAX_PROFILE_BYTES = 100_000


class RegistryError(RuntimeError):
    """A bounded adapter/operation registry failure."""

    def __init__(self, code: str, message: str, retryable: bool = False) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.retryable = retryable

    def __str__(self) -> str:
        return f"{self.code}: {self.message}"


class ContractProfileValidator(Protocol):
    """The existing schema validator surface used by P1-02."""

    def validate(
        self,
        schema_path: str,
        payload: Mapping[str, Any],
        *,
        request: bool,
    ) -> None: ...


@dataclass(frozen=True, slots=True)
class AdapterRegistration:
    """One validated, non-dynamic adapter registration."""

    registration_id: str
    platform_id: str
    adapter_version: str
    capabilities: Mapping[str, bool]
    operation_ids: frozenset[str]
    runtime_configured: bool
    status_source: str | None
    authoritative: bool
    activation: str
    manual_fallback: str | None


class AdapterRegistry:
    """In-memory registry populated only from trusted local profiles."""

    def __init__(self, validator: ContractProfileValidator) -> None:
        self._validator = validator
        self._adapters: dict[str, AdapterRegistration] = {}

    def register(
        self,
        payload: Mapping[str, Any],
        *,
        available_operations: frozenset[str],
    ) -> AdapterRegistration:
        self._validate("schemas/v1/adapter-registration.schema.json", payload)
        capability = payload["capability_profile"]
        platform_id = capability["platform_id"]
        operation_ids = frozenset(payload["operation_ids"])
        runtime = payload["runtime_binding"]

        if platform_id in self._adapters:
            raise RegistryError("execution_conflict", "platform is already registered")
        if not operation_ids:
            raise RegistryError("invalid_request", "adapter has no reusable operations")
        unknown = operation_ids - available_operations
        if unknown:
            raise RegistryError(
                "unsupported_operation",
                "adapter references unavailable reusable operations",
            )

        capabilities = dict(capability["capabilities"])
        if any(capabilities[name] for name in STATE_CHANGING_CAPABILITIES):
            raise RegistryError(
                "forbidden",
                "read-only adapters cannot enable state changes",
            )
        if capability["authorization_mode"] != "none_read_only":
            raise RegistryError(
                "forbidden",
                "read-only adapters require none_read_only authorization mode",
            )
        if not capabilities["retrieve_evidence"]:
            raise RegistryError(
                "unsupported_operation",
                "adapter must declare retrieve_evidence",
            )
        if capabilities["read_status"] and runtime["status_source"] is None:
            raise RegistryError(
                "authority_unverified",
                "read_status requires an independently declared status source",
            )
        if not runtime["configured"]:
            if runtime["status_source"] is not None or runtime["authoritative"]:
                raise RegistryError(
                    "authority_unverified",
                    "unconfigured runtime cannot declare authority or a status source",
                )
            if runtime["activation"] != "library_only":
                raise RegistryError(
                    "forbidden",
                    "unconfigured adapter must remain library_only",
                )

        registration = AdapterRegistration(
            registration_id=payload["registration_id"],
            platform_id=platform_id,
            adapter_version=capability["adapter_version"],
            capabilities=MappingProxyType(capabilities),
            operation_ids=operation_ids,
            runtime_configured=runtime["configured"],
            status_source=runtime["status_source"],
            authoritative=runtime["authoritative"],
            activation=runtime["activation"],
            manual_fallback=capability["manual_fallback"],
        )
        self._adapters[platform_id] = registration
        return registration

    def resolve(self, platform_id: str, operation_id: str) -> AdapterRegistration:
        adapter = self._adapters.get(platform_id)
        if adapter is None:
            raise RegistryError("not_found", "platform adapter is not registered")
        if operation_id not in adapter.operation_ids:
            raise RegistryError(
                "unsupported_operation",
                "operation is not exposed by the selected adapter",
            )
        return adapter

    def snapshot(self) -> tuple[AdapterRegistration, ...]:
        return tuple(self._adapters[key] for key in sorted(self._adapters))

    def _validate(self, schema_path: str, payload: Mapping[str, Any]) -> None:
        try:
            self._validator.validate(schema_path, payload, request=False)
        except Exception as exc:
            code = getattr(exc, "code", "invalid_request")
            raise RegistryError(code, "adapter profile failed contract validation") from exc


BUILTIN_ADAPTER_PROFILE = Path("profiles/adapters/climax.read-only.json")


def load_json_object(path: Path) -> dict[str, Any]:
    """Load one bounded regular profile file with duplicate rejection."""

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise RegistryError(
                    "authority_unverified",
                    f"duplicate JSON member in profile: {key}",
                )
            result[key] = value
        return result

    try:
        if path.is_symlink():
            raise RegistryError(
                "authority_unverified", "profile path must not be a symlink"
            )
        if not path.is_file():
            raise RegistryError("not_found", "profile is not a regular file")
        raw = path.read_bytes()
    except RegistryError:
        raise
    except OSError as exc:
        raise RegistryError("not_found", "profile could not be read") from exc
    if len(raw) > MAX_PROFILE_BYTES:
        raise RegistryError("authority_unverified", "profile exceeded the size limit")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs)
    except RegistryError:
        raise
    except Exception as exc:
        raise RegistryError("authority_unverified", "profile was not valid UTF-8 JSON") from exc
    if not isinstance(value, dict):
        raise RegistryError("authority_unverified", "profile root must be an object")
    return value
