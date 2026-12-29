"""Strict repository-only P1-05 security and private-connectivity profile."""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

PROFILE_PATH = "profiles/security/read-only.json"
MAX_PROFILE_BYTES = 32_768
_RESERVED_PORT_MIN = 8_778
_RESERVED_PORT_MAX = 8_878


class SecurityProfileError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class SecurityProfile:
    profile_version: str
    activation_state: str
    required_scope: str
    maximum_request_bytes: int
    maximum_response_bytes: int
    requests_per_window: int
    window_seconds: int
    maximum_sessions: int
    session_idle_ttl_seconds: int
    maximum_runtime_workers: int
    maximum_event_bytes: int
    metadata_retention_days: int
    security_retention_days: int
    audit_fail_closed: bool
    connectivity_provider: str
    backend_bind: str
    service_port: int | None
    public_ingress: bool
    funnel_enabled: bool
    nginx_changes: bool
    tunnel_configured: bool
    deployed: bool
    resource_uri: str | None
    authorization_servers: tuple[str, ...]

    @classmethod
    def load(cls, root: Path, relative_path: str = PROFILE_PATH) -> "SecurityProfile":
        if relative_path != PROFILE_PATH:
            raise SecurityProfileError("security profile path is fixed")
        path = root / relative_path
        try:
            if path.is_symlink() or not path.is_file():
                raise SecurityProfileError("security profile must be a non-symlink regular file")
            raw = path.read_bytes()
        except OSError as exc:
            raise SecurityProfileError("unable to read security profile") from exc
        if len(raw) > MAX_PROFILE_BYTES:
            raise SecurityProfileError("security profile exceeds size bound")
        payload = _load_object(raw, path)
        expected = {
            "schema_version",
            "profile_version",
            "activation_state",
            "authorization",
            "limits",
            "audit",
            "private_connectivity",
        }
        if set(payload) != expected:
            raise SecurityProfileError("security profile fields are not exact")
        authorization = _object(payload, "authorization")
        limits = _object(payload, "limits")
        audit = _object(payload, "audit")
        connectivity = _object(payload, "private_connectivity")
        _exact_keys(authorization, {"required_scope", "resource_uri", "authorization_servers"}, "authorization")
        _exact_keys(limits, {"maximum_request_bytes", "maximum_response_bytes", "requests_per_window", "window_seconds", "maximum_sessions", "session_idle_ttl_seconds", "maximum_runtime_workers"}, "limits")
        _exact_keys(audit, {"maximum_event_bytes", "metadata_retention_days", "security_retention_days", "fail_closed", "raw_request_bodies", "raw_response_bodies", "authorization_tokens", "raw_prompts", "full_transcripts", "hash_chain"}, "audit")
        _exact_keys(connectivity, {"provider", "backend_bind", "service_port", "public_ingress", "funnel_enabled", "nginx_changes", "reserved_ports", "tunnel_configured", "deployed"}, "private_connectivity")
        if any(_boolean(audit, key) for key in ("raw_request_bodies", "raw_response_bodies", "authorization_tokens", "raw_prompts", "full_transcripts")):
            raise SecurityProfileError("audit profile permits sensitive content")
        if _string(audit, "hash_chain") != "sha256" or _string(connectivity, "reserved_ports") != "8778-8878":
            raise SecurityProfileError("audit hash or reserved-port declaration drifted")
        profile = cls(
            profile_version=_string(payload, "profile_version"),
            activation_state=_string(payload, "activation_state"),
            required_scope=_string(authorization, "required_scope"),
            maximum_request_bytes=_integer(limits, "maximum_request_bytes"),
            maximum_response_bytes=_integer(limits, "maximum_response_bytes"),
            requests_per_window=_integer(limits, "requests_per_window"),
            window_seconds=_integer(limits, "window_seconds"),
            maximum_sessions=_integer(limits, "maximum_sessions"),
            session_idle_ttl_seconds=_integer(limits, "session_idle_ttl_seconds"),
            maximum_runtime_workers=_integer(limits, "maximum_runtime_workers"),
            maximum_event_bytes=_integer(audit, "maximum_event_bytes"),
            metadata_retention_days=_integer(audit, "metadata_retention_days"),
            security_retention_days=_integer(audit, "security_retention_days"),
            audit_fail_closed=_boolean(audit, "fail_closed"),
            connectivity_provider=_string(connectivity, "provider"),
            backend_bind=_string(connectivity, "backend_bind"),
            service_port=_optional_integer(connectivity, "service_port"),
            public_ingress=_boolean(connectivity, "public_ingress"),
            funnel_enabled=_boolean(connectivity, "funnel_enabled"),
            nginx_changes=_boolean(connectivity, "nginx_changes"),
            tunnel_configured=_boolean(connectivity, "tunnel_configured"),
            deployed=_boolean(connectivity, "deployed"),
            resource_uri=_optional_string(authorization, "resource_uri"),
            authorization_servers=tuple(_string_list(authorization, "authorization_servers")),
        )
        profile.validate()
        return profile

    def validate(self) -> None:
        if self.profile_version != "1.0.0" or self.activation_state != "repository_only_unconfigured":
            raise SecurityProfileError("expected the unconfigured repository security profile v1.0.0")
        if self.required_scope != "arch-gpt.read":
            raise SecurityProfileError("required scope drifted")
        if self.resource_uri is not None or self.authorization_servers:
            raise SecurityProfileError("repository profile must not contain live OAuth endpoints")
        if self.maximum_request_bytes != 1_048_576 or self.maximum_response_bytes != 1_048_576:
            raise SecurityProfileError("request or response bound drifted")
        if self.requests_per_window != 60 or self.window_seconds != 60:
            raise SecurityProfileError("reference rate limit drifted")
        if self.maximum_sessions != 1024 or self.session_idle_ttl_seconds != 1800:
            raise SecurityProfileError("session lifecycle bounds drifted")
        if self.maximum_runtime_workers != 1:
            raise SecurityProfileError("security runtime must use exactly one worker")
        if self.maximum_event_bytes != 8_192:
            raise SecurityProfileError("audit event bound drifted")
        if self.metadata_retention_days != 90 or self.security_retention_days != 365:
            raise SecurityProfileError("reference retention values drifted")
        if not self.audit_fail_closed:
            raise SecurityProfileError("audit must fail closed")
        if self.connectivity_provider != "openai_secure_mcp_tunnel":
            raise SecurityProfileError("private connectivity provider drifted")
        if self.backend_bind not in {"127.0.0.1", "::1"}:
            raise SecurityProfileError("backend must bind only to loopback")
        if self.service_port is not None:
            if not 1 <= self.service_port <= 65_535:
                raise SecurityProfileError("invalid service port")
            if _RESERVED_PORT_MIN <= self.service_port <= _RESERVED_PORT_MAX:
                raise SecurityProfileError("SECONDARY-reserved port is forbidden")
        if any((self.public_ingress, self.funnel_enabled, self.nginx_changes, self.tunnel_configured, self.deployed)):
            raise SecurityProfileError("repository profile activates forbidden connectivity state")

    def validate_runtime_binding(
        self,
        *,
        backend_bind: str,
        service_port: int,
        provider: str,
        public_ingress: bool,
        funnel_enabled: bool,
        nginx_changes: bool,
        runtime_workers: int = 1,
    ) -> None:
        if backend_bind not in {"127.0.0.1", "::1"}:
            raise SecurityProfileError("runtime backend binding must remain loopback-only")
        if provider != self.connectivity_provider:
            raise SecurityProfileError("unreviewed private connectivity provider")
        if not 1 <= service_port <= 65_535 or _RESERVED_PORT_MIN <= service_port <= _RESERVED_PORT_MAX:
            raise SecurityProfileError("runtime service port is invalid or reserved")
        if runtime_workers != self.maximum_runtime_workers:
            raise SecurityProfileError("runtime worker count must equal the reviewed single-worker bound")
        if public_ingress or funnel_enabled or nginx_changes:
            raise SecurityProfileError("public ingress, Funnel and Nginx changes are forbidden")


def _load_object(raw: bytes, path: Path) -> dict[str, Any]:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise SecurityProfileError(f"duplicate JSON member in {path}: {key}")
            result[key] = value
        return result

    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs)
    except SecurityProfileError:
        raise
    except Exception as exc:
        raise SecurityProfileError("invalid security profile JSON") from exc
    if not isinstance(value, dict):
        raise SecurityProfileError("security profile root must be an object")
    return value


def _exact_keys(parent: dict[str, Any], expected: set[str], name: str) -> None:
    if set(parent) != expected:
        raise SecurityProfileError(f"{name} fields are not exact")


def _object(parent: dict[str, Any], key: str) -> dict[str, Any]:
    value = parent.get(key)
    if not isinstance(value, dict):
        raise SecurityProfileError(f"{key} must be an object")
    return value


def _string(parent: dict[str, Any], key: str) -> str:
    value = parent.get(key)
    if not isinstance(value, str) or not value:
        raise SecurityProfileError(f"{key} must be a non-empty string")
    return value


def _optional_string(parent: dict[str, Any], key: str) -> str | None:
    value = parent.get(key)
    if value is not None and (not isinstance(value, str) or not value):
        raise SecurityProfileError(f"{key} must be null or a non-empty string")
    return value


def _integer(parent: dict[str, Any], key: str) -> int:
    value = parent.get(key)
    if not isinstance(value, int) or isinstance(value, bool):
        raise SecurityProfileError(f"{key} must be an integer")
    return value


def _optional_integer(parent: dict[str, Any], key: str) -> int | None:
    value = parent.get(key)
    if value is not None and (not isinstance(value, int) or isinstance(value, bool)):
        raise SecurityProfileError(f"{key} must be null or an integer")
    return value


def _boolean(parent: dict[str, Any], key: str) -> bool:
    value = parent.get(key)
    if not isinstance(value, bool):
        raise SecurityProfileError(f"{key} must be a boolean")
    return value


def _string_list(parent: dict[str, Any], key: str) -> list[str]:
    value = parent.get(key)
    if not isinstance(value, list) or any(not isinstance(item, str) or not item for item in value):
        raise SecurityProfileError(f"{key} must be a list of non-empty strings")
    return value


__all__ = ["MAX_PROFILE_BYTES", "PROFILE_PATH", "SecurityProfile", "SecurityProfileError"]
