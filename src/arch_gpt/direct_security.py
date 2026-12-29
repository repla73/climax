"""Strict inactive security limits for the Descope direct profile."""
from __future__ import annotations

import json
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

PROFILE_PATH = "profiles/security/descope-direct-read-only.json"
MAX_PROFILE_BYTES = 65_536


class DirectSecurityProfileError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class DirectSecurityProfile:
    profile_id: str
    activation_state: str
    allowed_origins: tuple[str, ...]
    maximum_request_bytes: int
    maximum_response_bytes: int
    requests_per_window: int
    window_seconds: int
    maximum_sessions: int
    session_idle_ttl_seconds: int
    maximum_event_bytes: int
    metadata_retention_days: int
    security_retention_days: int
    audit_fail_closed: bool
    provider: str
    backend_bind: str
    service_port: int
    runtime_workers: int
    public_ingress: bool
    nginx_changes: bool
    deployed: bool

    @classmethod
    def load(cls, root: Path, relative_path: str = PROFILE_PATH) -> "DirectSecurityProfile":
        if relative_path != PROFILE_PATH:
            raise DirectSecurityProfileError("direct security profile path is fixed")
        root = root.resolve(strict=True)
        path = root / relative_path
        try:
            metadata = path.lstat()
        except OSError as exc:
            raise DirectSecurityProfileError("direct security profile is missing") from exc
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
            raise DirectSecurityProfileError("direct security profile must be a regular non-symlink file")
        if not path.resolve(strict=True).is_relative_to(root):
            raise DirectSecurityProfileError("direct security profile escaped runtime root")
        raw = path.read_bytes()
        if len(raw) > MAX_PROFILE_BYTES:
            raise DirectSecurityProfileError("direct security profile exceeds size bound")
        try:
            payload = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs)
        except DirectSecurityProfileError:
            raise
        except Exception as exc:
            raise DirectSecurityProfileError("direct security profile is invalid JSON") from exc
        if not isinstance(payload, dict) or set(payload) != {
            "schema_version", "profile_id", "activation_state", "http", "sessions", "audit", "connectivity"
        }:
            raise DirectSecurityProfileError("direct security profile fields are not exact")
        http = _object(payload, "http")
        sessions = _object(payload, "sessions")
        audit = _object(payload, "audit")
        connectivity = _object(payload, "connectivity")
        _exact_keys(http, {"allowed_origins", "maximum_request_bytes", "maximum_response_bytes", "requests_per_window", "window_seconds"}, "http")
        _exact_keys(sessions, {"maximum_sessions", "idle_ttl_seconds"}, "sessions")
        _exact_keys(
            audit,
            {
                "maximum_event_bytes", "metadata_retention_days", "security_retention_days", "fail_closed",
                "raw_request_bodies", "raw_response_bodies", "authorization_tokens", "raw_prompts",
                "full_transcripts", "hash_chain"
            },
            "audit",
        )
        _exact_keys(
            connectivity,
            {
                "provider", "backend_bind", "service_port", "runtime_workers", "public_ingress",
                "nginx_changes", "deployed", "reserved_ports"
            },
            "connectivity",
        )
        if payload.get("schema_version") != "1.0":
            raise DirectSecurityProfileError("direct security schema version drifted")
        if any(_boolean(audit, key) for key in ("raw_request_bodies", "raw_response_bodies", "authorization_tokens", "raw_prompts", "full_transcripts")):
            raise DirectSecurityProfileError("direct audit profile permits sensitive content")
        if _string(audit, "hash_chain") != "sha256" or _string(connectivity, "reserved_ports") != "8778-8878":
            raise DirectSecurityProfileError("audit hash or SECONDARY boundary drifted")
        profile = cls(
            profile_id=_string(payload, "profile_id"),
            activation_state=_string(payload, "activation_state"),
            allowed_origins=tuple(_string_list(http, "allowed_origins")),
            maximum_request_bytes=_integer(http, "maximum_request_bytes"),
            maximum_response_bytes=_integer(http, "maximum_response_bytes"),
            requests_per_window=_integer(http, "requests_per_window"),
            window_seconds=_integer(http, "window_seconds"),
            maximum_sessions=_integer(sessions, "maximum_sessions"),
            session_idle_ttl_seconds=_integer(sessions, "idle_ttl_seconds"),
            maximum_event_bytes=_integer(audit, "maximum_event_bytes"),
            metadata_retention_days=_integer(audit, "metadata_retention_days"),
            security_retention_days=_integer(audit, "security_retention_days"),
            audit_fail_closed=_boolean(audit, "fail_closed"),
            provider=_string(connectivity, "provider"),
            backend_bind=_string(connectivity, "backend_bind"),
            service_port=_integer(connectivity, "service_port"),
            runtime_workers=_integer(connectivity, "runtime_workers"),
            public_ingress=_boolean(connectivity, "public_ingress"),
            nginx_changes=_boolean(connectivity, "nginx_changes"),
            deployed=_boolean(connectivity, "deployed"),
        )
        profile.validate()
        return profile

    def validate(self) -> None:
        if self.profile_id != "arch-gpt-p1-06h-direct-security-v1" or self.activation_state != "inactive_operator_install_required":
            raise DirectSecurityProfileError("direct security identity or activation state drifted")
        if self.allowed_origins != ("https://chatgpt.com", "https://chat.openai.com"):
            raise DirectSecurityProfileError("direct Origin allowlist drifted")
        if (self.maximum_request_bytes, self.maximum_response_bytes) != (1_048_576, 1_048_576):
            raise DirectSecurityProfileError("direct request or response bound drifted")
        if (self.requests_per_window, self.window_seconds) != (60, 60):
            raise DirectSecurityProfileError("direct rate limit drifted")
        if (self.maximum_sessions, self.session_idle_ttl_seconds) != (1024, 1800):
            raise DirectSecurityProfileError("direct session limits drifted")
        if self.maximum_event_bytes != 8192 or (self.metadata_retention_days, self.security_retention_days) != (90, 365):
            raise DirectSecurityProfileError("direct audit limits drifted")
        if not self.audit_fail_closed:
            raise DirectSecurityProfileError("direct audit must fail closed")
        if self.provider != "dedicated_nginx_https":
            raise DirectSecurityProfileError("direct connectivity provider drifted")
        if self.backend_bind != "127.0.0.1" or self.service_port != 8893 or self.runtime_workers != 1:
            raise DirectSecurityProfileError("direct loopback binding drifted")
        if not 1 <= self.service_port <= 65_535 or 8778 <= self.service_port <= 8878:
            raise DirectSecurityProfileError("direct service port is invalid or SECONDARY-reserved")
        if self.public_ingress or self.nginx_changes or self.deployed:
            raise DirectSecurityProfileError("direct security profile must remain inactive")


def _pairs(items: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in items:
        if key in result:
            raise DirectSecurityProfileError(f"duplicate JSON member: {key}")
        result[key] = value
    return result


def _exact_keys(parent: Mapping[str, object], expected: set[str], label: str) -> None:
    if set(parent) != expected:
        raise DirectSecurityProfileError(f"{label} fields are not exact")


def _object(parent: Mapping[str, object], key: str) -> dict[str, object]:
    value = parent.get(key)
    if not isinstance(value, dict):
        raise DirectSecurityProfileError(f"{key} must be an object")
    return value


def _string(parent: Mapping[str, object], key: str) -> str:
    value = parent.get(key)
    if not isinstance(value, str) or not value:
        raise DirectSecurityProfileError(f"{key} must be a non-empty string")
    return value


def _integer(parent: Mapping[str, object], key: str) -> int:
    value = parent.get(key)
    if not isinstance(value, int) or isinstance(value, bool):
        raise DirectSecurityProfileError(f"{key} must be an integer")
    return value


def _boolean(parent: Mapping[str, object], key: str) -> bool:
    value = parent.get(key)
    if not isinstance(value, bool):
        raise DirectSecurityProfileError(f"{key} must be a boolean")
    return value


def _string_list(parent: Mapping[str, object], key: str) -> list[str]:
    value = parent.get(key)
    if not isinstance(value, list) or any(not isinstance(item, str) or not item for item in value):
        raise DirectSecurityProfileError(f"{key} must be a list of non-empty strings")
    return list(value)


__all__ = ["DirectSecurityProfile", "DirectSecurityProfileError", "PROFILE_PATH"]
