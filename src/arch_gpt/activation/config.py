"""Strict operator-supplied configuration for the P1-06A Primary canary."""
from __future__ import annotations

import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping
from urllib.parse import urlparse

PROFILE_PATH = "profiles/activation/primary-media-canary.json"
MAX_PROFILE_BYTES = 65_536
RESERVED_PORT_MIN = 8_778
RESERVED_PORT_MAX = 8_878
TUNNEL_ID_PATTERN = re.compile(r"tunnel_[0-9a-f]{32}")


class ActivationConfigurationError(ValueError):
    """Raised when reviewed activation configuration is incomplete or unsafe."""


@dataclass(frozen=True, slots=True)
class ActivationSecrets:
    tunnel_id: str
    resource_uri: str
    authorization_server: str
    jwks_path: Path
    github_token: str
    audit_path: Path
    evidence_public_key_path: Path


@dataclass(frozen=True, slots=True)
class LiveActivationProfile:
    schema_version: str
    profile_id: str
    activation_state: str
    backend_bind: str
    service_port: int
    runtime_workers: int
    tunnel_health_bind: str
    tunnel_health_port: int
    allowed_origins: tuple[str, ...]
    repository: str
    project_id: str
    required_scope: str
    environment: Mapping[str, str]

    @classmethod
    def load(cls, root: Path, relative_path: str = PROFILE_PATH) -> "LiveActivationProfile":
        if relative_path != PROFILE_PATH:
            raise ActivationConfigurationError("activation profile path is fixed")
        root_real = root.resolve(strict=True)
        path = root / relative_path
        try:
            metadata = path.lstat()
        except OSError as exc:
            raise ActivationConfigurationError("activation profile is missing") from exc
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
            raise ActivationConfigurationError("activation profile must be a regular non-symlink file")
        resolved = path.resolve(strict=True)
        if not resolved.is_relative_to(root_real):
            raise ActivationConfigurationError("activation profile escaped repository root")
        raw = path.read_bytes()
        if len(raw) > MAX_PROFILE_BYTES:
            raise ActivationConfigurationError("activation profile exceeds size bound")
        payload = _load_object(raw)
        _exact_keys(payload, {"schema_version", "profile_id", "activation_state", "backend", "tunnel", "origins", "repository", "authorization", "environment"}, "activation profile")
        backend = _object(payload, "backend")
        tunnel = _object(payload, "tunnel")
        repository = _object(payload, "repository")
        authorization = _object(payload, "authorization")
        environment = _object(payload, "environment")
        _exact_keys(backend, {"bind", "port", "workers", "public_ingress", "nginx_changes"}, "backend")
        _exact_keys(tunnel, {"provider", "health_bind", "health_port"}, "tunnel")
        _exact_keys(repository, {"slug", "project_id"}, "repository")
        _exact_keys(authorization, {"required_scope", "algorithms"}, "authorization")
        expected_environment = {"tunnel_id", "resource_uri", "authorization_server", "jwks_path", "github_token", "audit_path", "evidence_public_key_path"}
        _exact_keys(environment, expected_environment, "environment")
        profile = cls(
            schema_version=_string(payload, "schema_version"),
            profile_id=_string(payload, "profile_id"),
            activation_state=_string(payload, "activation_state"),
            backend_bind=_string(backend, "bind"),
            service_port=_integer(backend, "port"),
            runtime_workers=_integer(backend, "workers"),
            tunnel_health_bind=_string(tunnel, "health_bind"),
            tunnel_health_port=_integer(tunnel, "health_port"),
            allowed_origins=tuple(_string_list(payload, "origins")),
            repository=_string(repository, "slug"),
            project_id=_string(repository, "project_id"),
            required_scope=_string(authorization, "required_scope"),
            environment={key: _string(environment, key) for key in expected_environment},
        )
        if _boolean(backend, "public_ingress") or _boolean(backend, "nginx_changes"):
            raise ActivationConfigurationError("public ingress and Nginx are forbidden")
        if _string(tunnel, "provider") != "openai_secure_mcp_tunnel":
            raise ActivationConfigurationError("unreviewed private tunnel provider")
        if _string_list(authorization, "algorithms") != ["RS256"]:
            raise ActivationConfigurationError("activation JWT algorithm must be exactly RS256")
        profile.validate()
        return profile

    def validate(self) -> None:
        if self.schema_version != "1.0" or self.profile_id != "arch-gpt-p1-06a-primary-media-canary-v1":
            raise ActivationConfigurationError("activation profile identity drifted")
        if self.activation_state != "operator_values_required":
            raise ActivationConfigurationError("activation profile must remain fail-closed")
        if self.backend_bind != "127.0.0.1" or self.tunnel_health_bind != "127.0.0.1":
            raise ActivationConfigurationError("backend and tunnel health must bind to IPv4 loopback")
        if self.service_port != 8_891 or self.tunnel_health_port != 8_892:
            raise ActivationConfigurationError("reviewed Primary ports drifted")
        for port in (self.service_port, self.tunnel_health_port):
            if not 1 <= port <= 65_535 or RESERVED_PORT_MIN <= port <= RESERVED_PORT_MAX:
                raise ActivationConfigurationError("activation port is invalid or SECONDARY-reserved")
        if self.runtime_workers != 1:
            raise ActivationConfigurationError("activation runtime must use exactly one worker")
        if self.allowed_origins != ("https://chatgpt.com", "https://chat.openai.com"):
            raise ActivationConfigurationError("ChatGPT Origin allowlist drifted")
        if self.repository != "example/project" or self.project_id != "arch-gpt":
            raise ActivationConfigurationError("repository/project allowlist drifted")
        if self.required_scope != "arch-gpt.read":
            raise ActivationConfigurationError("required OAuth scope drifted")
        if len(set(self.environment.values())) != len(self.environment):
            raise ActivationConfigurationError("environment variable bindings must be unique")
        for value in self.environment.values():
            if not value.startswith("ARCH_GPT_") or not value.isupper():
                raise ActivationConfigurationError("environment variable binding is invalid")

    def resolve_environment(self, environ: Mapping[str, str] | None = None) -> ActivationSecrets:
        source = os.environ if environ is None else environ
        values: dict[str, str] = {}
        for field, variable in self.environment.items():
            value = source.get(variable)
            if not isinstance(value, str) or not value or value.strip() != value:
                raise ActivationConfigurationError(f"required environment variable is missing or malformed: {variable}")
            values[field] = value
        tunnel_id = values["tunnel_id"]
        if TUNNEL_ID_PATTERN.fullmatch(tunnel_id) is None:
            raise ActivationConfigurationError("tunnel_id must be tunnel_ followed by 32 lowercase hexadecimal characters")
        resource_uri = _resource_uri(values["resource_uri"], tunnel_id)
        authorization_server = _authorization_server_uri(values["authorization_server"])
        github_token = values["github_token"]
        if len(github_token) > 4_096 or any(char.isspace() for char in github_token):
            raise ActivationConfigurationError("GitHub token is malformed")
        jwks_path = _absolute_file_path(values["jwks_path"], "jwks_path")
        evidence_key = _absolute_file_path(values["evidence_public_key_path"], "evidence_public_key_path")
        audit_path = Path(values["audit_path"])
        if not audit_path.is_absolute():
            raise ActivationConfigurationError("audit_path must be absolute")
        if audit_path.exists() and (audit_path.is_symlink() or not audit_path.is_file()):
            raise ActivationConfigurationError("audit_path must be absent or a regular non-symlink file")
        try:
            if audit_path.parent.resolve(strict=True) != audit_path.parent.absolute():
                raise ActivationConfigurationError("audit_path parent must not traverse symlinks")
        except OSError as exc:
            raise ActivationConfigurationError("audit_path parent does not exist") from exc
        return ActivationSecrets(tunnel_id, resource_uri, authorization_server, jwks_path, github_token, audit_path, evidence_key)


def _absolute_file_path(value: str, field: str) -> Path:
    path = Path(value)
    if not path.is_absolute():
        raise ActivationConfigurationError(f"{field} must be absolute")
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise ActivationConfigurationError(f"{field} is not readable") from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise ActivationConfigurationError(f"{field} must be a regular non-symlink file")
    if metadata.st_mode & 0o022:
        raise ActivationConfigurationError(f"{field} must not be group/world writable")
    return path


def _resource_uri(value: str, tunnel_id: str) -> str:
    canonical = _https_uri(value, "resource_uri", allow_trailing_slash=False)
    parsed = urlparse(canonical)
    expected_path = f"/v1/mcp/{tunnel_id}"
    if parsed.path != expected_path:
        raise ActivationConfigurationError(f"resource_uri path must be exactly {expected_path}")
    return canonical


def _authorization_server_uri(value: str) -> str:
    canonical = _https_uri(value, "authorization_server", allow_trailing_slash=True)
    parsed = urlparse(canonical)
    if parsed.path.endswith("//"):
        raise ActivationConfigurationError("authorization_server must not have repeated trailing slashes")
    return canonical


def _https_uri(value: str, field: str, *, allow_trailing_slash: bool) -> str:
    try:
        value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ActivationConfigurationError(f"{field} must be ASCII") from exc
    parsed = urlparse(value)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ActivationConfigurationError(f"{field} must be an absolute credential-free HTTPS URI")
    if not allow_trailing_slash and parsed.path.endswith("/"):
        raise ActivationConfigurationError(f"{field} must not have a trailing slash")
    return value


def _load_object(raw: bytes) -> dict[str, object]:
    def pairs(items: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in items:
            if key in result:
                raise ActivationConfigurationError(f"duplicate JSON member: {key}")
            result[key] = value
        return result
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs)
    except ActivationConfigurationError:
        raise
    except Exception as exc:
        raise ActivationConfigurationError("activation profile is invalid JSON") from exc
    if not isinstance(value, dict):
        raise ActivationConfigurationError("activation profile root must be an object")
    return value


def _exact_keys(parent: Mapping[str, object], expected: set[str], label: str) -> None:
    if set(parent) != expected:
        raise ActivationConfigurationError(f"{label} fields are not exact")


def _object(parent: Mapping[str, object], key: str) -> dict[str, object]:
    value = parent.get(key)
    if not isinstance(value, dict):
        raise ActivationConfigurationError(f"{key} must be an object")
    return value


def _string(parent: Mapping[str, object], key: str) -> str:
    value = parent.get(key)
    if not isinstance(value, str) or not value:
        raise ActivationConfigurationError(f"{key} must be a non-empty string")
    return value


def _integer(parent: Mapping[str, object], key: str) -> int:
    value = parent.get(key)
    if not isinstance(value, int) or isinstance(value, bool):
        raise ActivationConfigurationError(f"{key} must be an integer")
    return value


def _boolean(parent: Mapping[str, object], key: str) -> bool:
    value = parent.get(key)
    if not isinstance(value, bool):
        raise ActivationConfigurationError(f"{key} must be a boolean")
    return value


def _string_list(parent: Mapping[str, object], key: str) -> list[str]:
    value = parent.get(key)
    if not isinstance(value, list) or any(not isinstance(item, str) or not item for item in value):
        raise ActivationConfigurationError(f"{key} must be a list of non-empty strings")
    return list(value)


__all__ = ["ActivationConfigurationError", "ActivationSecrets", "LiveActivationProfile", "PROFILE_PATH"]
