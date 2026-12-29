"""Inactive-first Descope direct-server profile and metadata contract."""
from __future__ import annotations

import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping
from urllib.parse import urlparse

PROFILE_PATH = "profiles/activation/primary-descope-direct.json"
MAX_PROFILE_BYTES = 65_536
DIRECT_RESOURCE = "https://climax.example.invalid/mcp"
DIRECT_DOCUMENTATION = "https://climax.example.invalid/"
DESCOPE_ISSUER = "https://identity.example.invalid/v1/apps/agentic/PExampleDestination00000000/RSExampleDestination00000001"
DESCOPE_JWKS_URI = "https://identity.example.invalid/PExampleDestination00000000/.well-known/jwks.json"
REQUIRED_SCOPE = "arch-gpt.read"
_EXPECTED_ENVIRONMENT = {
    "jwks_path": "ARCH_GPT_JWKS_PATH",
    "github_token": "ARCH_GPT_GITHUB_TOKEN",
    "audit_path": "ARCH_GPT_AUDIT_PATH",
}


class DirectProfileError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class DirectSecrets:
    jwks_path: Path
    github_token: str
    audit_path: Path


@dataclass(frozen=True, slots=True)
class DirectProfile:
    profile_id: str
    activation_state: str
    backend_bind: str
    service_port: int
    runtime_workers: int
    resource_uri: str
    resource_documentation: str
    authorization_server: str
    jwks_uri: str
    required_scope: str
    repository: str
    project_id: str
    environment: Mapping[str, str]

    @classmethod
    def load(cls, root: Path, relative_path: str = PROFILE_PATH) -> "DirectProfile":
        if relative_path != PROFILE_PATH:
            raise DirectProfileError("direct profile path is fixed")
        root = root.resolve(strict=True)
        path = root / relative_path
        try:
            metadata = path.lstat()
        except OSError as exc:
            raise DirectProfileError("direct profile is missing") from exc
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
            raise DirectProfileError("direct profile must be a regular non-symlink file")
        if not path.resolve(strict=True).is_relative_to(root):
            raise DirectProfileError("direct profile escaped runtime root")
        raw = path.read_bytes()
        if len(raw) > MAX_PROFILE_BYTES:
            raise DirectProfileError("direct profile exceeds size bound")
        try:
            payload = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs)
        except DirectProfileError:
            raise
        except Exception as exc:
            raise DirectProfileError("direct profile is invalid JSON") from exc
        if not isinstance(payload, dict) or set(payload) != {
            "schema_version", "profile_id", "activation_state", "backend", "resource", "repository", "environment"
        }:
            raise DirectProfileError("direct profile fields are not exact")
        backend = _object(payload, "backend")
        resource = _object(payload, "resource")
        repository = _object(payload, "repository")
        environment = _object(payload, "environment")
        if set(backend) != {"bind", "port", "workers", "public_ingress", "nginx_changes"}:
            raise DirectProfileError("backend fields are not exact")
        if set(resource) != {"uri", "documentation", "authorization_server", "jwks_uri", "required_scope", "bearer_methods_supported"}:
            raise DirectProfileError("resource fields are not exact")
        if set(repository) != {"slug", "project_id"}:
            raise DirectProfileError("repository fields are not exact")
        if set(environment) != set(_EXPECTED_ENVIRONMENT):
            raise DirectProfileError("environment fields are not exact")
        profile = cls(
            profile_id=_string(payload, "profile_id"),
            activation_state=_string(payload, "activation_state"),
            backend_bind=_string(backend, "bind"),
            service_port=_integer(backend, "port"),
            runtime_workers=_integer(backend, "workers"),
            resource_uri=_string(resource, "uri"),
            resource_documentation=_string(resource, "documentation"),
            authorization_server=_string(resource, "authorization_server"),
            jwks_uri=_string(resource, "jwks_uri"),
            required_scope=_string(resource, "required_scope"),
            repository=_string(repository, "slug"),
            project_id=_string(repository, "project_id"),
            environment={key: _string(environment, key) for key in _EXPECTED_ENVIRONMENT},
        )
        if payload.get("schema_version") != "1.0" or backend.get("public_ingress") is not False or backend.get("nginx_changes") is not False:
            raise DirectProfileError("direct profile must remain inactive and repository-only")
        if resource.get("bearer_methods_supported") != ["header"]:
            raise DirectProfileError("bearer transport drifted")
        if profile.environment != _EXPECTED_ENVIRONMENT:
            raise DirectProfileError("environment variable bindings drifted")
        profile.validate()
        return profile

    def validate(self) -> None:
        if self.profile_id != "arch-gpt-p1-06h-descope-direct-v1" or self.activation_state != "inactive_operator_install_required":
            raise DirectProfileError("direct profile identity or activation state drifted")
        if self.backend_bind != "127.0.0.1" or self.service_port != 8893 or self.runtime_workers != 1:
            raise DirectProfileError("direct backend binding drifted")
        if not 1 <= self.service_port <= 65_535 or 8778 <= self.service_port <= 8878:
            raise DirectProfileError("direct service port is invalid or SECONDARY-reserved")
        if (
            self.resource_uri,
            self.resource_documentation,
            self.authorization_server,
            self.jwks_uri,
            self.required_scope,
        ) != (DIRECT_RESOURCE, DIRECT_DOCUMENTATION, DESCOPE_ISSUER, DESCOPE_JWKS_URI, REQUIRED_SCOPE):
            raise DirectProfileError("Descope resource contract drifted")
        for uri in (self.resource_uri, self.resource_documentation, self.authorization_server, self.jwks_uri):
            parsed = urlparse(uri)
            if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
                raise DirectProfileError("direct profile contains an invalid HTTPS URI")
        if self.repository != "example/project" or self.project_id != "arch-gpt":
            raise DirectProfileError("repository allowlist drifted")

    def protected_resource_metadata(self) -> dict[str, object]:
        return {
            "authorization_servers": [self.authorization_server],
            "bearer_methods_supported": ["header"],
            "resource": self.resource_uri,
            "resource_documentation": self.resource_documentation,
            "scopes_supported": [self.required_scope],
        }

    def resolve_environment(self, environ: Mapping[str, str] | None = None) -> DirectSecrets:
        source = os.environ if environ is None else environ
        values = {key: source.get(variable) for key, variable in self.environment.items()}
        if any(not isinstance(value, str) or not value or value.strip() != value for value in values.values()):
            raise DirectProfileError("required direct-profile environment is missing or malformed")
        jwks = _secure_file(Path(str(values["jwks_path"])), "jwks_path")
        token = str(values["github_token"])
        if len(token) > 4_096 or any(char.isspace() for char in token):
            raise DirectProfileError("GitHub token is malformed")
        audit = _secure_output_path(Path(str(values["audit_path"])))
        return DirectSecrets(jwks, token, audit)


def _secure_file(path: Path, label: str) -> Path:
    if not path.is_absolute():
        raise DirectProfileError(f"{label} must be absolute")
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise DirectProfileError(f"{label} is missing") from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & 0o022:
        raise DirectProfileError(f"{label} must be a secure regular file")
    return path


def _secure_output_path(path: Path) -> Path:
    if not path.is_absolute():
        raise DirectProfileError("audit_path must be absolute")
    try:
        parent_metadata = path.parent.lstat()
        parent_resolved = path.parent.resolve(strict=True)
    except OSError as exc:
        raise DirectProfileError("audit_path parent is missing") from exc
    if stat.S_ISLNK(parent_metadata.st_mode) or not stat.S_ISDIR(parent_metadata.st_mode) or parent_metadata.st_mode & 0o077:
        raise DirectProfileError("audit_path parent must be a private regular directory")
    if parent_resolved != path.parent.absolute():
        raise DirectProfileError("audit_path parent must not traverse symlinks")
    if path.exists() or path.is_symlink():
        try:
            metadata = path.lstat()
        except OSError as exc:
            raise DirectProfileError("audit_path cannot be inspected") from exc
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & 0o022:
            raise DirectProfileError("audit_path must be absent or a secure regular file")
    return path


def _pairs(items: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in items:
        if key in result:
            raise DirectProfileError(f"duplicate JSON member: {key}")
        result[key] = value
    return result


def _object(parent: Mapping[str, object], key: str) -> dict[str, object]:
    value = parent.get(key)
    if not isinstance(value, dict):
        raise DirectProfileError(f"{key} must be an object")
    return value


def _string(parent: Mapping[str, object], key: str) -> str:
    value = parent.get(key)
    if not isinstance(value, str) or not value:
        raise DirectProfileError(f"{key} must be a non-empty string")
    return value


def _integer(parent: Mapping[str, object], key: str) -> int:
    value = parent.get(key)
    if not isinstance(value, int) or isinstance(value, bool):
        raise DirectProfileError(f"{key} must be an integer")
    return value


__all__ = [
    "DESCOPE_ISSUER",
    "DESCOPE_JWKS_URI",
    "DIRECT_DOCUMENTATION",
    "DIRECT_RESOURCE",
    "DirectProfile",
    "DirectProfileError",
    "DirectSecrets",
    "PROFILE_PATH",
    "REQUIRED_SCOPE",
]
