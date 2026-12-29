"""Strict operator-bound Descope profile for an OpenAI Secure MCP Tunnel retest."""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping
from urllib.parse import urlparse

from arch_gpt.tunnel_routes import route_for_id, route_for_tunnel_profile

PROFILE_PATH = "profiles/activation/primary-descope-tunnel.json"
MAX_PROFILE_BYTES = 65_536
DIRECT_RESOURCE = "https://climax.example.invalid/mcp"
RESOURCE_DOCUMENTATION = "https://climax.example.invalid/"
DESCOPE_PROJECT_ID = "PExampleDestination00000000"
OPENAI_TUNNEL_ORIGIN = "https://gateway.example.invalid"
TUNNEL_DESCOPE_RESOURCE_ID = "RSExampleDestination00000002"
TUNNEL_DESCOPE_ISSUER = (
    "https://identity.example.invalid/v1/apps/agentic/"
    f"{DESCOPE_PROJECT_ID}/{TUNNEL_DESCOPE_RESOURCE_ID}"
)
DESCOPE_JWKS_URI = f"https://identity.example.invalid/{DESCOPE_PROJECT_ID}/.well-known/jwks.json"
REQUIRED_SCOPE = "arch-gpt.read"
TUNNEL_ID_PATTERN = re.compile(r"tunnel_[0-9a-f]{32}")
DESCOPE_RESOURCE_ID_PATTERN = re.compile(r"[A-Za-z0-9_-]{8,128}")
SHA256_PATTERN = re.compile(r"[0-9a-f]{64}")
_EXPECTED_ENVIRONMENT = {
    "tunnel_id": "ARCH_GPT_TUNNEL_ID",
    "resource_uri": "ARCH_GPT_TUNNEL_RESOURCE_URI",
    "authorization_server": "ARCH_GPT_TUNNEL_AUTHORIZATION_SERVER",
    "jwks_path": "ARCH_GPT_JWKS_PATH",
    "github_token": "ARCH_GPT_GITHUB_TOKEN",
    "audit_path": "ARCH_GPT_TUNNEL_AUDIT_PATH",
    "tunnel_client": "ARCH_GPT_TUNNEL_CLIENT",
    "tunnel_client_sha256": "ARCH_GPT_TUNNEL_CLIENT_SHA256",
}


class TunnelProfileError(ValueError):
    """Raised when the tunnel profile or operator values are incomplete or unsafe."""


@dataclass(frozen=True, slots=True)
class TunnelSecrets:
    tunnel_id: str
    resource_uri: str
    authorization_server: str
    jwks_path: Path
    github_token: str
    audit_path: Path
    tunnel_client: Path
    tunnel_client_sha256: str


@dataclass(frozen=True, slots=True)
class TunnelProfile:
    schema_version: str
    profile_id: str
    activation_state: str
    backend_bind: str
    service_port: int
    runtime_workers: int
    tunnel_health_bind: str
    tunnel_health_port: int
    allowed_origins: tuple[str, ...]
    required_scope: str
    repository: str
    project_id: str
    environment: Mapping[str, str]
    route_id: str
    expected_tunnel_id: str
    expected_authorization_server: str

    @classmethod
    def load(cls, root: Path, relative_path: str = PROFILE_PATH) -> "TunnelProfile":
        try:
            route = route_for_tunnel_profile(relative_path)
        except ValueError as exc:
            raise TunnelProfileError(str(exc)) from exc
        root = root.resolve(strict=True)
        path = root / relative_path
        raw = _read_regular_bounded(path, root, "tunnel profile")
        payload = _load_object(raw)
        _exact_keys(
            payload,
            {
                "schema_version",
                "profile_id",
                "activation_state",
                "backend",
                "tunnel",
                "origins",
                "authorization",
                "repository",
                "boundaries",
                "environment",
            },
            "tunnel profile",
        )
        backend = _object(payload, "backend")
        tunnel = _object(payload, "tunnel")
        authorization = _object(payload, "authorization")
        repository = _object(payload, "repository")
        boundaries = _object(payload, "boundaries")
        environment = _object(payload, "environment")
        _exact_keys(backend, {"bind", "port", "workers", "public_ingress", "nginx_changes"}, "backend")
        _exact_keys(
            tunnel,
            {"provider", "health_bind", "health_port", "outbound_only", "persistent_units"},
            "tunnel",
        )
        _exact_keys(authorization, {"required_scope", "algorithms", "descope_project_id"}, "authorization")
        _exact_keys(repository, {"slug", "project_id"}, "repository")
        _exact_keys(
            boundaries,
            {"direct_resource_unchanged", "secondary_reserved_ports"},
            "boundaries",
        )
        _exact_keys(environment, set(_EXPECTED_ENVIRONMENT), "environment")

        if _boolean(backend, "public_ingress") or _boolean(backend, "nginx_changes"):
            raise TunnelProfileError("public ingress and Nginx changes are forbidden")
        if _string(tunnel, "provider") != "openai_secure_mcp_tunnel":
            raise TunnelProfileError("unreviewed tunnel provider")
        if not _boolean(tunnel, "outbound_only") or _boolean(tunnel, "persistent_units"):
            raise TunnelProfileError("tunnel retest must be outbound-only and transient")
        if _string_list(authorization, "algorithms") != ["RS256"]:
            raise TunnelProfileError("tunnel JWT algorithm must be exactly RS256")
        if _string(authorization, "descope_project_id") != DESCOPE_PROJECT_ID:
            raise TunnelProfileError("Descope project identity drifted")
        if boundaries != {
            "direct_resource_unchanged": True,
            "secondary_reserved_ports": "8778-8878",
        }:
            raise TunnelProfileError("tunnel safety boundaries drifted")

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
            required_scope=_string(authorization, "required_scope"),
            repository=_string(repository, "slug"),
            project_id=_string(repository, "project_id"),
            environment={key: _string(environment, key) for key in _EXPECTED_ENVIRONMENT},
            route_id=route.route_id,
            expected_tunnel_id=route.tunnel_id,
            expected_authorization_server=route.authorization_server,
        )
        if profile.environment != _EXPECTED_ENVIRONMENT:
            raise TunnelProfileError("tunnel environment bindings drifted")
        profile.validate()
        return profile

    def validate(self) -> None:
        if self.schema_version != "1.0" or self.activation_state != "operator_values_required":
            raise TunnelProfileError("tunnel profile identity or state drifted")
        try:
            route = route_for_id(self.route_id)
        except ValueError as exc:
            raise TunnelProfileError(str(exc)) from exc
        if (
            self.route_id != route.route_id
            or self.profile_id != route.tunnel_profile_id
            or self.expected_tunnel_id != route.tunnel_id
            or self.expected_authorization_server != route.authorization_server
        ):
            raise TunnelProfileError("tunnel route identity drifted")
        if self.backend_bind != "127.0.0.1" or self.tunnel_health_bind != "127.0.0.1":
            raise TunnelProfileError("tunnel application and health endpoints must use IPv4 loopback")
        try:
            route = route_for_id(self.route_id)
        except ValueError as exc:
            raise TunnelProfileError(str(exc)) from exc
        if (self.service_port, self.tunnel_health_port, self.runtime_workers) != (
            route.backend_port,
            route.tunnel_health_port,
            1,
        ):
            raise TunnelProfileError("reviewed tunnel ports or worker count drifted")
        for port in (self.service_port, self.tunnel_health_port):
            if not 1 <= port <= 65_535 or 8778 <= port <= 8878:
                raise TunnelProfileError("tunnel port is invalid or SECONDARY-reserved")
        if self.service_port == self.tunnel_health_port:
            raise TunnelProfileError("application and tunnel health ports must differ")
        if self.allowed_origins != ("https://chatgpt.com", "https://chat.openai.com"):
            raise TunnelProfileError("ChatGPT Origin allowlist drifted")
        if self.required_scope != REQUIRED_SCOPE:
            raise TunnelProfileError("required tunnel scope drifted")
        if self.repository != "example/project" or self.project_id != "arch-gpt":
            raise TunnelProfileError("repository allowlist drifted")

    def resolve_environment(self, environ: Mapping[str, str] | None = None) -> TunnelSecrets:
        source = os.environ if environ is None else environ
        values: dict[str, str] = {}
        for field, variable in self.environment.items():
            value = source.get(variable)
            if not isinstance(value, str) or not value or value.strip() != value:
                raise TunnelProfileError(f"required environment variable is missing or malformed: {variable}")
            values[field] = value

        tunnel_id = values["tunnel_id"]
        if TUNNEL_ID_PATTERN.fullmatch(tunnel_id) is None:
            raise TunnelProfileError("tunnel_id must be tunnel_ followed by 32 lowercase hexadecimal characters")
        if tunnel_id != self.expected_tunnel_id:
            raise TunnelProfileError("tunnel ID is not the exact selected route identity")
        resource_uri = _resource_uri(values["resource_uri"], tunnel_id)
        authorization_server = _descope_authorization_server(
            values["authorization_server"], self.expected_authorization_server
        )
        jwks_path = _secure_file(Path(values["jwks_path"]), "jwks_path", executable=False)
        github_token = values["github_token"]
        if len(github_token) > 4_096 or any(char.isspace() for char in github_token):
            raise TunnelProfileError("GitHub token is malformed")
        audit_path = _secure_output_path(Path(values["audit_path"]))
        tunnel_client = _secure_file(Path(values["tunnel_client"]), "tunnel_client", executable=True)
        expected_digest = values["tunnel_client_sha256"]
        if SHA256_PATTERN.fullmatch(expected_digest) is None:
            raise TunnelProfileError("tunnel-client SHA-256 must be 64 lowercase hexadecimal characters")
        observed_digest = _sha256(tunnel_client)
        if observed_digest != expected_digest:
            raise TunnelProfileError("tunnel-client SHA-256 does not match the reviewed value")
        return TunnelSecrets(
            tunnel_id=tunnel_id,
            resource_uri=resource_uri,
            authorization_server=authorization_server,
            jwks_path=jwks_path,
            github_token=github_token,
            audit_path=audit_path,
            tunnel_client=tunnel_client,
            tunnel_client_sha256=observed_digest,
        )

    def protected_resource_metadata(self, secrets: TunnelSecrets) -> dict[str, object]:
        return {
            "authorization_servers": [secrets.authorization_server],
            "bearer_methods_supported": ["header"],
            "resource": secrets.resource_uri,
            "resource_documentation": RESOURCE_DOCUMENTATION,
            "scopes_supported": [self.required_scope],
        }


def _resource_uri(value: str, tunnel_id: str) -> str:
    canonical = _https_uri(value, "resource_uri", allow_trailing_slash=False)
    expected = f"{OPENAI_TUNNEL_ORIGIN}/v1/mcp/{tunnel_id}"
    if canonical != expected:
        raise TunnelProfileError(
            "tunnel resource must be the exact rollout-specific OpenAI MCP tunnel URI for the tunnel ID"
        )
    return canonical


def _descope_authorization_server(
    value: str, expected: str = TUNNEL_DESCOPE_ISSUER
) -> str:
    canonical = _https_uri(value, "authorization_server", allow_trailing_slash=False)
    if canonical != expected:
        raise TunnelProfileError(
            "authorization server is not the exact selected Descope issuer (ClimaxMCP Descope issuer)"
        )
    return canonical


def _https_uri(value: str, field: str, *, allow_trailing_slash: bool) -> str:
    try:
        value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise TunnelProfileError(f"{field} must be ASCII") from exc
    parsed = urlparse(value)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise TunnelProfileError(f"{field} must be an absolute credential-free HTTPS URI")
    if not allow_trailing_slash and parsed.path.endswith("/"):
        raise TunnelProfileError(f"{field} must not have a trailing slash")
    return value


def _secure_file(path: Path, label: str, *, executable: bool) -> Path:
    if not path.is_absolute():
        raise TunnelProfileError(f"{label} must be absolute")
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise TunnelProfileError(f"{label} is missing") from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & 0o022:
        raise TunnelProfileError(f"{label} must be a secure regular file")
    if executable and not metadata.st_mode & stat.S_IXUSR:
        raise TunnelProfileError(f"{label} must be executable by its owner")
    return path


def _secure_output_path(path: Path) -> Path:
    if not path.is_absolute():
        raise TunnelProfileError("audit_path must be absolute")
    try:
        parent_metadata = path.parent.lstat()
        parent_resolved = path.parent.resolve(strict=True)
    except OSError as exc:
        raise TunnelProfileError("audit_path parent is missing") from exc
    if stat.S_ISLNK(parent_metadata.st_mode) or not stat.S_ISDIR(parent_metadata.st_mode) or parent_metadata.st_mode & 0o077:
        raise TunnelProfileError("audit_path parent must be a private regular directory")
    if parent_resolved != path.parent.absolute():
        raise TunnelProfileError("audit_path parent must not traverse symlinks")
    if path.exists() or path.is_symlink():
        metadata = path.lstat()
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & 0o022:
            raise TunnelProfileError("audit_path must be absent or a secure regular file")
    return path


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _read_regular_bounded(path: Path, root: Path, label: str) -> bytes:
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise TunnelProfileError(f"{label} is missing") from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise TunnelProfileError(f"{label} must be a regular non-symlink file")
    if not path.resolve(strict=True).is_relative_to(root):
        raise TunnelProfileError(f"{label} escaped runtime root")
    raw = path.read_bytes()
    if len(raw) > MAX_PROFILE_BYTES:
        raise TunnelProfileError(f"{label} exceeds size bound")
    return raw


def _load_object(raw: bytes) -> dict[str, object]:
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs)
    except TunnelProfileError:
        raise
    except Exception as exc:
        raise TunnelProfileError("tunnel profile is invalid JSON") from exc
    if not isinstance(value, dict):
        raise TunnelProfileError("tunnel profile root must be an object")
    return value


def _pairs(items: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in items:
        if key in result:
            raise TunnelProfileError(f"duplicate JSON member: {key}")
        result[key] = value
    return result


def _exact_keys(parent: Mapping[str, object], expected: set[str], label: str) -> None:
    if set(parent) != expected:
        raise TunnelProfileError(f"{label} fields are not exact")


def _object(parent: Mapping[str, object], key: str) -> dict[str, object]:
    value = parent.get(key)
    if not isinstance(value, dict):
        raise TunnelProfileError(f"{key} must be an object")
    return value


def _string(parent: Mapping[str, object], key: str) -> str:
    value = parent.get(key)
    if not isinstance(value, str) or not value:
        raise TunnelProfileError(f"{key} must be a non-empty string")
    return value


def _integer(parent: Mapping[str, object], key: str) -> int:
    value = parent.get(key)
    if not isinstance(value, int) or isinstance(value, bool):
        raise TunnelProfileError(f"{key} must be an integer")
    return value


def _boolean(parent: Mapping[str, object], key: str) -> bool:
    value = parent.get(key)
    if not isinstance(value, bool):
        raise TunnelProfileError(f"{key} must be a boolean")
    return value


def _string_list(parent: Mapping[str, object], key: str) -> list[str]:
    value = parent.get(key)
    if not isinstance(value, list) or any(not isinstance(item, str) or not item for item in value):
        raise TunnelProfileError(f"{key} must be a list of non-empty strings")
    return list(value)


__all__ = [
    "DESCOPE_JWKS_URI",
    "DESCOPE_PROJECT_ID",
    "DIRECT_RESOURCE",
    "OPENAI_TUNNEL_ORIGIN",
    "TUNNEL_DESCOPE_RESOURCE_ID",
    "TUNNEL_DESCOPE_ISSUER",
    "PROFILE_PATH",
    "REQUIRED_SCOPE",
    "RESOURCE_DOCUMENTATION",
    "TunnelProfile",
    "TunnelProfileError",
    "TunnelSecrets",
]
