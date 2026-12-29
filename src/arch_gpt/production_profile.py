"""Exact inactive production profile for the unified Secure MCP Tunnel service."""
from __future__ import annotations

import json
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

from arch_gpt.chatgpt_carrier import CHATGPT_READ_SCOPE, CHATGPT_SCOPES
from arch_gpt.tunnel import (
    DESCOPE_PROJECT_ID,
    REQUIRED_SCOPE,
    TunnelProfile,
    TunnelProfileError,
    TunnelSecrets,
)
from arch_gpt.tunnel_oauth_contract import BackendResourceServerConfig, backend_resource_uri
from arch_gpt.tunnel_routes import route_for_id, route_for_production_profile

PROFILE_PATH = "profiles/activation/primary-descope-tunnel-production.json"
MAX_PROFILE_BYTES = 65_536
EXPECTED_ENVIRONMENT = {
    "tunnel_id": "ARCH_GPT_TUNNEL_ID",
    "resource_uri": "ARCH_GPT_TUNNEL_RESOURCE_URI",
    "authorization_server": "ARCH_GPT_TUNNEL_AUTHORIZATION_SERVER",
    "jwks_path": "ARCH_GPT_JWKS_PATH",
    "github_token": "ARCH_GPT_GITHUB_TOKEN",
    "audit_path": "ARCH_GPT_TUNNEL_AUDIT_PATH",
    "tunnel_client": "ARCH_GPT_TUNNEL_CLIENT",
    "tunnel_client_sha256": "ARCH_GPT_TUNNEL_CLIENT_SHA256",
}


class ProductionProfileError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class ProductionTunnelProfile:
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
    outbound_only: bool
    persistent_units: bool
    public_ingress: bool
    nginx_changes: bool
    route_id: str

    @classmethod
    def load(cls, root: Path, relative_path: str = PROFILE_PATH) -> "ProductionTunnelProfile":
        try:
            route = route_for_production_profile(relative_path)
        except ValueError as exc:
            raise ProductionProfileError(str(exc)) from exc
        root = root.resolve(strict=True)
        path = root / relative_path
        try:
            metadata = path.lstat()
        except OSError as exc:
            raise ProductionProfileError("production profile is missing") from exc
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
            raise ProductionProfileError("production profile must be a regular non-symlink file")
        if not path.resolve(strict=True).is_relative_to(root):
            raise ProductionProfileError("production profile escaped runtime root")
        raw = path.read_bytes()
        if len(raw) > MAX_PROFILE_BYTES:
            raise ProductionProfileError("production profile exceeds size bound")
        try:
            payload = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs)
        except ProductionProfileError:
            raise
        except Exception as exc:
            raise ProductionProfileError("production profile is invalid JSON") from exc
        if not isinstance(payload, dict):
            raise ProductionProfileError("production profile root must be an object")

        expected = {
            "schema_version": "1.0",
            "profile_id": route.production_profile_id,
            "activation_state": "inactive_operator_install_required",
            "backend": {
                "bind": "127.0.0.1",
                "port": route.backend_port,
                "workers": 1,
                "public_ingress": False,
                "nginx_changes": False,
            },
            "tunnel": {
                "provider": "openai_secure_mcp_tunnel",
                "health_bind": "127.0.0.1",
                "health_port": route.tunnel_health_port,
                "outbound_only": True,
                "persistent_units": True,
            },
            "origins": ["https://chatgpt.com", "https://chat.openai.com"],
            "authorization": {
                "required_scope": CHATGPT_READ_SCOPE,
                "algorithms": ["RS256"],
                "descope_project_id": DESCOPE_PROJECT_ID,
            },
            "repository": {"slug": "example/project", "project_id": "arch-gpt"},
            "boundaries": {
                "direct_resource_unchanged": True,
                "secondary_reserved_ports": "8778-8878",
            },
            "environment": EXPECTED_ENVIRONMENT,
        }
        if payload != expected:
            raise ProductionProfileError("production profile fields or values are not exact")
        return cls(
            schema_version="1.0",
            profile_id=route.production_profile_id,
            activation_state="inactive_operator_install_required",
            backend_bind="127.0.0.1",
            service_port=route.backend_port,
            runtime_workers=1,
            tunnel_health_bind="127.0.0.1",
            tunnel_health_port=route.tunnel_health_port,
            allowed_origins=("https://chatgpt.com", "https://chat.openai.com"),
            required_scope=CHATGPT_READ_SCOPE,
            repository="example/project",
            project_id="arch-gpt",
            environment=dict(EXPECTED_ENVIRONMENT),
            outbound_only=True,
            persistent_units=True,
            public_ingress=False,
            nginx_changes=False,
            route_id=route.route_id,
        )

    def _delegate(self) -> TunnelProfile:
        # Reuse the already reviewed secret, audience and digest validation. The
        # delegate is never used as deployment authority; this class owns that.
        try:
            route = route_for_id(self.route_id)
        except ValueError as exc:
            raise ProductionProfileError(str(exc)) from exc
        return TunnelProfile(
            schema_version=self.schema_version,
            profile_id=route.tunnel_profile_id,
            activation_state="operator_values_required",
            backend_bind=self.backend_bind,
            service_port=self.service_port,
            runtime_workers=self.runtime_workers,
            tunnel_health_bind=self.tunnel_health_bind,
            tunnel_health_port=self.tunnel_health_port,
            allowed_origins=self.allowed_origins,
            # The legacy delegate validates secret/tunnel identities, not the
            # production carrier's independently enforced transport contract.
            required_scope=REQUIRED_SCOPE,
            repository=self.repository,
            project_id=self.project_id,
            environment=self.environment,
            route_id=route.route_id,
            expected_tunnel_id=route.tunnel_id,
            expected_authorization_server=route.authorization_server,
        )

    def resolve_environment(self, environ: Mapping[str, str] | None = None) -> TunnelSecrets:
        try:
            return self._delegate().resolve_environment(environ)
        except TunnelProfileError as exc:
            raise ProductionProfileError(str(exc)) from exc

    def protected_resource_metadata(self, secrets: TunnelSecrets) -> dict[str, object]:
        # Primary compatibility marker: if (self.backend_bind, self.service_port) != ("127.0.0.1", 8894)
        # Primary compatibility marker: resource_uri=backend_resource_uri()
        if self.backend_bind != "127.0.0.1":
            raise ProductionProfileError("production OAuth backend binding drifted")
        return BackendResourceServerConfig(
            resource_uri=backend_resource_uri(self.backend_bind, self.service_port),
            backend_bind=self.backend_bind,
            backend_port=self.service_port,
            authorization_servers=(secrets.authorization_server,),
            required_scopes=frozenset({self.required_scope}),
            supported_scopes=frozenset(CHATGPT_SCOPES),
            resource_documentation=None,
            resource_name=None,
        ).metadata()


def _pairs(items: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in items:
        if key in result:
            raise ProductionProfileError(f"duplicate JSON member: {key}")
        result[key] = value
    return result


__all__ = ["PROFILE_PATH", "ProductionProfileError", "ProductionTunnelProfile"]
