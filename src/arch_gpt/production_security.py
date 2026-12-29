"""Exact inactive security profile for the unified production service."""
from __future__ import annotations

import json
import stat
from dataclasses import dataclass
from pathlib import Path

from arch_gpt.tunnel_routes import route_for_production_security_profile

PROFILE_PATH = "profiles/security/descope-tunnel-production-read-only.json"
MAX_PROFILE_BYTES = 65_536


class ProductionSecurityProfileError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class ProductionSecurityProfile:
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
    tunnel_health_bind: str
    tunnel_health_port: int
    runtime_workers: int
    outbound_only: bool
    persistent_units: bool
    public_ingress: bool
    nginx_changes: bool
    deployed: bool
    route_id: str

    @classmethod
    def load(cls, root: Path, relative_path: str = PROFILE_PATH) -> "ProductionSecurityProfile":
        try:
            route = route_for_production_security_profile(relative_path)
        except ValueError as exc:
            raise ProductionSecurityProfileError(str(exc)) from exc
        root = root.resolve(strict=True)
        path = root / relative_path
        try:
            metadata = path.lstat()
        except OSError as exc:
            raise ProductionSecurityProfileError("production security profile is missing") from exc
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
            raise ProductionSecurityProfileError("production security profile must be a regular non-symlink file")
        if not path.resolve(strict=True).is_relative_to(root):
            raise ProductionSecurityProfileError("production security profile escaped runtime root")
        raw = path.read_bytes()
        if len(raw) > MAX_PROFILE_BYTES:
            raise ProductionSecurityProfileError("production security profile exceeds size bound")
        try:
            payload = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs)
        except ProductionSecurityProfileError:
            raise
        except Exception as exc:
            raise ProductionSecurityProfileError("production security profile is invalid JSON") from exc

        expected = {
            "schema_version": "1.0",
            "profile_id": route.production_security_profile_id,
            "activation_state": "inactive_operator_install_required",
            "http": {
                "allowed_origins": ["https://chatgpt.com", "https://chat.openai.com"],
                "maximum_request_bytes": 1048576,
                "maximum_response_bytes": 1048576,
                "requests_per_window": 60,
                "window_seconds": 60,
            },
            "sessions": {"maximum_sessions": 1024, "idle_ttl_seconds": 1800},
            "audit": {
                "maximum_event_bytes": 8192,
                "metadata_retention_days": 90,
                "security_retention_days": 365,
                "fail_closed": True,
                "raw_request_bodies": False,
                "raw_response_bodies": False,
                "authorization_tokens": False,
                "raw_prompts": False,
                "full_transcripts": False,
                "hash_chain": "sha256",
            },
            "connectivity": {
                "provider": "openai_secure_mcp_tunnel",
                "backend_bind": "127.0.0.1",
                "service_port": route.backend_port,
                "tunnel_health_bind": "127.0.0.1",
                "tunnel_health_port": route.tunnel_health_port,
                "runtime_workers": 1,
                "outbound_only": True,
                "persistent_units": True,
                "public_ingress": False,
                "nginx_changes": False,
                "deployed": False,
                "reserved_ports": "8778-8878",
            },
        }
        if payload != expected:
            raise ProductionSecurityProfileError("production security profile fields or values are not exact")
        return cls(
            profile_id=route.production_security_profile_id,
            activation_state="inactive_operator_install_required",
            allowed_origins=("https://chatgpt.com", "https://chat.openai.com"),
            maximum_request_bytes=1048576,
            maximum_response_bytes=1048576,
            requests_per_window=60,
            window_seconds=60,
            maximum_sessions=1024,
            session_idle_ttl_seconds=1800,
            maximum_event_bytes=8192,
            metadata_retention_days=90,
            security_retention_days=365,
            audit_fail_closed=True,
            provider="openai_secure_mcp_tunnel",
            backend_bind="127.0.0.1",
            service_port=route.backend_port,
            tunnel_health_bind="127.0.0.1",
            tunnel_health_port=route.tunnel_health_port,
            runtime_workers=1,
            outbound_only=True,
            persistent_units=True,
            public_ingress=False,
            nginx_changes=False,
            deployed=False,
            route_id=route.route_id,
        )


def _pairs(items: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in items:
        if key in result:
            raise ProductionSecurityProfileError(f"duplicate JSON member: {key}")
        result[key] = value
    return result


__all__ = ["PROFILE_PATH", "ProductionSecurityProfile", "ProductionSecurityProfileError"]
