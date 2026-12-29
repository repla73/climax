"""Inactive legacy route examples. Current connections use native setup."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping

ROUTE_ENV = "ARCH_GPT_TUNNEL_ROUTE"
PRIMARY_ROUTE = "primary"
SECONDARY_ROUTE = "secondary"

@dataclass(frozen=True, slots=True)
class TunnelRoute:
    route_id: str
    tunnel_profile_path: str
    security_profile_path: str
    production_profile_path: str
    production_security_profile_path: str
    tunnel_profile_id: str
    security_profile_id: str
    production_profile_id: str
    production_security_profile_id: str
    tunnel_id: str
    authorization_server: str
    backend_port: int
    tunnel_health_port: int

    @property
    def public_resource(self) -> str:
        return (
            "https://gateway.example.invalid/v1/mcp/"
            + self.tunnel_id
        )


PRIMARY = TunnelRoute(
    route_id=PRIMARY_ROUTE,
    tunnel_profile_path="profiles/activation/primary-descope-tunnel.json",
    security_profile_path="profiles/security/descope-tunnel-read-only.json",
    production_profile_path="profiles/activation/primary-descope-tunnel-production.json",
    production_security_profile_path="profiles/security/descope-tunnel-production-read-only.json",
    tunnel_profile_id="arch-gpt-p1-06i-descope-tunnel-v1",
    security_profile_id="arch-gpt-p1-06i-tunnel-security-v1",
    production_profile_id="arch-gpt-p1-06i-production-tunnel-v1",
    production_security_profile_id="arch-gpt-p1-06i-production-tunnel-security-v1",
    tunnel_id="tunnel_00000000000000000000000000000001",
    authorization_server=(
        "https://identity.example.invalid/v1/apps/agentic/"
        "PExampleDestination00000000/RSExampleDestination00000002"
    ),
    backend_port=8894,
    tunnel_health_port=8895,
)

SECONDARY = TunnelRoute(
    route_id=SECONDARY_ROUTE,
    tunnel_profile_path="profiles/activation/climax-descope-tunnel-second.json",
    security_profile_path="profiles/security/climax-descope-tunnel-second-read-only.json",
    production_profile_path="profiles/activation/climax-descope-tunnel-second-production.json",
    production_security_profile_path=(
        "profiles/security/climax-descope-tunnel-second-production-read-only.json"
    ),
    tunnel_profile_id="climax-secondary-descope-tunnel-v1",
    security_profile_id="climax-secondary-tunnel-security-v1",
    production_profile_id="climax-secondary-production-tunnel-v1",
    production_security_profile_id="climax-secondary-production-tunnel-security-v1",
    tunnel_id="tunnel_00000000000000000000000000000002",
    authorization_server=(
        "https://identity.example.invalid/v1/apps/agentic/"
        "PExampleDestination00000000/MSExampleDestination00000003"
    ),
    backend_port=8898,
    tunnel_health_port=8899,
)

_ROUTES = (PRIMARY, SECONDARY)
_BY_ID = {route.route_id: route for route in _ROUTES}
_BY_TUNNEL_PROFILE = {route.tunnel_profile_path: route for route in _ROUTES}
_BY_SECURITY_PROFILE = {route.security_profile_path: route for route in _ROUTES}
_BY_PRODUCTION_PROFILE = {route.production_profile_path: route for route in _ROUTES}
_BY_PRODUCTION_SECURITY = {
    route.production_security_profile_path: route for route in _ROUTES
}


def _lookup(mapping: Mapping[str, TunnelRoute], value: str, label: str) -> TunnelRoute:
    try:
        return mapping[value]
    except KeyError as exc:
        raise ValueError(f"unsupported {label}: {value}") from exc


def selected_route(environ: Mapping[str, str] | None = None) -> TunnelRoute:
    import os

    source = os.environ if environ is None else environ
    return _lookup(_BY_ID, source.get(ROUTE_ENV, PRIMARY_ROUTE), "tunnel route")


def route_for_tunnel_profile(path: str) -> TunnelRoute:
    return _lookup(_BY_TUNNEL_PROFILE, path, "tunnel profile path")


def route_for_security_profile(path: str) -> TunnelRoute:
    return _lookup(_BY_SECURITY_PROFILE, path, "security profile path")


def route_for_production_profile(path: str) -> TunnelRoute:
    return _lookup(_BY_PRODUCTION_PROFILE, path, "production profile path")


def route_for_production_security_profile(path: str) -> TunnelRoute:
    return _lookup(_BY_PRODUCTION_SECURITY, path, "production security profile path")


def route_for_id(route_id: str) -> TunnelRoute:
    return _lookup(_BY_ID, route_id, "tunnel route")


__all__ = [
    "SECONDARY",
    "SECONDARY_ROUTE",
    "ROUTE_ENV",
    "PRIMARY",
    "PRIMARY_ROUTE",
    "TunnelRoute",
    "route_for_id",
    "route_for_production_profile",
    "route_for_production_security_profile",
    "route_for_security_profile",
    "route_for_tunnel_profile",
    "selected_route",
]
