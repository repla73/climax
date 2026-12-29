"""Read-only CLI inspection surface for the Descope Secure MCP Tunnel profile."""
from __future__ import annotations

import json
from pathlib import Path

import click

from arch_gpt.direct import DirectProfile
from arch_gpt.mcp import ReadOnlyToolCatalog
from arch_gpt.runtime_root import RuntimeRootError, resolve_runtime_root
from arch_gpt.security import SecurityProfile
from arch_gpt.tunnel import TunnelProfile, TunnelProfileError
from arch_gpt.tunnel_security import TunnelSecurityProfile, TunnelSecurityProfileError


def _emit(payload: object) -> None:
    click.echo(json.dumps(payload, sort_keys=True, separators=(",", ":")))


def _load(root: Path | None) -> tuple[Path, TunnelProfile, TunnelSecurityProfile]:
    try:
        runtime_root = resolve_runtime_root(root)
        return runtime_root, TunnelProfile.load(runtime_root), TunnelSecurityProfile.load(runtime_root)
    except (RuntimeRootError, TunnelProfileError, TunnelSecurityProfileError, OSError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc


@click.group("tunnel")
def tunnel_group() -> None:
    """Inspect the inactive Secure MCP Tunnel profile."""


@tunnel_group.command("validate")
@click.option("--root", type=click.Path(path_type=Path, exists=True, file_okay=False))
def validate(root: Path | None) -> None:
    runtime_root, profile, tunnel_security = _load(root)
    direct = DirectProfile.load(runtime_root)
    base_security = SecurityProfile.load(runtime_root)
    catalog = ReadOnlyToolCatalog(runtime_root)
    if profile.required_scope != base_security.required_scope:
        raise click.ClickException("tunnel scope differs from the base security profile")
    if profile.service_port == direct.service_port:
        raise click.ClickException("direct and tunnel profiles must not share a service port")
    _emit(
        {
            "status": "pass",
            "runtime_root": str(runtime_root),
            "profile_id": profile.profile_id,
            "security_profile_id": tunnel_security.profile_id,
            "activation_state": profile.activation_state,
            "provider": tunnel_security.provider,
            "backend": f"{profile.backend_bind}:{profile.service_port}",
            "health": f"{profile.tunnel_health_bind}:{profile.tunnel_health_port}",
            "outbound_only": tunnel_security.outbound_only,
            "persistent_units": tunnel_security.persistent_units,
            "direct_resource_unchanged": direct.resource_uri,
            "required_scope": profile.required_scope,
            "tool_count": len(catalog.list_tools()),
        }
    )


@tunnel_group.command("doctor")
@click.option("--root", type=click.Path(path_type=Path, exists=True, file_okay=False))
@click.option("--runtime", "runtime_check", is_flag=True)
def doctor(root: Path | None, runtime_check: bool) -> None:
    runtime_root, profile, tunnel_security = _load(root)
    catalog = ReadOnlyToolCatalog(runtime_root)
    payload: dict[str, object] = {
        "status": "pass",
        "runtime_assets": "pass",
        "activation_state": profile.activation_state,
        "single_worker": profile.runtime_workers == tunnel_security.runtime_workers == 1,
        "loopback": profile.backend_bind == profile.tunnel_health_bind == "127.0.0.1",
        "secondary_reserved_range_untouched": all(
            not 8778 <= port <= 8878 for port in (profile.service_port, profile.tunnel_health_port)
        ),
        "outbound_only": tunnel_security.outbound_only,
        "persistent_units": tunnel_security.persistent_units,
        "tool_count": len(catalog.list_tools()),
    }
    if runtime_check:
        try:
            secrets = profile.resolve_environment()
        except Exception as exc:
            raise click.ClickException(f"tunnel runtime environment failed validation: {exc}") from exc
        payload["runtime_environment"] = "pass"
        payload["tunnel_id"] = secrets.tunnel_id
        payload["resource"] = secrets.resource_uri
        payload["authorization_server"] = secrets.authorization_server
        payload["tunnel_client_sha256"] = secrets.tunnel_client_sha256
    _emit(payload)


__all__ = ["tunnel_group"]
