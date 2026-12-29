"""CLImax diagnostics for the legacy Python service."""
from __future__ import annotations

import os
import re
import shutil
import stat
from dataclasses import asdict
from pathlib import Path

import click

from arch_gpt import _lifecycle_impl as core
from arch_gpt.mcp import ReadOnlyToolCatalog
from arch_gpt.production_backend import _validate_overlay
from arch_gpt.production_lifecycle import (
    MANAGED_PYTHON,
    MAX_ENVIRONMENT_BYTES,
    RUNNING_STATES,
    STOPPED_ENABLED_STATE,
    _require_legacy_units_absent,
    _paths,
    _query_unit_state,
)
from arch_gpt.production_profile import ProductionTunnelProfile
from arch_gpt.production_runner import _configuration as _runtime_configuration
from arch_gpt.production_runner import check as runtime_check
from arch_gpt.production_security import ProductionSecurityProfile
from arch_gpt.runtime_root import resolve_runtime_root
from arch_gpt.security import SecurityProfile
from arch_gpt.tunnel import OPENAI_TUNNEL_ORIGIN

_ENVIRONMENT_KEY = re.compile(r"[A-Z][A-Z0-9_]*")


def _load(root: Path | None = None) -> tuple[
    Path,
    ProductionTunnelProfile,
    ProductionSecurityProfile,
    SecurityProfile,
]:
    runtime_root = resolve_runtime_root(root)
    profile = ProductionTunnelProfile.load(runtime_root)
    production_security = ProductionSecurityProfile.load(runtime_root)
    base_security = SecurityProfile.load(runtime_root)
    _validate_overlay(profile, production_security, base_security)
    ReadOnlyToolCatalog(runtime_root)
    return runtime_root, profile, production_security, base_security


def _private_regular(path: Path, maximum: int) -> bool:
    try:
        metadata = path.lstat()
    except OSError:
        return False
    return (
        stat.S_ISREG(metadata.st_mode)
        and not stat.S_ISLNK(metadata.st_mode)
        and metadata.st_uid == os.getuid()
        and metadata.st_gid == os.getgid()
        and metadata.st_mode & 0o077 == 0
        and metadata.st_size <= maximum
    )


def _read_runtime_environment(path: Path) -> dict[str, str]:
    """Read the exact private unquoted EnvironmentFile format used by C5."""
    metadata = path.lstat()
    if (
        stat.S_ISLNK(metadata.st_mode)
        or not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid != os.getuid()
        or metadata.st_gid != os.getgid()
        or metadata.st_mode & 0o077
        or metadata.st_size > MAX_ENVIRONMENT_BYTES
    ):
        raise ValueError("production environment file is not a private bounded operator file")

    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISREG(opened.st_mode)
            or (opened.st_dev, opened.st_ino) != (metadata.st_dev, metadata.st_ino)
            or opened.st_uid != os.getuid()
            or opened.st_gid != os.getgid()
            or opened.st_mode & 0o077
        ):
            raise ValueError("production environment file identity changed while opening")
        raw = bytearray()
        while True:
            chunk = os.read(descriptor, min(64 * 1024, MAX_ENVIRONMENT_BYTES + 1 - len(raw)))
            if not chunk:
                break
            raw.extend(chunk)
            if len(raw) > MAX_ENVIRONMENT_BYTES:
                raise ValueError("production environment file exceeds the reviewed bound")
    finally:
        os.close(descriptor)

    try:
        lines = raw.decode("utf-8").splitlines()
    except UnicodeDecodeError as exc:
        raise ValueError("production environment file is not UTF-8") from exc

    values: dict[str, str] = {}
    for number, line in enumerate(lines, 1):
        if not line or line.startswith("#"):
            continue
        if line.strip() != line or "=" not in line:
            raise ValueError(f"malformed production environment line {number}")
        key, value = line.split("=", 1)
        if _ENVIRONMENT_KEY.fullmatch(key) is None or key in values:
            raise ValueError(f"malformed or duplicate production environment key on line {number}")
        if (
            not value
            or value.strip() != value
            or any(ord(character) < 33 or ord(character) > 126 for character in value)
        ):
            raise ValueError(f"malformed production environment value for {key}")
        values[key] = value
    if not values:
        raise ValueError("production environment file contains no variables")
    return values


def _managed_python_ready() -> bool:
    try:
        metadata = MANAGED_PYTHON.lstat()
        resolved = MANAGED_PYTHON.resolve(strict=True)
    except OSError:
        return False
    return (
        (stat.S_ISREG(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode))
        and resolved.is_file()
        and bool(metadata.st_mode & stat.S_IXUSR)
    )


@click.command("paths")
def paths_command() -> None:
    core._emit({key: str(value) for key, value in _paths().items()})


@click.group("config")
def config_group() -> None:
    """Validate the immutable production package configuration."""


@config_group.command("validate")
@click.option("--root", type=click.Path(path_type=Path, exists=True, file_okay=False))
def config_validate(root: Path | None) -> None:
    runtime_root, profile, security, _ = _load(root)
    core._emit({
        "status": "pass",
        "runtime_root": str(runtime_root),
        "profile_id": profile.profile_id,
        "security_profile_id": security.profile_id,
        "activation_state": profile.activation_state,
        "resource": f"{OPENAI_TUNNEL_ORIGIN}/v1/mcp/<tunnel_id>",
        "backend": f"{profile.backend_bind}:{profile.service_port}",
        "health": f"{profile.tunnel_health_bind}:{profile.tunnel_health_port}",
        "unit": "arch-gpt.service",
        "managed_python": str(MANAGED_PYTHON),
        "public_ingress": False,
        "nginx_changes": False,
    })


@click.command("doctor")
@click.option("--root", type=click.Path(path_type=Path, exists=True, file_okay=False))
@click.option("--runtime", "perform_runtime_check", is_flag=True)
def doctor(root: Path | None, perform_runtime_check: bool) -> None:
    _, profile, security, _ = _load(root)
    resolved = _paths()
    managed_python = _managed_python_ready()
    environment_file = _private_regular(resolved["environment_file"], MAX_ENVIRONMENT_BYTES)
    checks: dict[str, object] = {
        "production_profile": "pass",
        "production_security": "pass",
        "inactive_profile": profile.activation_state == "inactive_operator_install_required",
        "single_worker": profile.runtime_workers == security.runtime_workers == 1,
        "loopback_backend": profile.backend_bind == "127.0.0.1",
        "loopback_health": profile.tunnel_health_bind == "127.0.0.1",
        "secondary_reserved_range_untouched": not 8778 <= profile.service_port <= 8878,
        "systemctl_available": shutil.which("systemctl") is not None,
        "unit_name": resolved["user_unit"].name == "arch-gpt.service",
        "unit_state": "not_checked",
        "legacy_units": "not_checked",
        "managed_python": managed_python,
        "environment_file": environment_file,
        "public_ingress_disabled": not profile.public_ingress,
        "nginx_changes_disabled": not profile.nginx_changes,
    }
    if perform_runtime_check:
        try:
            if not managed_python:
                raise click.ClickException("fixed managed interpreter is not ready")
            if not environment_file:
                raise click.ClickException("production environment file is not ready")
            _require_legacy_units_absent()
            unit_state = _query_unit_state()
            allowed = {
                core.SAFE_ABSENT_STATE,
                core.SAFE_INSTALLED_STATE,
                STOPPED_ENABLED_STATE,
                *RUNNING_STATES,
            }
            if unit_state not in allowed:
                raise click.ClickException("production unit is not in an exact safe state")
            checks["unit_state"] = asdict(unit_state)
            checks["legacy_units"] = "absent"
            runtime_environment = _read_runtime_environment(resolved["environment_file"])
            checks["runtime"] = runtime_check(_runtime_configuration(runtime_environment))
        except click.ClickException:
            raise
        except Exception as exc:
            raise click.ClickException(f"production runtime validation failed: {exc}") from exc
    informational = {"managed_python", "environment_file", "unit_state", "legacy_units"}
    required = [value for key, value in checks.items() if key not in informational]
    status = "pass" if all(
        isinstance(value, dict) or value in {True, "pass"} for value in required
    ) else "fail"
    core._emit({"status": status, "checks": checks})


__all__ = ["config_group", "doctor", "paths_command"]
