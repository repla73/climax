"""CLImax service controls for the v0.10.0 Python package."""
from __future__ import annotations

import os
import re
import stat
from dataclasses import asdict
from pathlib import Path

import click

from arch_gpt import _lifecycle_impl as core
from arch_gpt._lifecycle_impl import _query_named_unit_state
from arch_gpt.mcp import ReadOnlyToolCatalog
from arch_gpt.production_backend import _validate_overlay
from arch_gpt.production_profile import ProductionTunnelProfile
from arch_gpt.production_security import ProductionSecurityProfile
from arch_gpt.runtime_root import resolve_runtime_root
from arch_gpt.security import SecurityProfile

UNIT_NAME = "arch-gpt.service"
LEGACY_UNITS = (
    "arch-gpt-direct.service",
    "arch-gpt-canary.service",
    "tunnel-client-arch-gpt-canary.service",
)
ENVIRONMENT_NAME = "production.env"
MANAGED_PYTHON = Path("/opt/climax-legacy/venv/bin/python")
START_CONFIRMATION = "START-CLImax-PRODUCTION"
ENABLE_CONFIRMATION = "ENABLE-CLImax-PRODUCTION"
DISABLE_CONFIRMATION = "DISABLE-CLImax-PRODUCTION"
RUNNING_DISABLED_STATE = core.UnitState("loaded", "active", "running", "disabled")
RUNNING_ENABLED_STATE = core.UnitState("loaded", "active", "running", "enabled")
STOPPED_ENABLED_STATE = core.UnitState("loaded", "inactive", "dead", "enabled")
RUNNING_STATES = frozenset({RUNNING_DISABLED_STATE, RUNNING_ENABLED_STATE})
MAX_ENVIRONMENT_BYTES = 64 * 1024
_SAFE_SYSTEMD_ATOM = re.compile(r"[A-Za-z0-9_./:@+,-]+")


def _load_production(root: Path | None = None) -> tuple[Path, ProductionTunnelProfile]:
    runtime_root = resolve_runtime_root(root)
    profile = ProductionTunnelProfile.load(runtime_root)
    production_security = ProductionSecurityProfile.load(runtime_root)
    base_security = SecurityProfile.load(runtime_root)
    _validate_overlay(profile, production_security, base_security)
    ReadOnlyToolCatalog(runtime_root)
    return runtime_root, profile


def _paths() -> dict[str, Path]:
    resolved = core.paths()
    resolved["user_unit"] = resolved["user_unit"].with_name(UNIT_NAME)
    resolved["managed_python"] = MANAGED_PYTHON
    resolved["environment_file"] = resolved["config"] / ENVIRONMENT_NAME
    return resolved


def _query_unit_state() -> core.UnitState:
    return _query_named_unit_state(UNIT_NAME)


def _legacy_units_absent() -> bool:
    return all(_query_named_unit_state(unit) == core.SAFE_ABSENT_STATE for unit in LEGACY_UNITS)


def _require_legacy_units_absent() -> None:
    if not _legacy_units_absent():
        raise click.ClickException(
            "Cannot confirm removal of older services. Check systemctl --user show " + " ".join(LEGACY_UNITS)
        )


def _atom(value: str, label: str) -> str:
    if not value or _SAFE_SYSTEMD_ATOM.fullmatch(value) is None:
        raise click.ClickException(f"unsafe {label} for systemd unit")
    return value


def _interpreter() -> Path:
    candidate = MANAGED_PYTHON
    _atom(str(candidate), "managed interpreter path")
    try:
        metadata = candidate.lstat()
        resolved = candidate.resolve(strict=True)
    except OSError as exc:
        raise click.ClickException("fixed managed interpreter is missing") from exc
    if not (stat.S_ISREG(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode)) or not resolved.is_file():
        raise click.ClickException("fixed managed interpreter is not executable package material")
    if not metadata.st_mode & stat.S_IXUSR:
        raise click.ClickException("fixed managed interpreter is not owner-executable")
    return candidate


def _environment_file(resolved: dict[str, Path]) -> Path:
    path = resolved["environment_file"]
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise click.ClickException("production environment file is missing") from exc
    if (
        stat.S_ISLNK(metadata.st_mode)
        or not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid != os.getuid()
        or metadata.st_gid != os.getgid()
        or metadata.st_mode & 0o077
        or metadata.st_size > MAX_ENVIRONMENT_BYTES
    ):
        raise click.ClickException("production environment file is not a private bounded operator file")
    return path


def render_user_unit(profile: ProductionTunnelProfile, resolved: dict[str, Path]) -> str:
    if profile.activation_state != "inactive_operator_install_required":
        raise click.ClickException("only the reviewed package may install the production unit")
    interpreter = _interpreter()
    environment_file = resolved["environment_file"]
    audit_path = resolved["state"] / "audit.jsonl"
    interpreter_text = _atom(str(interpreter), "managed interpreter path")
    environment_text = _atom(str(environment_file), "EnvironmentFile path")
    audit_text = _atom(str(audit_path), "audit path")
    return "\n".join(
        [
            "[Unit]",
            "Description=CLImax MCP service",
            "After=network-online.target",
            "Wants=network-online.target",
            "StartLimitIntervalSec=300",
            "StartLimitBurst=3",
            "",
            "[Service]",
            "Type=simple",
            f"EnvironmentFile={environment_text}",
            f"Environment=ARCH_GPT_AUDIT_PATH={audit_text}",
            "Environment=PYTHONDONTWRITEBYTECODE=1",
            "Environment=PYTHONNOUSERSITE=1",
            "Environment=PIP_DISABLE_PIP_VERSION_CHECK=1",
            "Environment=PIP_NO_CACHE_DIR=1",
            f"ExecStartPre={interpreter_text} -I -B -m arch_gpt.production_runner --check",
            f"ExecStart={interpreter_text} -I -B -m arch_gpt.production_runner",
            "Restart=on-failure",
            "RestartSec=5s",
            "TimeoutStartSec=45s",
            "TimeoutStopSec=20s",
            "KillMode=mixed",
            "SendSIGKILL=yes",
            "UMask=0077",
            "NoNewPrivileges=yes",
            "RestrictSUIDSGID=yes",
            "LockPersonality=yes",
            "RestrictRealtime=yes",
            "",
            "[Install]",
            "WantedBy=default.target",
            "",
        ]
    )


def _completed(operation: str, completed: object) -> None:
    if getattr(completed, "returncode", 1) != 0:
        stderr = str(getattr(completed, "stderr", "")).strip()
        raise click.ClickException(f"systemd {operation} failed: {stderr or 'unknown error'}")


def _confirm(value: str, expected: str, label: str) -> None:
    if value != expected:
        raise click.ClickException(f"production {label} confirmation mismatch")


@click.group("service")
def service_group() -> None:
    """Manage the CLImax service."""


@service_group.command("install")
@click.option("--user", "user_mode", is_flag=True, required=True)
@click.option("--root", type=click.Path(path_type=Path, exists=True, file_okay=False))
def install(user_mode: bool, root: Path | None) -> None:
    del user_mode
    _, profile = _load_production(root)
    resolved = _paths()
    target = resolved["user_unit"]
    with core._lifecycle_lock(resolved):
        if target.exists() or target.is_symlink():
            raise click.ClickException("production service unit already exists")
        core._require_unit_state(_query_unit_state(), {core.SAFE_ABSENT_STATE}, "service install")
        _require_legacy_units_absent()
        for key in ("state", "runtime"):
            core._regular_directory(resolved[key], private=True)
        core._regular_directory(target.parent, private=False)
        _interpreter()
        _environment_file(resolved)
        published = False
        try:
            with core._exclusive_output(target) as handle:
                handle.write(render_user_unit(profile, resolved).encode("utf-8"))
            published = True
            core._daemon_reload()
            state = _query_unit_state()
            core._require_unit_state(state, {core.SAFE_INSTALLED_STATE}, "service install")
            _require_legacy_units_absent()
        except Exception:
            if published:
                try:
                    core._safe_unlink_regular(target)
                finally:
                    try:
                        core._daemon_reload()
                    except Exception:
                        pass
            raise
    core._emit({
        "status": "installed_inactive",
        "unit_name": UNIT_NAME,
        "unit": str(target),
        "managed_python": str(MANAGED_PYTHON),
        "environment_file": str(resolved["environment_file"]),
        "legacy_units_absent": True,
        "systemd": asdict(state),
        "started": False,
        "enabled": False,
        "profile_id": profile.profile_id,
    })


@service_group.command("status")
def status() -> None:
    resolved = _paths()
    target = resolved["user_unit"]
    state = _query_unit_state()
    core._emit({
        "installed": target.is_file() and not target.is_symlink(),
        "unit_name": UNIT_NAME,
        "unit": str(target),
        "managed_python": str(MANAGED_PYTHON),
        "environment_file": str(resolved["environment_file"]),
        "legacy_units_absent": _legacy_units_absent(),
        "systemd": asdict(state),
    })


@service_group.command("start")
@click.option("--confirm", required=True)
def start(confirm: str) -> None:
    _confirm(confirm, START_CONFIRMATION, "activation")
    resolved = _paths()
    with core._lifecycle_lock(resolved):
        core._require_unit_state(_query_unit_state(), {core.SAFE_INSTALLED_STATE}, "service start")
        _require_legacy_units_absent()
        _interpreter()
        _environment_file(resolved)
        _completed("start", core._systemctl("start", UNIT_NAME))
        state = _query_unit_state()
        core._require_unit_state(state, {RUNNING_DISABLED_STATE}, "service start")
        _require_legacy_units_absent()
    core._emit({"status": "running", "enabled": False, "unit_name": UNIT_NAME, "systemd": asdict(state)})


@service_group.command("restart")
@click.option("--confirm", required=True)
def restart(confirm: str) -> None:
    _confirm(confirm, START_CONFIRMATION, "activation")
    resolved = _paths()
    with core._lifecycle_lock(resolved):
        before = _query_unit_state()
        core._require_unit_state(before, RUNNING_STATES, "service restart")
        _require_legacy_units_absent()
        _interpreter()
        _environment_file(resolved)
        _completed("restart", core._systemctl("restart", UNIT_NAME))
        state = _query_unit_state()
        core._require_unit_state(state, {before}, "service restart")
        _require_legacy_units_absent()
    core._emit({"status": "running", "enabled": state == RUNNING_ENABLED_STATE, "unit_name": UNIT_NAME, "systemd": asdict(state)})


@service_group.command("enable")
@click.option("--confirm", required=True)
def enable(confirm: str) -> None:
    _confirm(confirm, ENABLE_CONFIRMATION, "enablement")
    resolved = _paths()
    with core._lifecycle_lock(resolved):
        core._require_unit_state(_query_unit_state(), {RUNNING_DISABLED_STATE}, "service enable")
        _require_legacy_units_absent()
        _interpreter()
        _environment_file(resolved)
        _completed("enable", core._systemctl("enable", UNIT_NAME))
        state = _query_unit_state()
        core._require_unit_state(state, {RUNNING_ENABLED_STATE}, "service enable")
    core._emit({"status": "running_enabled", "enabled": True, "unit_name": UNIT_NAME, "systemd": asdict(state)})


@service_group.command("disable")
@click.option("--confirm", required=True)
def disable(confirm: str) -> None:
    _confirm(confirm, DISABLE_CONFIRMATION, "disablement")
    resolved = _paths()
    with core._lifecycle_lock(resolved):
        before = _query_unit_state()
        core._require_unit_state(before, {RUNNING_ENABLED_STATE, STOPPED_ENABLED_STATE}, "service disable")
        _completed("disable", core._systemctl("disable", UNIT_NAME))
        state = _query_unit_state()
        expected = RUNNING_DISABLED_STATE if before == RUNNING_ENABLED_STATE else core.SAFE_INSTALLED_STATE
        core._require_unit_state(state, {expected}, "service disable")
    core._emit({"status": "disabled", "enabled": False, "unit_name": UNIT_NAME, "systemd": asdict(state)})


@service_group.command("stop")
def stop() -> None:
    resolved = _paths()
    with core._lifecycle_lock(resolved):
        before = _query_unit_state()
        allowed = {core.SAFE_INSTALLED_STATE, STOPPED_ENABLED_STATE, *RUNNING_STATES}
        core._require_unit_state(before, allowed, "service stop")
        if before in RUNNING_STATES:
            _completed("stop", core._systemctl("stop", UNIT_NAME))
        state = _query_unit_state()
        expected = STOPPED_ENABLED_STATE if before == RUNNING_ENABLED_STATE else core.SAFE_INSTALLED_STATE
        if before == STOPPED_ENABLED_STATE:
            expected = STOPPED_ENABLED_STATE
        core._require_unit_state(state, {expected}, "service stop")
    core._emit({"status": "stopped", "enabled": state == STOPPED_ENABLED_STATE, "unit_name": UNIT_NAME, "systemd": asdict(state)})


@service_group.command("uninstall")
@click.option("--user", "user_mode", is_flag=True, required=True)
def uninstall(user_mode: bool) -> None:
    del user_mode
    resolved = _paths()
    target = resolved["user_unit"]
    with core._lifecycle_lock(resolved):
        exists = target.exists() or target.is_symlink()
        state = _query_unit_state()
        core._require_unit_state(
            state,
            {core.SAFE_INSTALLED_STATE} if exists else {core.SAFE_ABSENT_STATE},
            "service uninstall",
        )
        if exists:
            core._safe_unlink_regular(target)
            core._daemon_reload()
            state = _query_unit_state()
            core._require_unit_state(state, {core.SAFE_ABSENT_STATE}, "service uninstall")
    core._emit({"status": "uninstalled", "unit_name": UNIT_NAME, "unit": str(target), "systemd": asdict(state)})


__all__ = [
    "DISABLE_CONFIRMATION",
    "ENABLE_CONFIRMATION",
    "ENVIRONMENT_NAME",
    "LEGACY_UNITS",
    "MANAGED_PYTHON",
    "RUNNING_DISABLED_STATE",
    "RUNNING_ENABLED_STATE",
    "RUNNING_STATES",
    "START_CONFIRMATION",
    "STOPPED_ENABLED_STATE",
    "UNIT_NAME",
    "_environment_file",
    "_legacy_units_absent",
    "_load_production",
    "_paths",
    "_query_named_unit_state",
    "_query_unit_state",
    "render_user_unit",
    "service_group",
]
