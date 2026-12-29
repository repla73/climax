"""User-manager-compatible rendering for the CLImax direct service unit."""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Mapping

import click


def _quote_systemd(value: str) -> str:
    if not value or "\n" in value or "\r" in value or "\0" in value:
        raise click.ClickException("unsafe value for systemd unit")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _absolute_path(value: Path, label: str) -> Path:
    path = value.expanduser()
    if not path.is_absolute():
        raise click.ClickException(f"{label} must be absolute")
    rendered = str(path)
    if "\n" in rendered or "\r" in rendered or "\0" in rendered:
        raise click.ClickException(f"{label} contains an unsafe character")
    return path


def render_user_unit(
    profile: object,
    resolved: Mapping[str, Path],
    *,
    python_executable: Path | None = None,
) -> str:
    """Render the reviewed user service without privileged namespace controls.

    The interpreter path intentionally preserves the virtual-environment path;
    resolving the symlink would escape the installed CLImax environment.
    """

    if getattr(profile, "activation_state", None) != "inactive_operator_install_required":
        raise click.ClickException("only the reviewed inactive profile may be installed")
    for key in ("config", "state", "runtime", "user_unit"):
        if key not in resolved:
            raise click.ClickException(f"missing resolved lifecycle path: {key}")
    interpreter = _absolute_path(python_executable or Path(sys.executable), "python executable")
    env_file = _absolute_path(resolved["config"] / "direct.env", "environment file")
    audit_path = _absolute_path(resolved["state"] / "audit.jsonl", "audit path")
    if any(character.isspace() for character in str(env_file)):
        raise click.ClickException("environment file path must not contain whitespace")

    return "\n".join(
        [
            "[Unit]",
            "Description=CLImax inactive Descope direct profile",
            "After=network-online.target",
            "Wants=network-online.target",
            "",
            "[Service]",
            "Type=simple",
            f"EnvironmentFile={env_file}",
            f"Environment={_quote_systemd('ARCH_GPT_AUDIT_PATH=' + str(audit_path))}",
            f"ExecStartPre={_quote_systemd(str(interpreter))} -m arch_gpt.main_cli doctor --runtime",
            f"ExecStart={_quote_systemd(str(interpreter))} -m arch_gpt.direct_runner",
            "Restart=no",
            "UMask=0077",
            "NoNewPrivileges=yes",
            "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
            "RestrictSUIDSGID=yes",
            "LockPersonality=yes",
            "RestrictRealtime=yes",
            "# User-manager compatibility: PrivateTmp, PrivateDevices and ProtectSystem are intentionally omitted.",
            "# ProtectHome=read-only and ReadWritePaths= are intentionally omitted; the process remains loopback-only and unprivileged.",
            "",
            "[Install]",
            "WantedBy=default.target",
            "",
        ]
    )


__all__ = ["render_user_unit"]
