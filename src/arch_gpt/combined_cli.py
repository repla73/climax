"""Compose the CLImax service commands for existing Python installations."""
from __future__ import annotations

import click

from arch_gpt.main_cli import backup_group
from arch_gpt.production_cli import config_group, doctor, paths_command
from arch_gpt.production_lifecycle import service_group as production_service_group
from arch_gpt.tunnel_cli import tunnel_group


# The legacy direct service and its destructive data command stay on the
# original entry point. Register only the production-safe commands here.
@click.group(commands={
    "paths": paths_command,
    "config": config_group,
    "doctor": doctor,
    "service": production_service_group,
    "backup": backup_group,
    "tunnel": tunnel_group,
})
def main() -> None:
    """Manage the CLImax service and its backups."""


__all__ = ["main"]


if __name__ == "__main__":
    main()
