"""Resolve the immutable runtime assets from a source checkout or installed wheel."""
from __future__ import annotations

import os
import stat
import sys
from pathlib import Path
from typing import Mapping

from arch_gpt.tunnel_routes import selected_route

_REQUIRED_FILES = (
    "profiles/activation/primary-descope-direct.json",
    "profiles/activation/primary-descope-tunnel.json",
    "profiles/ingress/primary-nginx-direct.json",
    "profiles/mcp/read-only.json",
    "profiles/security/read-only.json",
    "profiles/security/descope-direct-read-only.json",
    "profiles/security/descope-tunnel-read-only.json",
    "schemas/v1/ingress-profile.schema.json",
    "schemas/v1/mcp-server-profile.schema.json",
    "schemas/v1/tools/project_get_state.request.schema.json",
)

# Current carriers do not consume the historical direct/tunnel profiles. Keep
# these fixed requirements with the resolver, rather than letting a caller
# supply an arbitrary list of assets that can weaken its selected mode.
_MODE_FILES = {
    "selection": ("schemas/climax-authentication-config.schema.json",),
    "connections": ("schemas/climax-configuration-v3.schema.json",),
    "provider": (
        "packages/ingress/bundle/node",
        "packages/ingress/bundle/provider-bridge.mjs",
    ),
    "personal": (
        "schemas/climax-authentication-config.schema.json",
        "profiles/security/read-only.json",
        "packages/ingress/bundle/node",
        "packages/ingress/bundle/personal-bridge.mjs",
    ),
}


class RuntimeRootError(RuntimeError):
    """Raised when packaged runtime assets cannot be resolved safely."""


def resolve_runtime_root(
    override: Path | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    mode: str = "legacy",
) -> Path:
    """Return a verified runtime root without requiring a Git checkout after install."""
    if mode != "legacy" and mode not in _MODE_FILES:
        raise RuntimeRootError(f"unsupported runtime mode: {mode}")
    candidates: list[Path]
    if override is not None:
        candidates = [override]
    else:
        source = os.environ if environ is None else environ
        configured = source.get("ARCH_GPT_RUNTIME_ROOT")
        candidates = (
            [Path(configured)]
            if configured
            else [
                Path(sys.prefix) / "share" / "climax",
                Path(sys.prefix) / "share" / "arch-gpt",  # Earlier installed wheels.
                Path(__file__).resolve().parents[2],
            ]
        )
    failures: list[str] = []
    for candidate in candidates:
        try:
            return _verify_runtime_root(candidate, environ=environ, mode=mode)
        except RuntimeRootError as exc:
            failures.append(str(exc))
    raise RuntimeRootError("unable to resolve CLImax runtime assets: " + "; ".join(failures))


def _verify_runtime_root(
    candidate: Path, *, environ: Mapping[str, str] | None = None, mode: str = "legacy"
) -> Path:
    try:
        metadata = candidate.lstat()
    except OSError as exc:
        raise RuntimeRootError(f"runtime root is missing: {candidate}") from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
        raise RuntimeRootError(f"runtime root must be a regular non-symlink directory: {candidate}")
    root = candidate.resolve(strict=True)
    if mode == "legacy":
        route = selected_route(environ)
        required_files = _REQUIRED_FILES + (
            route.tunnel_profile_path,
            route.security_profile_path,
            route.production_profile_path,
            route.production_security_profile_path,
        )
    else:
        required_files = _MODE_FILES[mode]
    for relative in required_files:
        path = root / relative
        try:
            item = path.lstat()
        except OSError as exc:
            raise RuntimeRootError(f"runtime asset is missing: {relative}") from exc
        if stat.S_ISLNK(item.st_mode) or not stat.S_ISREG(item.st_mode):
            raise RuntimeRootError(f"runtime asset must be a regular non-symlink file: {relative}")
        if not path.resolve(strict=True).is_relative_to(root):
            raise RuntimeRootError(f"runtime asset escaped its root: {relative}")
    try:
        if mode == "personal":
            from arch_gpt.security import SecurityProfile

            SecurityProfile.load(root)
        if mode != "legacy":
            return root
        from arch_gpt.direct_security import DirectSecurityProfile
        from arch_gpt.tunnel import TunnelProfile
        from arch_gpt.tunnel_security import TunnelSecurityProfile

        DirectSecurityProfile.load(root)
        TunnelProfile.load(root, route.tunnel_profile_path)
        TunnelSecurityProfile.load(root, route.security_profile_path)
    except (OSError, ValueError) as exc:
        raise RuntimeRootError(f"runtime connectivity asset is invalid: {exc}") from exc
    return root


__all__ = ["RuntimeRootError", "resolve_runtime_root"]
