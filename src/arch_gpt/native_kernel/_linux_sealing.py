from __future__ import annotations

import fcntl
import os
import sys

# Stable Linux UAPI values from linux/fcntl.h. CPython may omit the symbolic
# exports depending on build headers even when the running Linux kernel
# supports memfd sealing. CLImax owns these ABI bindings explicitly.
F_ADD_SEALS = 1033
F_GET_SEALS = 1034
F_SEAL_SEAL = 0x0001
F_SEAL_SHRINK = 0x0002
F_SEAL_GROW = 0x0004
F_SEAL_WRITE = 0x0008
FULL_SEALS = F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE

_SYMBOLS = {
    "F_ADD_SEALS": F_ADD_SEALS,
    "F_GET_SEALS": F_GET_SEALS,
    "F_SEAL_SEAL": F_SEAL_SEAL,
    "F_SEAL_SHRINK": F_SEAL_SHRINK,
    "F_SEAL_GROW": F_SEAL_GROW,
    "F_SEAL_WRITE": F_SEAL_WRITE,
}


def install_fcntl_sealing_abi() -> None:
    """Install stable seal symbols before native-kernel submodules import.

    Installing integer names is side-effect free and keeps package import
    deterministic even when CPython omitted Linux-specific exports. Actual
    sealing operations remain Linux-gated and are proven by
    probe_memfd_sealing() before admission.
    """
    for name, value in _SYMBOLS.items():
        setattr(fcntl, name, value)


def add_full_seals(fd: int) -> None:
    if not sys.platform.startswith("linux"):
        raise OSError("memfd sealing requires Linux")
    fcntl.fcntl(fd, F_ADD_SEALS, FULL_SEALS)


def get_seals(fd: int) -> int:
    if not sys.platform.startswith("linux"):
        raise OSError("memfd sealing requires Linux")
    return int(fcntl.fcntl(fd, F_GET_SEALS))


def is_fully_sealed(fd: int) -> bool:
    try:
        return get_seals(fd) & FULL_SEALS == FULL_SEALS
    except OSError:
        return False


def probe_memfd_sealing() -> tuple[bool, tuple[str, ...]]:
    """Exercise the exact add/get-seals operations required by PI-N3."""
    if not sys.platform.startswith("linux"):
        return False, ("linux_required",)
    if not hasattr(os, "memfd_create"):
        return False, ("memfd_create_unavailable",)
    flags = getattr(os, "MFD_CLOEXEC", 0x0001) | getattr(os, "MFD_ALLOW_SEALING", 0x0002)
    fd = -1
    try:
        fd = os.memfd_create("arch-gpt-sealing-readiness", flags)
        os.write(fd, b"probe")
        add_full_seals(fd)
        if not is_fully_sealed(fd):
            return False, ("memfd_sealing_incomplete",)
    except (OSError, ValueError):
        return False, ("memfd_sealing_unavailable",)
    finally:
        if fd >= 0:
            os.close(fd)
    return True, ()


__all__ = [
    "F_ADD_SEALS", "F_GET_SEALS", "F_SEAL_SEAL", "F_SEAL_SHRINK",
    "F_SEAL_GROW", "F_SEAL_WRITE", "FULL_SEALS", "add_full_seals",
    "get_seals", "install_fcntl_sealing_abi", "is_fully_sealed",
    "probe_memfd_sealing",
]
