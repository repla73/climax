from __future__ import annotations

import platform
from dataclasses import dataclass
from pathlib import Path

from ._linux_sealing import probe_memfd_sealing
from .model import ReadinessReport
from .workspace import probe_filesystem_primitives


@dataclass(frozen=True, slots=True)
class LinuxContainmentProbe:
    """S-side prerequisites only; low-level sandbox mechanism belongs to R/runtime."""

    def check(self) -> ReadinessReport:
        reasons: list[str] = []
        if platform.system() != "Linux":
            reasons.append("linux_required")
        release = platform.release().split("-", 1)[0]
        try:
            parts = tuple(int(x) for x in release.split(".")[:2])
            if parts < (5, 14):
                reasons.append("kernel_5_14_required")
        except ValueError:
            reasons.append("kernel_version_unparseable")
        if not Path("/proc/self/fd").exists():
            reasons.append("proc_fd_missing")
        sealing_ok, sealing_reasons = probe_memfd_sealing()
        if not sealing_ok:
            reasons.extend(sealing_reasons)
        fs_ok, fs_reasons = probe_filesystem_primitives()
        if not fs_ok:
            reasons.extend(fs_reasons)
        return ReadinessReport(
            ready=not reasons,
            containment_mode="direct_crun_broker",
            resource_isolation_mode="direct_crun_systemd_cgroup_v2",
            reasons=tuple(dict.fromkeys(reasons)),
        )


__all__ = ["LinuxContainmentProbe"]
