from __future__ import annotations

import fcntl
import os
import threading
from dataclasses import dataclass

from .artifacts import OpenedRuntimeArtifact
from .model import ProcessPlan
from .workspace import WorkspaceAuthority


@dataclass(frozen=True, slots=True)
class OperationContext:
    plan: ProcessPlan
    workspace: WorkspaceAuthority
    executable_fd: int
    stdin_fd: int
    runtime_artifacts: tuple[OpenedRuntimeArtifact, ...] = ()


class OperationContextBroker:
    """Private in-process capability context indexed only by operation_id."""

    def __init__(self) -> None:
        self._items: dict[str, OperationContext] = {}
        self._lock = threading.RLock()

    def register(self, context: OperationContext) -> None:
        with self._lock:
            if context.plan.operation_id in self._items:
                raise RuntimeError("operation context already registered")
            self._items[context.plan.operation_id] = context

    def get(self, operation_id: str) -> OperationContext:
        with self._lock:
            return self._items[operation_id]

    def remove(self, operation_id: str) -> bool:
        """Revoke operation-owned descriptors before T2."""
        with self._lock:
            context = self._items.pop(operation_id, None)
        if context is None:
            return False
        proven = True
        for fd in (
            context.executable_fd,
            context.stdin_fd,
            *(artifact.fd for artifact in context.runtime_artifacts),
        ):
            try:
                os.close(fd)
            except OSError:
                proven = False
        return proven


def sealed_stdin_fd(mode: str, payload: bytes | None) -> int:
    if mode == "none":
        return os.open("/dev/null", os.O_RDONLY | os.O_CLOEXEC)
    if not hasattr(os, "memfd_create"):
        raise RuntimeError("memfd_create is required")
    fd = os.memfd_create("arch-gpt-stdin", os.MFD_CLOEXEC | getattr(os, "MFD_ALLOW_SEALING", 0))
    data = payload or b""
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        view = view[written:]
    os.lseek(fd, 0, os.SEEK_SET)
    seals = (
        getattr(fcntl, "F_SEAL_SEAL", 0)
        | getattr(fcntl, "F_SEAL_SHRINK", 0)
        | getattr(fcntl, "F_SEAL_GROW", 0)
        | getattr(fcntl, "F_SEAL_WRITE", 0)
    )
    if not seals or not hasattr(fcntl, "F_ADD_SEALS"):
        os.close(fd)
        raise RuntimeError("memfd sealing is required")
    fcntl.fcntl(fd, fcntl.F_ADD_SEALS, seals)
    return fd
