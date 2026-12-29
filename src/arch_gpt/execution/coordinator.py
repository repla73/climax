from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Protocol

from arch_gpt.native_kernel.model import StdinDescriptor

from .store import ExecutionAuthorityStore


class KernelProtocol(Protocol):
    def execute_deterministic(self, **kwargs: Any) -> dict[str, Any]: ...
    def cancel_operation(self, operation_id: str) -> dict[str, Any] | None: ...


class ExecutionCapacityError(RuntimeError):
    pass


class ExecutionCoordinator:
    """Bounded in-process dispatch; SQLite remains the only durable effect truth."""

    def __init__(
        self,
        authority: ExecutionAuthorityStore,
        kernel: KernelProtocol,
        *,
        worker_count: int = 1,
        pending_capacity: int = 8,
    ) -> None:
        if not 1 <= worker_count <= 8:
            raise ValueError("worker_count must be between 1 and 8")
        if not 1 <= pending_capacity <= 256:
            raise ValueError("pending_capacity must be between 1 and 256")
        self.authority = authority
        self.kernel = kernel
        self.worker_count = worker_count
        self.pending_capacity = pending_capacity
        self._slots = threading.BoundedSemaphore(worker_count + pending_capacity)
        self._executor = ThreadPoolExecutor(max_workers=worker_count, thread_name_prefix="climax-deterministic")
        self._closed = False
        self._lock = threading.Lock()

    def reserve_submission_slot(self) -> bool:
        with self._lock:
            if self._closed:
                return False
        return self._slots.acquire(blocking=False)

    def release_submission_slot(self) -> None:
        self._slots.release()

    def schedule_reserved(self, operation_id: str) -> None:
        with self._lock:
            if self._closed:
                self._slots.release()
                raise ExecutionCapacityError("execution coordinator is closed")
            try:
                self._executor.submit(self._run, operation_id)
            except Exception:
                self._slots.release()
                raise

    def _run(self, operation_id: str) -> None:
        try:
            payload = self.authority.begin_dispatch(operation_id)
            if payload is None:
                return
            self.kernel.execute_deterministic(
                operation_id=operation_id,
                correlation_id=str(payload["correlation_id"]),
                execution_workspace_ref=str(payload["workspace_ref"]),
                workspace_binding_generation=int(payload["workspace_generation"]),
                capability_id=str(payload["capability_id"]),
                capability_schema_version=int(payload["capability_schema_version"]),
                typed_parameters=payload["typed_parameters"],
                stdin_descriptor=StdinDescriptor(),
                stdin_payload=None,
            )
        finally:
            try:
                self.authority.settle_dispatch_coordination(operation_id)
            finally:
                self._slots.release()

    def recover_pending(self) -> None:
        for operation_id in self.authority.recovery_candidates():
            disposition = self.authority.recovery_disposition(operation_id)
            if disposition != "requeue":
                continue
            if not self.reserve_submission_slot():
                return
            self.schedule_reserved(operation_id)

    def cancel_kernel(self, operation_id: str) -> dict[str, Any] | None:
        return self.kernel.cancel_operation(operation_id)

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
        self._executor.shutdown(wait=True, cancel_futures=False)


__all__ = ["ExecutionCapacityError", "ExecutionCoordinator", "KernelProtocol"]
