"""M13 optional worker service state and stdio process boundary."""
from __future__ import annotations

from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
import threading
import time
from typing import Any, BinaryIO, Callable, Mapping

from .protocol import (
    CallRequest, CancelRequest, HelloRequest, WorkerDescriptor, WorkerProtocolError,
    cancel_result, decode_request, error_message, hello_result, read_frame,
    result_message, write_frame,
)

ClockMs = Callable[[], int]
Handler = Callable[[str, str, Mapping[str, Any], threading.Event, int], Mapping[str, Any]]
MAX_SESSION_REQUESTS = 4096


@dataclass(slots=True)
class _Active:
    cancel: threading.Event
    future: Future[Mapping[str, Any]]
    deadline_ms: int


class WorkerService:
    """One immutable worker identity/generation and one bounded capability handler."""

    def __init__(self, descriptor: WorkerDescriptor, handler: Handler, *, clock_ms: ClockMs | None = None) -> None:
        self.descriptor = descriptor
        self._handler = handler
        self._clock_ms = clock_ms or (lambda: int(time.time() * 1000))

    def negotiate(self, request: HelloRequest) -> dict[str, Any]:
        if request.expected_worker_id != self.descriptor.worker_id or request.expected_generation != self.descriptor.generation:
            raise WorkerProtocolError("stale_worker", "worker identity or generation does not match")
        missing = set(request.required_capabilities) - set(self.descriptor.capabilities)
        if missing:
            raise WorkerProtocolError("unsupported_capability", "required capability is unavailable")
        return hello_result(request.request_id, self.descriptor)

    def validate_call(self, request: CallRequest) -> None:
        if request.worker_id != self.descriptor.worker_id or request.generation != self.descriptor.generation:
            raise WorkerProtocolError("stale_worker", "worker identity or generation does not match")
        if request.capability not in self.descriptor.capabilities:
            raise WorkerProtocolError("unsupported_capability", "capability is outside the negotiated worker allowlist")
        now = self._clock_ms()
        if request.deadline_ms <= now:
            raise WorkerProtocolError("deadline_exceeded", "worker call deadline already expired")
        if request.deadline_ms - now > self.descriptor.max_call_ms:
            raise WorkerProtocolError("bounds_exceeded", "worker call deadline exceeds the negotiated maximum")

    def invoke(self, request: CallRequest, cancel: threading.Event) -> Mapping[str, Any]:
        self.validate_call(request)
        if cancel.is_set():
            raise WorkerProtocolError("cancelled", "worker call was cancelled before dispatch")
        value = self._handler(request.capability, request.credential_ref, request.arguments, cancel, request.deadline_ms)
        if cancel.is_set():
            raise WorkerProtocolError("cancelled", "worker call was cancelled")
        if self._clock_ms() >= request.deadline_ms:
            raise WorkerProtocolError("deadline_exceeded", "worker call exceeded its deadline")
        if not isinstance(value, Mapping):
            raise WorkerProtocolError("backend_error", "worker handler returned a non-object result")
        return value


class StdioWorkerServer:
    """Length-prefixed canonical worker server over caller-owned binary pipes.

    A disconnect cancels all outstanding calls. Every new server/session starts
    un-negotiated; no grant, authority or prior request state is transferable.
    """

    def __init__(self, service: WorkerService, *, max_inflight: int = 4) -> None:
        if not 1 <= max_inflight <= 16:
            raise ValueError("max_inflight must be between 1 and 16")
        self.service = service
        self.max_inflight = max_inflight
        self._active: dict[str, _Active] = {}
        self._lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._negotiated = False
        self._seen_request_ids: set[str] = set()

    def serve(self, source: BinaryIO, sink: BinaryIO) -> None:
        pool = ThreadPoolExecutor(max_workers=self.max_inflight, thread_name_prefix="climax-m13-worker")
        try:
            while True:
                request = None
                try:
                    raw = read_frame(source)
                    if raw is None:
                        break
                    request = decode_request(raw)
                    self._claim_request_id(request.request_id)
                    if isinstance(request, HelloRequest):
                        if self._negotiated:
                            raise WorkerProtocolError("protocol_error", "worker session already negotiated")
                        response = self.service.negotiate(request)
                        self._negotiated = True
                        self._write(sink, response)
                    elif isinstance(request, CallRequest):
                        if not self._negotiated:
                            raise WorkerProtocolError("protocol_error", "worker call requires negotiation")
                        self._submit(pool, sink, request)
                    elif isinstance(request, CancelRequest):
                        if not self._negotiated:
                            raise WorkerProtocolError("protocol_error", "worker cancel requires negotiation")
                        self._validate_identity(request.worker_id, request.generation)
                        with self._lock:
                            active = self._active.get(request.target_request_id)
                            accepted = active is not None
                            if active is not None:
                                active.cancel.set()
                        self._write(sink, cancel_result(request.request_id, request.target_request_id, accepted))
                except WorkerProtocolError as exc:
                    request_id = None
                    try:
                        request_id = request.request_id  # type: ignore[union-attr]
                    except Exception:
                        pass
                    self._write(sink, error_message(request_id, exc))
        finally:
            with self._lock:
                active = list(self._active.values())
            for call in active:
                call.cancel.set()
                call.future.cancel()
            pool.shutdown(wait=False, cancel_futures=True)
            self._negotiated = False
            self._seen_request_ids.clear()

    def _claim_request_id(self, request_id: str) -> None:
        if request_id in self._seen_request_ids:
            raise WorkerProtocolError("duplicate_request", "request_id was already used in this worker session")
        if len(self._seen_request_ids) >= MAX_SESSION_REQUESTS:
            raise WorkerProtocolError("bounds_exceeded", "worker session request-id retention bound reached")
        self._seen_request_ids.add(request_id)

    def _validate_identity(self, worker_id: str, generation: str) -> None:
        if worker_id != self.service.descriptor.worker_id or generation != self.service.descriptor.generation:
            raise WorkerProtocolError("stale_worker", "worker identity or generation does not match")

    def _submit(self, pool: ThreadPoolExecutor, sink: BinaryIO, request: CallRequest) -> None:
        self.service.validate_call(request)
        with self._lock:
            if request.request_id in self._active:
                raise WorkerProtocolError("duplicate_request", "request_id is already active")
            if len(self._active) >= self.max_inflight:
                raise WorkerProtocolError("busy", "worker inflight bound reached")
            cancel = threading.Event()
            future = pool.submit(self.service.invoke, request, cancel)
            self._active[request.request_id] = _Active(cancel=cancel, future=future, deadline_ms=request.deadline_ms)
        future.add_done_callback(lambda done: self._complete(sink, request.request_id, done))

    def _complete(self, sink: BinaryIO, request_id: str, future: Future[Mapping[str, Any]]) -> None:
        with self._lock:
            active = self._active.pop(request_id, None)
        if active is None:
            return
        try:
            value = future.result()
            response = result_message(request_id, value)
        except WorkerProtocolError as exc:
            response = error_message(request_id, exc)
        except Exception:
            response = error_message(request_id, WorkerProtocolError("backend_error", "worker backend failed"))
        self._write(sink, response)

    def _write(self, sink: BinaryIO, response: Mapping[str, Any]) -> None:
        with self._write_lock:
            write_frame(sink, response)
