from __future__ import annotations

import array
import fcntl
import hashlib
import json
import os
import socket
import struct
import threading
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Protocol

from .errors import ErrorCode, KernelError
from .sandbox_protocol import BrokerEnvelope, SandboxExecutionRequest

_MAX_MESSAGE = 256 * 1024
_MAX_FDS = 4
_MAX_OUTPUT_BYTES = 16 * 1024 * 1024
_OUTPUT_SEALS = fcntl.F_SEAL_SEAL | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_WRITE


def _error(message: str) -> KernelError:
    return KernelError(ErrorCode.BACKEND_INCOMPATIBLE, message)


def _close_fds(fds: list[int] | tuple[int, ...]) -> None:
    for fd in fds:
        try:
            os.close(fd)
        except OSError:
            pass


def _peer_uid(conn: socket.socket) -> int:
    if not hasattr(socket, "SO_PEERCRED"):
        raise _error("SO_PEERCRED unavailable")
    raw = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    _, uid, _ = struct.unpack("3i", raw)
    return uid


def _recv_line_with_fds(conn: socket.socket) -> tuple[bytes, list[int]]:
    data = bytearray()
    fds: list[int] = []
    itemsize = array.array("i").itemsize
    ancbuf = socket.CMSG_SPACE(_MAX_FDS * itemsize)
    try:
        while b"\n" not in data and len(data) <= _MAX_MESSAGE:
            chunk, ancdata, flags, _ = conn.recvmsg(65536, ancbuf)
            if not chunk:
                break
            data.extend(chunk)
            for level, kind, payload in ancdata:
                if level != socket.SOL_SOCKET or kind != socket.SCM_RIGHTS:
                    raise _error("unexpected broker ancillary data")
                if len(payload) % itemsize:
                    raise _error("malformed broker descriptor payload")
                values = array.array("i")
                values.frombytes(payload)
                fds.extend(values.tolist())
            if flags & getattr(socket, "MSG_CTRUNC", 0):
                raise _error("truncated broker ancillary data")
            if flags & getattr(socket, "MSG_TRUNC", 0):
                raise _error("truncated broker message data")
            if len(fds) > _MAX_FDS:
                raise _error("too many broker descriptors")
        if b"\n" not in data or len(data) > _MAX_MESSAGE:
            raise _error("invalid broker response framing")
        line, _, trailing = bytes(data).partition(b"\n")
        if trailing:
            raise _error("broker sent trailing data")
        return line + b"\n", fds
    except BaseException:
        _close_fds(fds)
        raise


def _send_line_with_fds(conn: socket.socket, data: bytes, fds: tuple[int, ...] = ()) -> None:
    if len(data) > _MAX_MESSAGE or not data.endswith(b"\n"):
        raise _error("invalid outbound broker framing")
    ancillary = []
    if fds:
        if len(fds) > _MAX_FDS:
            raise _error("too many outbound broker descriptors")
        payload = array.array("i", fds).tobytes()
        ancillary.append((socket.SOL_SOCKET, socket.SCM_RIGHTS, payload))
    sent = conn.sendmsg([data], ancillary)
    if sent != len(data):
        view = memoryview(data)[sent:]
        while view:
            n = conn.send(view)
            if n <= 0:
                raise _error("short broker send")
            view = view[n:]


def _sealed_bytes_fd(name: str, payload: bytes) -> int:
    if not hasattr(os, "memfd_create"):
        raise _error("memfd descriptor transport unavailable")
    flags = getattr(os, "MFD_CLOEXEC", 0x0001) | getattr(os, "MFD_ALLOW_SEALING", 0x0002)
    fd = os.memfd_create(name, flags)
    try:
        view = memoryview(payload)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise _error("short broker descriptor write")
            view = view[written:]
        os.lseek(fd, 0, os.SEEK_SET)
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, _OUTPUT_SEALS)
        seals = fcntl.fcntl(fd, fcntl.F_GET_SEALS)
        if seals & _OUTPUT_SEALS != _OUTPUT_SEALS:
            raise _error("broker descriptor sealing failed")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _read_sealed_bytes_fd(fd: int, expected_size: int, *, label: str) -> bytes:
    if expected_size < 0:
        raise _error(f"{label} size outside protocol bound")
    st = os.fstat(fd)
    if st.st_size != expected_size:
        raise _error(f"{label} descriptor size mismatch")
    seals = fcntl.fcntl(fd, fcntl.F_GET_SEALS)
    if seals & _OUTPUT_SEALS != _OUTPUT_SEALS:
        raise _error(f"{label} descriptor is not immutable")
    chunks: list[bytes] = []
    offset = 0
    while offset < expected_size:
        chunk = os.pread(fd, min(1024 * 1024, expected_size - offset), offset)
        if not chunk:
            raise _error(f"{label} descriptor truncated")
        chunks.append(chunk)
        offset += len(chunk)
    return b"".join(chunks)


def _canonical_manifest_bytes(manifest: Mapping[str, Any]) -> bytes:
    if not isinstance(manifest, Mapping):
        raise _error("workspace manifest must be an object")
    extra = set(manifest) - {"version", "dirs", "files", "entry_count", "payload_sha256"}
    if extra:
        raise _error("workspace manifest contains unsupported fields")
    try:
        return json.dumps(
            dict(manifest), sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise _error("workspace manifest is not canonical JSON") from exc


def _sealed_manifest_fd(manifest: Mapping[str, Any]) -> tuple[int, int, str]:
    payload = _canonical_manifest_bytes(manifest)
    return (
        _sealed_bytes_fd("arch-gpt-broker-manifest", payload),
        len(payload),
        hashlib.sha256(payload).hexdigest(),
    )


def _read_sealed_manifest_fd(fd: int, expected_size: int, expected_sha256: str) -> dict[str, Any]:
    if (
        len(expected_sha256) != 64
        or any(ch not in "0123456789abcdef" for ch in expected_sha256)
    ):
        raise _error("workspace manifest digest is invalid")
    payload = _read_sealed_bytes_fd(fd, expected_size, label="workspace manifest")
    if hashlib.sha256(payload).hexdigest() != expected_sha256:
        raise _error("workspace manifest descriptor digest mismatch")
    try:
        value = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise _error("workspace manifest descriptor is not valid JSON") from exc
    if not isinstance(value, dict):
        raise _error("workspace manifest descriptor must contain an object")
    if _canonical_manifest_bytes(value) != payload:
        raise _error("workspace manifest descriptor is not canonical")
    return value


def _sealed_output_fd(data: bytes) -> int:
    payload = bytes(data)
    if len(payload) > _MAX_OUTPUT_BYTES:
        raise _error("broker output exceeds protocol bound")
    return _sealed_bytes_fd("arch-gpt-broker-output", payload)


def _read_sealed_output_fd(fd: int, expected_size: int) -> bytes:
    if not (0 <= expected_size <= _MAX_OUTPUT_BYTES):
        raise _error("broker output size outside protocol bound")
    return _read_sealed_bytes_fd(fd, expected_size, label="broker output")


@dataclass(frozen=True, slots=True)
class BrokerReadiness:
    ready: bool
    reasons: tuple[str, ...]
    runtime_identity: str
    runtime_uid: int
    policy_id: str


@dataclass(frozen=True, slots=True)
class SandboxStatus:
    operation_id: str
    sandbox_identity: str
    state: str
    exit_code: int | None = None
    cleanup_proven: bool = False


@dataclass(frozen=True, slots=True)
class SandboxCollection:
    operation_id: str
    sandbox_identity: str
    exit_code: int | None
    terminal_state: str
    result_manifest: Mapping[str, Any]
    result_fd: int
    stdout: bytes
    stderr: bytes
    stdout_truncated: bool
    stderr_truncated: bool


class SandboxBackend(Protocol):
    def readiness(self) -> BrokerReadiness: ...
    def prepare(self, request: SandboxExecutionRequest, input_fd: int, stdin_fd: int | None) -> str: ...
    def start(self, operation_id: str) -> SandboxStatus: ...
    def status(self, operation_id: str) -> SandboxStatus: ...
    def cancel(self, operation_id: str) -> SandboxStatus: ...
    def collect(self, operation_id: str) -> SandboxCollection: ...
    def destroy(self, operation_id: str) -> SandboxStatus: ...


class UnixSandboxBrokerClient:
    """S-side closed broker client. It exposes no generic runtime command surface."""

    def __init__(self, socket_path: Path, *, expected_broker_uid: int) -> None:
        self.socket_path = Path(socket_path)
        self.expected_broker_uid = int(expected_broker_uid)
        if self.expected_broker_uid <= 0:
            raise ValueError("broker runtime identity must be an unprivileged non-root uid")

    def _rpc(
        self,
        method: str,
        operation_id: str | None,
        payload: Mapping[str, Any] | None = None,
        *,
        send_fds: tuple[int, ...] = (),
        expect_fds: int = 0,
    ) -> tuple[dict[str, Any], list[int]]:
        envelope = BrokerEnvelope(
            method=method,
            request_id="req-" + uuid.uuid4().hex,
            operation_id=operation_id,
            payload=dict(payload or {}),
        )
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(10.0)
            conn.connect(str(self.socket_path))
            if _peer_uid(conn) != self.expected_broker_uid:
                raise _error("sandbox broker peer uid mismatch")
            _send_line_with_fds(conn, envelope.encode(), send_fds)
            raw, fds = _recv_line_with_fds(conn)
        try:
            response = json.loads(raw[:-1].decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            _close_fds(fds)
            raise _error("invalid broker response") from exc
        if not isinstance(response, dict) or set(response) != {"ok", "request_id", "payload"}:
            _close_fds(fds)
            raise _error("broker response shape mismatch")
        if response.get("request_id") != envelope.request_id:
            _close_fds(fds)
            raise _error("broker request/response mismatch")
        if not response.get("ok"):
            _close_fds(fds)
            detail = response.get("payload", {}).get("error", "broker rejected request")
            raise _error(str(detail))
        if len(fds) != expect_fds:
            _close_fds(fds)
            raise _error("broker descriptor count mismatch")
        payload_value = response.get("payload")
        if not isinstance(payload_value, dict):
            _close_fds(fds)
            raise _error("broker payload shape mismatch")
        return payload_value, fds

    def readiness(self) -> BrokerReadiness:
        payload, _ = self._rpc("readiness", None)
        return BrokerReadiness(
            ready=bool(payload.get("ready")),
            reasons=tuple(str(v) for v in payload.get("reasons", ())),
            runtime_identity=str(payload.get("runtime_identity", "")),
            runtime_uid=int(payload.get("runtime_uid", -1)),
            policy_id=str(payload.get("policy_id", "")),
        )

    def prepare(self, request: SandboxExecutionRequest, input_fd: int, stdin_fd: int | None) -> str:
        request.validate()
        wire_payload = request.to_payload()
        manifest = wire_payload.pop("input_manifest")
        manifest_fd, manifest_size, manifest_sha256 = _sealed_manifest_fd(manifest)
        wire_payload["input_manifest_size_bytes"] = manifest_size
        wire_payload["input_manifest_sha256"] = manifest_sha256
        fds = (
            (manifest_fd, input_fd)
            if stdin_fd is None
            else (manifest_fd, input_fd, stdin_fd)
        )
        try:
            payload, _ = self._rpc(
                "prepare", request.operation_id, wire_payload, send_fds=fds
            )
        finally:
            os.close(manifest_fd)
        identity = str(payload.get("sandbox_identity", ""))
        if identity != request.sandbox_identity:
            raise _error("broker sandbox identity mismatch")
        return identity

    @staticmethod
    def _status(payload: Mapping[str, Any]) -> SandboxStatus:
        return SandboxStatus(
            operation_id=str(payload["operation_id"]),
            sandbox_identity=str(payload["sandbox_identity"]),
            state=str(payload["state"]),
            exit_code=None if payload.get("exit_code") is None else int(payload["exit_code"]),
            cleanup_proven=bool(payload.get("cleanup_proven", False)),
        )

    def start(self, operation_id: str) -> SandboxStatus:
        payload, _ = self._rpc("start", operation_id)
        return self._status(payload)

    def status(self, operation_id: str) -> SandboxStatus:
        payload, _ = self._rpc("status", operation_id)
        return self._status(payload)

    def cancel(self, operation_id: str) -> SandboxStatus:
        payload, _ = self._rpc("cancel", operation_id)
        return self._status(payload)

    def collect(self, operation_id: str) -> SandboxCollection:
        payload, fds = self._rpc("collect", operation_id, expect_fds=4)
        success = False
        try:
            result_manifest = _read_sealed_manifest_fd(
                fds[1],
                int(payload["result_manifest_size_bytes"]),
                str(payload["result_manifest_sha256"]),
            )
            stdout_size = int(payload["stdout_size_bytes"])
            stderr_size = int(payload["stderr_size_bytes"])
            stdout = _read_sealed_output_fd(fds[2], stdout_size)
            stderr = _read_sealed_output_fd(fds[3], stderr_size)
            collection = SandboxCollection(
                operation_id=str(payload["operation_id"]),
                sandbox_identity=str(payload["sandbox_identity"]),
                exit_code=None if payload.get("exit_code") is None else int(payload["exit_code"]),
                terminal_state=str(payload["terminal_state"]),
                result_manifest=result_manifest,
                result_fd=fds[0],
                stdout=stdout,
                stderr=stderr,
                stdout_truncated=bool(payload.get("stdout_truncated", False)),
                stderr_truncated=bool(payload.get("stderr_truncated", False)),
            )
            success = True
            return collection
        finally:
            if success:
                _close_fds(fds[1:])
            else:
                _close_fds(fds)

    def destroy(self, operation_id: str) -> SandboxStatus:
        payload, _ = self._rpc("destroy", operation_id)
        return self._status(payload)


class UnixSandboxBrokerServer:
    """R-side broker dispatcher. Caller input can reach only the seven typed methods."""

    def __init__(self, socket_path: Path, *, expected_client_uid: int, backend: SandboxBackend) -> None:
        self.socket_path = Path(socket_path)
        self.expected_client_uid = int(expected_client_uid)
        self.backend = backend
        self._stop = threading.Event()

    @staticmethod
    def _status_payload(value: SandboxStatus) -> dict[str, Any]:
        return {
            "operation_id": value.operation_id,
            "sandbox_identity": value.sandbox_identity,
            "state": value.state,
            "exit_code": value.exit_code,
            "cleanup_proven": value.cleanup_proven,
        }

    def _dispatch(self, env: BrokerEnvelope, fds: list[int]) -> tuple[dict[str, Any], tuple[int, ...]]:
        if env.method == "readiness":
            if env.operation_id is not None or env.payload or fds:
                raise _error("readiness takes no operation payload")
            value = self.backend.readiness()
            return {
                "ready": value.ready, "reasons": list(value.reasons),
                "runtime_identity": value.runtime_identity, "runtime_uid": value.runtime_uid,
                "policy_id": value.policy_id,
            }, ()
        if env.operation_id is None:
            raise _error("operation method requires operation id")
        if env.method == "prepare":
            wire_payload = dict(env.payload)
            if "input_manifest" in wire_payload:
                raise _error("prepare manifest must use descriptor transport")
            try:
                manifest_size = int(wire_payload.pop("input_manifest_size_bytes"))
                manifest_sha256 = str(wire_payload.pop("input_manifest_sha256"))
                stdin_mode = str(wire_payload["stdin_mode"])
            except (KeyError, TypeError, ValueError) as exc:
                raise _error("prepare manifest descriptor metadata is malformed") from exc
            expected = 2 if stdin_mode == "none" else 3
            if len(fds) != expected:
                raise _error("prepare descriptor count mismatch")
            manifest = _read_sealed_manifest_fd(
                fds[0], manifest_size, manifest_sha256
            )
            wire_payload["input_manifest"] = manifest
            request = SandboxExecutionRequest.from_payload(wire_payload)
            if request.operation_id != env.operation_id:
                raise _error("prepare operation id mismatch")
            if (request.stdin_mode == "none") != (expected == 2):
                raise _error("prepare stdin descriptor binding mismatch")
            identity = self.backend.prepare(
                request, fds[1], None if expected == 2 else fds[2]
            )
            return {"sandbox_identity": identity}, ()
        if env.payload or fds:
            raise _error("operation lifecycle method takes no caller payload")
        if env.method == "start":
            return self._status_payload(self.backend.start(env.operation_id)), ()
        if env.method == "status":
            return self._status_payload(self.backend.status(env.operation_id)), ()
        if env.method == "cancel":
            return self._status_payload(self.backend.cancel(env.operation_id)), ()
        if env.method == "destroy":
            return self._status_payload(self.backend.destroy(env.operation_id)), ()
        if env.method == "collect":
            value = self.backend.collect(env.operation_id)
            manifest_fd = stdout_fd = stderr_fd = None
            try:
                manifest_fd, manifest_size, manifest_sha256 = _sealed_manifest_fd(
                    value.result_manifest
                )
                stdout_fd = _sealed_output_fd(value.stdout)
                stderr_fd = _sealed_output_fd(value.stderr)
                payload = {
                    "operation_id": value.operation_id,
                    "sandbox_identity": value.sandbox_identity,
                    "exit_code": value.exit_code,
                    "terminal_state": value.terminal_state,
                    "result_manifest_size_bytes": manifest_size,
                    "result_manifest_sha256": manifest_sha256,
                    "stdout_size_bytes": len(value.stdout),
                    "stderr_size_bytes": len(value.stderr),
                    "stdout_truncated": value.stdout_truncated,
                    "stderr_truncated": value.stderr_truncated,
                }
                return payload, (value.result_fd, manifest_fd, stdout_fd, stderr_fd)
            except BaseException:
                _close_fds(
                    tuple(
                        fd
                        for fd in (value.result_fd, manifest_fd, stdout_fd, stderr_fd)
                        if fd is not None
                    )
                )
                raise
        raise _error("unsupported broker method")

    def _serve_conn(self, conn: socket.socket) -> None:
        fds: list[int] = []
        outbound_fds: tuple[int, ...] = ()
        request_id = "unknown"
        try:
            try:
                if _peer_uid(conn) != self.expected_client_uid:
                    raise _error("sandbox broker client uid mismatch")
                raw, fds = _recv_line_with_fds(conn)
                env = BrokerEnvelope.decode(raw)
                request_id = env.request_id
                payload, outbound_fds = self._dispatch(env, fds)
                response = {"ok": True, "request_id": request_id, "payload": payload}
            except Exception as exc:
                response = {"ok": False, "request_id": request_id, "payload": {"error": type(exc).__name__}}
            try:
                encoded = json.dumps(response, sort_keys=True, separators=(",", ":")).encode("utf-8") + b"\n"
                _send_line_with_fds(conn, encoded, outbound_fds)
            except Exception:
                # A malformed/oversized backend response or disconnected client is
                # scoped to this connection and must never terminate the R broker.
                pass
        finally:
            _close_fds(fds)
            _close_fds(outbound_fds)

    def serve_forever(self) -> None:
        self.socket_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            self.socket_path.unlink()
        except FileNotFoundError:
            pass
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            listener.bind(str(self.socket_path))
            os.chmod(self.socket_path, 0o660)
            listener.listen(16)
            listener.settimeout(0.5)
            while not self._stop.is_set():
                try:
                    conn, _ = listener.accept()
                except socket.timeout:
                    continue
                with conn:
                    try:
                        self._serve_conn(conn)
                    except Exception:
                        # Defensive connection boundary: a single malformed client
                        # can never take down the long-lived broker accept loop.
                        continue
        try:
            self.socket_path.unlink()
        except FileNotFoundError:
            pass

    def stop(self) -> None:
        self._stop.set()


__all__ = [
    "BrokerReadiness", "SandboxBackend", "SandboxCollection", "SandboxStatus",
    "UnixSandboxBrokerClient", "UnixSandboxBrokerServer",
]
