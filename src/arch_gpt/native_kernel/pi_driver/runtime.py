from __future__ import annotations

import hashlib
import json
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from ..errors import ErrorCode, KernelError
from ..kernel import DriverResult
from ..model import EffectClass, OperationState
from ..sandbox_broker import UnixSandboxBrokerClient
from ..sandbox_bundle import materialize_tree_bundle, tree_bundle
from ..sandbox_protocol import SandboxExecutionRequest
from ..storage import DurablePublishFence
from ..workspace import WorkspaceMaterializer


def _git_blob_sha1(path: Path) -> str:
    data = path.read_bytes()
    h = hashlib.sha1()
    h.update(f"blob {len(data)}\0".encode("ascii"))
    h.update(data)
    return h.hexdigest()


@dataclass(slots=True)
class _Prepared:
    sandbox_identity: str
    containment_identity: str
    baseline: object


class PiKernelDriver:
    """Trusted Pi v0.84.2 adapter delegating untrusted execution to the S->R broker."""

    driver_id = "pi_kernel_driver"
    backend_version = "0.84.2"

    def __init__(
        self,
        *,
        context_broker,
        sandbox_client: UnixSandboxBrokerClient,
        workspace_materializer: WorkspaceMaterializer,
        store,
        node_path: Path,
        driver_dir: Path,
        runtime_dir: Path,
        expected_runtime_policy_id: str,
    ) -> None:
        self.context_broker = context_broker
        self.sandbox_client = sandbox_client
        self.workspace_materializer = workspace_materializer
        self.store = store
        self.node_path = Path(node_path)
        self.driver_dir = Path(driver_dir)
        self.runtime_dir = Path(runtime_dir)
        self.expected_runtime_policy_id = expected_runtime_policy_id
        self.runtime_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        store_path = getattr(store, "path", None)
        if store_path is None:
            raise KernelError(ErrorCode.BACKEND_INCOMPATIBLE, "Pi driver requires a durable-store path")
        self._durable_store_path = Path(store_path)
        self._prepared: dict[str, _Prepared] = {}
        self._mu = threading.RLock()

    def probe(self) -> tuple[bool, tuple[str, ...]]:
        reasons: list[str] = []
        try:
            broker = self.sandbox_client.readiness()
            if not broker.ready:
                reasons.extend(broker.reasons or ("sandbox_broker_not_ready",))
            if broker.runtime_uid != self.sandbox_client.expected_broker_uid:
                reasons.append("sandbox_broker_runtime_uid_mismatch")
            if broker.policy_id != self.expected_runtime_policy_id:
                reasons.append("sandbox_runtime_policy_mismatch")
            if not broker.runtime_identity.startswith("crun:"):
                reasons.append("direct_crun_runtime_unproven")
        except Exception:
            reasons.append("sandbox_broker_unavailable")
        if not self.node_path.is_file() or not os.access(self.node_path, os.X_OK):
            reasons.append("node_runtime_missing")
        driver = self.driver_dir / "driver.mjs"
        if not driver.is_file():
            reasons.append("pi_driver_module_missing")
        package_root = self.driver_dir / "node_modules/@earendil-works/pi-coding-agent"
        package = package_root / "package.json"
        shrinkwrap = package_root / "npm-shrinkwrap.json"
        lock = self.driver_dir / "pi-dependency-lock.json"
        locked = None
        try:
            locked = json.loads(lock.read_text(encoding="utf-8"))
            if locked.get("package") != "@earendil-works/pi-coding-agent@0.84.2":
                reasons.append("pi_dependency_lock_mismatch")
        except (OSError, json.JSONDecodeError):
            reasons.append("pi_dependency_lock_missing")
        try:
            metadata = json.loads(package.read_text(encoding="utf-8"))
            if metadata.get("version") != self.backend_version:
                reasons.append("pi_package_version_mismatch")
            if locked and _git_blob_sha1(package) != locked["upstream"]["package_json"]["git_blob_sha1"]:
                reasons.append("pi_package_identity_mismatch")
            if locked and _git_blob_sha1(shrinkwrap) != locked["upstream"]["npm_shrinkwrap"]["git_blob_sha1"]:
                reasons.append("pi_shrinkwrap_identity_mismatch")
        except (OSError, json.JSONDecodeError, KeyError):
            reasons.append("pi_package_not_installed_or_unverifiable")
        return not reasons, tuple(dict.fromkeys(reasons))

    def _verify_reserved_plan(self, operation_id: str, *, require_t1: bool) -> None:
        row = self.store.get(operation_id)
        if row is None:
            raise KernelError(ErrorCode.BACKEND_INCOMPATIBLE, "reserved operation missing")
        context = self.context_broker.get(operation_id)
        try:
            context.plan.validate_digest()
        except ValueError as exc:
            raise KernelError(ErrorCode.BACKEND_INCOMPATIBLE, "in-memory process plan digest invalid") from exc
        if row.get("plan_digest") != context.plan.plan_digest_sha256:
            raise KernelError(ErrorCode.BACKEND_INCOMPATIBLE, "durable process plan digest mismatch")
        if require_t1 and not row.get("effect_started"):
            raise KernelError(ErrorCode.BACKEND_INCOMPATIBLE, "T1 effect-start barrier not durable")

    @staticmethod
    def _remove_private_tree(path: Path) -> bool:
        try:
            shutil.rmtree(path)
            return not path.exists()
        except OSError:
            return False

    def prepare(self, operation_id: str) -> str:
        self._verify_reserved_plan(operation_id, require_t1=False)
        context = self.context_broker.get(operation_id)
        plan = context.plan
        input_root = self.workspace_materializer.allocate_mountpoint("input-" + operation_id)
        input_root_fd = os.open(input_root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        bundle_fd = None
        try:
            baseline = self.workspace_materializer.materialize_into(context.workspace, input_root_fd)
            manifest, bundle_fd = tree_bundle(input_root_fd)
            request = SandboxExecutionRequest(
                operation_id=operation_id,
                plan_digest=plan.plan_digest_sha256,
                execution_image_id=plan.execution_image_id,
                executable_path=plan.executable_path,
                executable_sha256=plan.executable_identity.sha256,
                argv=plan.argv,
                cwd_ref=plan.cwd_ref,
                environment=plan.environment,
                resource_policy_id=plan.resource_policy_id,
                network_policy_id=plan.network_policy_version,
                deadline_ms=plan.deadline_ms,
                stdout_limit_bytes=plan.stdout_limit_bytes,
                stderr_limit_bytes=plan.stderr_limit_bytes,
                input_manifest=manifest,
                stdin_mode=plan.stdin_descriptor.mode,
                stdin_length_bytes=plan.stdin_descriptor.length_bytes,
                stdin_sha256=plan.stdin_descriptor.content_sha256,
            )
            stdin_fd = None if plan.stdin_descriptor.mode == "none" else context.stdin_fd
            identity = self.sandbox_client.prepare(request, bundle_fd, stdin_fd)
            containment_identity = f"direct-crun:{identity}:{plan.plan_digest_sha256}"
            with self._mu:
                if operation_id in self._prepared:
                    raise KernelError(ErrorCode.BACKEND_INCOMPATIBLE, "duplicate prepared operation")
                self._prepared[operation_id] = _Prepared(identity, containment_identity, baseline)
            return containment_identity
        finally:
            if bundle_fd is not None:
                os.close(bundle_fd)
            os.close(input_root_fd)
            self._remove_private_tree(input_root)

    def abort_prepared(self, operation_id: str) -> bool:
        try:
            status = self.sandbox_client.destroy(operation_id)
            cleanup = bool(status.cleanup_proven)
        except Exception:
            cleanup = False
        with self._mu:
            self._prepared.pop(operation_id, None)
        return cleanup

    def recover(self, operation_id: str, containment_identity: str | None) -> bool:
        if containment_identity is not None and not containment_identity.startswith("direct-crun:"):
            return False
        return self.abort_prepared(operation_id)

    @staticmethod
    def _read_request(conn: socket.socket, limit: int = 4096) -> dict[str, object]:
        line = b""
        while not line.endswith(b"\n") and len(line) <= limit:
            chunk = conn.recv(4096)
            if not chunk:
                break
            line += chunk
        if len(line) > limit or not line.endswith(b"\n"):
            raise KernelError(ErrorCode.BACKEND_INCOMPATIBLE, "invalid private Pi bridge request framing")
        try:
            value = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise KernelError(ErrorCode.BACKEND_INCOMPATIBLE, "invalid private Pi bridge request") from exc
        if not isinstance(value, dict):
            raise KernelError(ErrorCode.BACKEND_INCOMPATIBLE, "invalid private Pi bridge request type")
        return value

    def _collect_publish_destroy(self, operation_id: str) -> DriverResult:
        context = self.context_broker.get(operation_id)
        with self._mu:
            prepared = self._prepared.get(operation_id)
        if prepared is None:
            raise KernelError(ErrorCode.BACKEND_INCOMPATIBLE, "prepared sandbox identity missing")
        collection = self.sandbox_client.collect(operation_id)
        if collection.sandbox_identity != prepared.sandbox_identity:
            os.close(collection.result_fd)
            raise KernelError(ErrorCode.BACKEND_INCOMPATIBLE, "collected sandbox identity mismatch")
        result_root = self.workspace_materializer.allocate_mountpoint("result-" + operation_id)
        result_root_fd = os.open(result_root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            materialize_tree_bundle(collection.result_manifest, collection.result_fd, result_root_fd)
        finally:
            os.close(collection.result_fd)
        try:
            cleanup = self.sandbox_client.destroy(operation_id)
            if not cleanup.cleanup_proven:
                raise KernelError(ErrorCode.OUTCOME_UNKNOWN, "sandbox cleanup could not be proven")
            exit_code = collection.exit_code
            if exit_code == 0 and context.plan.effect_class == EffectClass.STATE_CHANGING:
                with DurablePublishFence(
                    self._durable_store_path,
                    context.plan.operation_id,
                    context.plan.plan_digest_sha256,
                ):
                    self.workspace_materializer.publish_from(
                        result_root_fd,
                        context.workspace,
                        context.plan.operation_id,
                        prepared.baseline,
                    )
            state = OperationState.SUCCEEDED if exit_code == 0 else OperationState.FAILED
            result = {
                "exit_code": exit_code,
                "stdout_sha256": hashlib.sha256(collection.stdout).hexdigest(),
                "stderr_sha256": hashlib.sha256(collection.stderr).hexdigest(),
                "stdout_truncated": collection.stdout_truncated,
                "stderr_truncated": collection.stderr_truncated,
                "sandbox_identity": prepared.sandbox_identity,
            }
            return DriverResult(state, result, "direct_crun_destroyed", True)
        finally:
            os.close(result_root_fd)
            self._remove_private_tree(result_root)
            with self._mu:
                self._prepared.pop(operation_id, None)

    def execute(self, operation_id: str, *, cancel_event: threading.Event) -> DriverResult:
        socket_dir = Path(tempfile.mkdtemp(prefix=f"pi-{hashlib.sha256(operation_id.encode()).hexdigest()[:16]}-", dir=self.runtime_dir))
        os.chmod(socket_dir, 0o700)
        parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        child.set_inheritable(True)
        env = {"LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "HOME": str(socket_dir)}
        context = self.context_broker.get(operation_id)
        wrapper_timeout_seconds = max(1.0, context.plan.deadline_ms / 1000.0 + 12.0)
        proc = subprocess.Popen(
            [str(self.node_path), str(self.driver_dir / "driver.mjs"), str(child.fileno()), operation_id, str(socket_dir), f"{wrapper_timeout_seconds:.3f}"],
            cwd=socket_dir, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=True, close_fds=True, pass_fds=(child.fileno(),),
        )
        child.close()
        parent.settimeout(0.1)
        requested = False
        started = False
        try:
            while True:
                if cancel_event.is_set() and not requested:
                    proc.terminate()
                    cleanup = self.abort_prepared(operation_id)
                    return DriverResult(OperationState.CANCELLED if cleanup else OperationState.OUTCOME_UNKNOWN, {"exit_code": None}, "proven_no_target_start" if cleanup else "uncertain", cleanup)
                try:
                    request = self._read_request(parent)
                    break
                except socket.timeout:
                    if proc.poll() is not None:
                        cleanup = self.abort_prepared(operation_id)
                        return DriverResult(OperationState.OUTCOME_UNKNOWN, {"exit_code": proc.returncode, "pi_wrapper_failed_before_broker_start": True}, "proven_no_target_start" if cleanup else "uncertain", cleanup)
            if request != {"operationId": operation_id}:
                raise KernelError(ErrorCode.BACKEND_INCOMPATIBLE, "private Pi bridge operation mismatch")
            requested = True
            self._verify_reserved_plan(operation_id, require_t1=True)
            started = True
            start_status = self.sandbox_client.start(operation_id)
            if start_status.state not in {"running", "created", "stopped"}:
                raise KernelError(ErrorCode.BACKEND_INCOMPATIBLE, "sandbox did not enter a valid post-start state")
            deadline = time.monotonic() + context.plan.deadline_ms / 1000.0
            while True:
                if cancel_event.is_set():
                    self.sandbox_client.cancel(operation_id); cleanup = self.abort_prepared(operation_id)
                    return DriverResult(OperationState.CANCELLED if cleanup else OperationState.OUTCOME_UNKNOWN, {"exit_code": None}, "direct_crun_destroyed" if cleanup else "uncertain", cleanup)
                if time.monotonic() >= deadline:
                    self.sandbox_client.cancel(operation_id); cleanup = self.abort_prepared(operation_id)
                    return DriverResult(OperationState.TIMED_OUT if cleanup else OperationState.OUTCOME_UNKNOWN, {"exit_code": None}, "direct_crun_destroyed" if cleanup else "uncertain", cleanup)
                status = self.sandbox_client.status(operation_id)
                if status.state not in {"running", "created"}:
                    if status.state == "unknown":
                        raise KernelError(ErrorCode.OUTCOME_UNKNOWN, "sandbox runtime state is uncertain")
                    break
                time.sleep(0.05)
            result = self._collect_publish_destroy(operation_id)
            parent.settimeout(5.0)
            parent.sendall((json.dumps({"ok": True, "exitCode": result.result.get("exit_code")}) + "\n").encode("utf-8"))
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                proc.kill(); proc.wait(timeout=2.0)
            if proc.returncode not in (0, None):
                raise KernelError(ErrorCode.OUTCOME_UNKNOWN, "Pi wrapper failed after sandbox execution")
            return result
        except BaseException:
            if started:
                self.abort_prepared(operation_id)
            raise
        finally:
            parent.close()
            if proc.poll() is None:
                proc.kill(); proc.wait(timeout=2.0)
            shutil.rmtree(socket_dir, ignore_errors=True)


__all__ = ["PiKernelDriver"]
