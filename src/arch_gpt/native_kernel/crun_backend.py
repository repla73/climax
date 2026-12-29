from __future__ import annotations

import ctypes
import errno
import hashlib
import json
import os
import pwd
import shutil
import signal
import stat
import subprocess
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping, Protocol, Sequence

from .errors import ErrorCode, KernelError
from .sandbox_broker import BrokerReadiness, SandboxCollection, SandboxStatus
from .sandbox_bundle import materialize_tree_bundle, tree_bundle
from .sandbox_protocol import SandboxExecutionRequest

_EXPECTED_CRUN_PATH = Path("/usr/libexec/climax/crun")
_EXPECTED_RUNTIME_ROOT = Path("/run/climax/native-kernel/crun")
_EXPECTED_LAUNCHER_APPARMOR_PROFILE = "climax-crun"
_EXPECTED_APPARMOR_PROFILE = "climax-w"
_QUALIFICATION_SCHEMA = "climax-direct-crun-qualification/v1"
_OPERATION_SCHEMA = "climax-direct-crun-operation/v1"
_NAMESPACE_TYPES = ("pid", "ipc", "uts", "mount", "cgroup", "network", "user")
_CAPABILITY_KEYS = ("bounding", "effective", "inheritable", "permitted", "ambient")
_ALLOWED_RUNTIME_ENV = frozenset({"HOME", "LANG", "LC_ALL", "PATH", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"})


@dataclass(frozen=True, slots=True)
class ResourcePolicy:
    policy_id: str
    memory_bytes: int
    cpu_quota: int
    cpu_period: int
    pids_limit: int
    tmpfs_bytes: int = 16 * 1024 * 1024

    def validate(self) -> None:
        if not self.policy_id:
            raise ValueError("resource policy identity is required")
        if not (64 * 1024 * 1024 <= self.memory_bytes <= 128 * 1024 * 1024 * 1024):
            raise ValueError("invalid resource policy memory bound")
        if self.cpu_quota <= 0 or self.cpu_period <= 0 or self.cpu_quota > self.cpu_period * 1024:
            raise ValueError("invalid cpu resource policy")
        if not (16 <= self.pids_limit <= 65536):
            raise ValueError("invalid pids resource policy")
        if not (1024 * 1024 <= self.tmpfs_bytes <= 4 * 1024 * 1024 * 1024):
            raise ValueError("invalid tmpfs bound")


@dataclass(frozen=True, slots=True)
class ApprovedExecutionTarget:
    execution_image_id: str
    executable_path: str
    executable_sha256: str
    rootfs_path: Path
    rootfs_manifest_sha256: str

    def validate(self) -> None:
        if "@sha256:" not in self.execution_image_id or len(self.execution_image_id.rsplit("@sha256:", 1)[1]) != 64:
            raise ValueError("execution target image must be digest-pinned")
        if not self.executable_path.startswith("/") or self.executable_path == "/":
            raise ValueError("execution target path must be absolute")
        if self.executable_path == "/workspace" or self.executable_path.startswith("/workspace/"):
            raise ValueError("execution target cannot come from writable workspace")
        if not _digest(self.executable_sha256) or not _digest(self.rootfs_manifest_sha256):
            raise ValueError("execution target digest is invalid")
        if not self.rootfs_path.is_absolute():
            raise ValueError("approved rootfs path must be absolute")


@dataclass(frozen=True, slots=True)
class DirectCrunPolicy:
    policy_id: str
    runtime_uid: int
    runtime_user: str
    crun_path: Path
    crun_sha256: str
    crun_version: str
    runtime_state_root: Path
    operation_root: Path
    approved_execution_targets: tuple[ApprovedExecutionTarget, ...]
    seccomp_profile: Path
    seccomp_sha256: str
    launcher_apparmor_profile: str
    launcher_apparmor_sha256: str
    apparmor_profile: str
    workload_apparmor_sha256: str
    qualification_stamp: Path
    resource_policies: tuple[ResourcePolicy, ...]
    uid_mappings: tuple[tuple[int, int, int], ...]
    gid_mappings: tuple[tuple[int, int, int], ...]
    workload_uid: int = 1000
    workload_gid: int = 1000
    systemd_slice: str = "app.slice"
    runtime_environment: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.runtime_uid <= 0 or not self.runtime_user:
            raise ValueError("R must be a dedicated non-root identity")
        if self.crun_path != _EXPECTED_CRUN_PATH or self.runtime_state_root != _EXPECTED_RUNTIME_ROOT:
            raise ValueError("CLImax crun identity or path changed")
        if not _digest(self.crun_sha256) or not self.crun_version:
            raise ValueError("crun identity is incomplete")
        if not self.operation_root.is_absolute() or self.operation_root == self.runtime_state_root:
            raise ValueError("operation root must be a separate absolute path")
        if self.launcher_apparmor_profile != _EXPECTED_LAUNCHER_APPARMOR_PROFILE:
            raise ValueError("Revision-008 launcher AppArmor profile drift")
        if self.apparmor_profile != _EXPECTED_APPARMOR_PROFILE:
            raise ValueError("Revision-008 workload AppArmor profile drift")
        if not all(_digest(value) for value in (self.seccomp_sha256, self.launcher_apparmor_sha256, self.workload_apparmor_sha256)):
            raise ValueError("security artifact identity is invalid")
        if self.systemd_slice != "app.slice":
            raise ValueError("unsupported systemd slice")
        if not (1 <= self.workload_uid <= 65535 and 1 <= self.workload_gid <= 65535):
            raise ValueError("W must use a fixed nonzero container identity")
        _validate_mappings(self.uid_mappings, self.runtime_uid, self.workload_uid, "uid")
        _validate_mappings(self.gid_mappings, self.runtime_uid, self.workload_gid, "gid")
        if not self.approved_execution_targets:
            raise ValueError("at least one approved execution target is required")
        for target in self.approved_execution_targets:
            target.validate()
        if len({(t.execution_image_id, t.executable_path, t.executable_sha256) for t in self.approved_execution_targets}) != len(self.approved_execution_targets):
            raise ValueError("duplicate approved execution target")
        for resource in self.resource_policies:
            resource.validate()
        if len({r.policy_id for r in self.resource_policies}) != len(self.resource_policies):
            raise ValueError("duplicate resource policy")
        env = dict(self.runtime_environment)
        if set(env) - _ALLOWED_RUNTIME_ENV:
            raise ValueError("direct crun runtime environment contains unsupported keys")
        for key, value in env.items():
            if not isinstance(key, str) or not isinstance(value, str) or "\x00" in value or "\n" in value:
                raise ValueError("direct crun runtime environment is invalid")
        xdg = f"/run/user/{self.runtime_uid}"
        if env.get("XDG_RUNTIME_DIR") != xdg:
            raise ValueError("direct crun XDG_RUNTIME_DIR must bind the dedicated R uid")
        if env.get("DBUS_SESSION_BUS_ADDRESS") != f"unix:path={xdg}/bus":
            raise ValueError("direct crun DBUS session bus must bind the dedicated R runtime bus")
        home = env.get("HOME", "")
        if not home.startswith("/") or home == "/":
            raise ValueError("direct crun HOME must be a fixed private absolute path")

    @property
    def resources(self) -> dict[str, ResourcePolicy]:
        return {value.policy_id: value for value in self.resource_policies}

    @property
    def targets(self) -> dict[tuple[str, str, str], ApprovedExecutionTarget]:
        return {(t.execution_image_id, t.executable_path, t.executable_sha256): t for t in self.approved_execution_targets}

    def profile_digest(self) -> str:
        payload = {
            "policy_id": self.policy_id,
            "runtime_uid": self.runtime_uid,
            "runtime_user": self.runtime_user,
            "crun_path": str(self.crun_path),
            "crun_sha256": self.crun_sha256,
            "crun_version": self.crun_version,
            "runtime_state_root": str(self.runtime_state_root),
            "operation_root": str(self.operation_root),
            "launcher_apparmor_profile": self.launcher_apparmor_profile,
            "launcher_apparmor_sha256": self.launcher_apparmor_sha256,
            "apparmor_profile": self.apparmor_profile,
            "workload_apparmor_sha256": self.workload_apparmor_sha256,
            "seccomp_profile": str(self.seccomp_profile),
            "seccomp_sha256": self.seccomp_sha256,
            "uid_mappings": list(self.uid_mappings),
            "gid_mappings": list(self.gid_mappings),
            "workload_uid": self.workload_uid,
            "workload_gid": self.workload_gid,
            "systemd_slice": self.systemd_slice,
            "runtime_environment": dict(sorted(self.runtime_environment.items())),
            "targets": [
                {
                    "execution_image_id": t.execution_image_id,
                    "executable_path": t.executable_path,
                    "executable_sha256": t.executable_sha256,
                    "rootfs_path": str(t.rootfs_path),
                    "rootfs_manifest_sha256": t.rootfs_manifest_sha256,
                }
                for t in sorted(self.approved_execution_targets, key=lambda v: (v.execution_image_id, v.executable_path))
            ],
            "resources": [
                {
                    "policy_id": r.policy_id,
                    "memory_bytes": r.memory_bytes,
                    "cpu_quota": r.cpu_quota,
                    "cpu_period": r.cpu_period,
                    "pids_limit": r.pids_limit,
                    "tmpfs_bytes": r.tmpfs_bytes,
                }
                for r in sorted(self.resource_policies, key=lambda v: v.policy_id)
            ],
        }
        return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _digest(value: str) -> bool:
    return len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def _validate_mappings(mappings: tuple[tuple[int, int, int], ...], runtime_uid: int, workload_id: int, label: str) -> None:
    if len(mappings) != 2:
        raise ValueError(f"{label} mappings must contain the frozen two extents")
    first, second = mappings
    if first != (0, runtime_uid, 1) or second[0] != 1 or second[1] <= 0 or second[2] < 65536:
        raise ValueError(f"invalid {label} mapping")
    if second[1] <= runtime_uid < second[1] + second[2]:
        raise ValueError(f"R identity overlaps subordinate {label} range")
    host_workload = second[1] + workload_id - 1
    if host_workload == runtime_uid or not (second[1] <= host_workload < second[1] + second[2]):
        raise ValueError(f"W {label} does not map into the subordinate range")


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _trusted_regular(path: Path, *, executable: bool = False) -> bool:
    try:
        st = path.stat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
            return False
        return not executable or bool(st.st_mode & 0o111)
    except OSError:
        return False


def _safe_target_file(root: Path, absolute_path: str) -> Path:
    current = root
    for part in absolute_path.split("/")[1:]:
        current = current / part
        st = current.lstat()
        if stat.S_ISLNK(st.st_mode):
            raise OSError("approved rootfs executable path contains symlink")
    st = current.stat()
    if not stat.S_ISREG(st.st_mode):
        raise OSError("approved rootfs executable is not regular")
    return current


def _rootfs_manifest_sha256(root: Path) -> str:
    """Bind the complete trusted rootfs tree without following symlinks."""
    h = hashlib.sha256()
    seen_regular: set[tuple[int, int]] = set()
    root_st = root.stat()
    if not stat.S_ISDIR(root_st.st_mode) or root_st.st_uid != 0 or root_st.st_mode & 0o022:
        raise OSError("approved rootfs root is not trusted/immutable")
    for base, dirs, files in os.walk(root, topdown=True, followlinks=False):
        base_path = Path(base)
        names = sorted(dirs + files)
        for name in names:
            path = base_path / name
            rel = path.relative_to(root).as_posix()
            st = path.lstat()
            mode = stat.S_IMODE(st.st_mode)
            if st.st_uid != 0 or mode & 0o022:
                raise OSError("approved rootfs contains non-root or writable object")
            if stat.S_ISDIR(st.st_mode):
                kind = "d"
                payload = b""
            elif stat.S_ISREG(st.st_mode):
                kind = "f"
                inode = (st.st_dev, st.st_ino)
                if inode in seen_regular:
                    raise OSError("approved rootfs contains hard-linked regular file")
                seen_regular.add(inode)
                payload = _sha256_file(path).encode("ascii")
            elif stat.S_ISLNK(st.st_mode):
                kind = "l"
                target = os.readlink(path)
                if "\x00" in target:
                    raise OSError("approved rootfs contains invalid symlink")
                payload = target.encode("utf-8")
                if name in dirs:
                    dirs.remove(name)
            else:
                raise OSError("approved rootfs contains unsupported special object")
            record = f"{kind}\0{rel}\0{mode:o}\0{st.st_uid}\0{st.st_gid}\0{len(payload)}\0".encode("utf-8") + payload + b"\n"
            h.update(record)
    return h.hexdigest()


def _enable_child_subreaper() -> bool:
    """Make the dedicated R broker the deterministic parent of detached W init."""
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.prctl(36, 1, 0, 0, 0) != 0:
            return False
        value = ctypes.c_int()
        if libc.prctl(37, ctypes.byref(value), 0, 0, 0) != 0:
            return False
        return value.value == 1
    except Exception:
        return False


@dataclass(frozen=True, slots=True)
class CommandResult:
    returncode: int
    stdout: bytes = b""
    stderr: bytes = b""


class CreateHandle(Protocol):
    def wait_created(self, timeout: float = 30.0) -> CommandResult: ...
    def begin_stdin(self, payload: bytes) -> None: ...
    def close_stdin(self) -> None: ...
    def finish_stdin(self, timeout: float = 2.0) -> bool: ...
    def output(self, *, final: bool = False) -> tuple[bytes, bytes, bool, bool]: ...
    def terminate_creator(self) -> None: ...


class CrunRunner(Protocol):
    def run(self, argv: Sequence[str], *, timeout: float = 30.0) -> CommandResult: ...
    def spawn_create(self, argv: Sequence[str], *, stdout_limit: int, stderr_limit: int) -> CreateHandle: ...


class _BoundedCapture:
    def __init__(self, stream, limit: int) -> None:
        self.stream = stream
        self.limit = limit
        self.data = bytearray()
        self.truncated = False
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self) -> None:
        while True:
            chunk = self.stream.read(65536)
            if not chunk:
                break
            remaining = max(0, self.limit - len(self.data))
            if remaining:
                self.data.extend(chunk[:remaining])
            if len(chunk) > remaining:
                self.truncated = True


class _SubprocessCreateHandle:
    def __init__(self, proc: subprocess.Popen[bytes], stdout_limit: int, stderr_limit: int) -> None:
        self.proc = proc
        assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
        self.stdin = proc.stdin
        self.stdout_capture = _BoundedCapture(proc.stdout, stdout_limit)
        self.stderr_capture = _BoundedCapture(proc.stderr, stderr_limit)
        self._stdin_closed = False
        self._stdin_thread: threading.Thread | None = None
        self._stdin_error: BaseException | None = None
        self._stdin_lock = threading.RLock()

    def wait_created(self, timeout: float = 30.0) -> CommandResult:
        rc = self.proc.wait(timeout=timeout)
        return CommandResult(rc)

    def begin_stdin(self, payload: bytes) -> None:
        with self._stdin_lock:
            if self._stdin_closed or self._stdin_thread is not None:
                raise BrokenPipeError("container stdin is unavailable")
            if not payload:
                self.close_stdin()
                return
            self._stdin_thread = threading.Thread(target=self._feed_stdin, args=(bytes(payload),), daemon=True)
            self._stdin_thread.start()

    def _feed_stdin(self, payload: bytes) -> None:
        try:
            fd = self.stdin.fileno()
            view = memoryview(payload)
            while view:
                written = os.write(fd, view[:65536])
                if written <= 0:
                    raise BrokenPipeError("short container stdin write")
                view = view[written:]
        except BrokenPipeError:
            pass
        except OSError as exc:
            if exc.errno != errno.EPIPE:
                self._stdin_error = exc
        except BaseException as exc:
            self._stdin_error = exc
        finally:
            try:
                self.close_stdin()
            except OSError as exc:
                if self._stdin_error is None and exc.errno != errno.EPIPE:
                    self._stdin_error = exc

    def close_stdin(self) -> None:
        with self._stdin_lock:
            if self._stdin_closed:
                return
            self._stdin_closed = True
            self.stdin.close()

    def finish_stdin(self, timeout: float = 2.0) -> bool:
        thread = self._stdin_thread
        if thread is not None:
            thread.join(timeout=timeout)
            if thread.is_alive():
                return False
        return self._stdin_error is None

    def output(self, *, final: bool = False) -> tuple[bytes, bytes, bool, bool]:
        if final:
            self.stdout_capture.thread.join(timeout=2.0)
            self.stderr_capture.thread.join(timeout=2.0)
        return bytes(self.stdout_capture.data), bytes(self.stderr_capture.data), self.stdout_capture.truncated, self.stderr_capture.truncated

    def terminate_creator(self) -> None:
        if self.proc.poll() is None:
            try:
                os.killpg(self.proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass


class SubprocessCrunRunner:
    """R-side runner accepting only argv created by CrunCommandFactory."""

    def __init__(self, *, runtime_environment: Mapping[str, str]) -> None:
        self.runtime_environment = dict(runtime_environment)

    def run(self, argv: Sequence[str], *, timeout: float = 30.0) -> CommandResult:
        proc = subprocess.run(list(argv), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=self.runtime_environment, close_fds=True, start_new_session=True, timeout=timeout, check=False)
        return CommandResult(proc.returncode, proc.stdout[:1024 * 1024], proc.stderr[:1024 * 1024])

    def spawn_create(self, argv: Sequence[str], *, stdout_limit: int, stderr_limit: int) -> CreateHandle:
        proc = subprocess.Popen(list(argv), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=self.runtime_environment, close_fds=True, start_new_session=True)
        return _SubprocessCreateHandle(proc, stdout_limit, stderr_limit)


class CrunCommandFactory:
    """Closed direct-crun lifecycle grammar. No generic argv reaches crun."""

    def __init__(self, policy: DirectCrunPolicy) -> None:
        self.policy = policy
        self.crun = str(policy.crun_path)
        self.prefix = (self.crun, "--root", str(policy.runtime_state_root), "--systemd-cgroup")

    def version(self) -> tuple[str, ...]:
        return self.crun, "--version"

    def create(self, bundle: Path, identity: str) -> tuple[str, ...]:
        return (*self.prefix, "create", "--bundle", str(bundle), identity)

    def state(self, identity: str) -> tuple[str, ...]:
        return (*self.prefix, "state", identity)

    def start(self, identity: str) -> tuple[str, ...]:
        return (*self.prefix, "start", identity)

    def kill_all(self, identity: str) -> tuple[str, ...]:
        return (*self.prefix, "kill", "--all", identity, "KILL")

    def delete_force(self, identity: str) -> tuple[str, ...]:
        return (*self.prefix, "delete", "--force", identity)


@dataclass(slots=True)
class _PreparedOperation:
    request: SandboxExecutionRequest
    identity: str
    root: Path
    bundle: Path
    workspace_in: Path
    workspace_out: Path
    stdin_payload: bytes
    handle: CreateHandle | None = None
    collected: bool = False
    started: bool = False
    init_pid: int | None = None
    exit_code: int | None = None


class DirectCrunBackend:
    """R-side rootless direct-crun backend behind the closed broker grammar."""

    def __init__(self, *, policy: DirectCrunPolicy, runner: CrunRunner | None = None) -> None:
        self.policy = policy
        self.runner = runner or SubprocessCrunRunner(runtime_environment=policy.runtime_environment)
        self.commands = CrunCommandFactory(policy)
        self._subreaper_enabled = _enable_child_subreaper()
        self._operations: dict[str, _PreparedOperation] = {}
        self._lock = threading.RLock()

    @staticmethod
    def _subid_present(path: Path, username: str, mappings: tuple[tuple[int, int, int], ...]) -> bool:
        expected = mappings[1]
        try:
            for line in path.read_text(encoding="utf-8").splitlines():
                owner, start, count = line.split(":", 2)
                if owner == username and (1, int(start), int(count)) == expected:
                    return True
        except (OSError, ValueError):
            return False
        return False

    @staticmethod
    def _private_dir(path: Path, uid: int) -> bool:
        try:
            st = path.stat()
            return stat.S_ISDIR(st.st_mode) and st.st_uid == uid and stat.S_IMODE(st.st_mode) == 0o700
        except OSError:
            return False

    def _target_ready(self, target: ApprovedExecutionTarget) -> bool:
        try:
            st = target.rootfs_path.stat()
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
                return False
            executable = _safe_target_file(target.rootfs_path, target.executable_path)
            if executable.stat().st_mode & 0o022:
                return False
            if _sha256_file(executable) != target.executable_sha256:
                return False
            return _rootfs_manifest_sha256(target.rootfs_path) == target.rootfs_manifest_sha256
        except OSError:
            return False

    def readiness(self) -> BrokerReadiness:
        reasons: list[str] = []
        if os.geteuid() != self.policy.runtime_uid:
            reasons.append("runtime_uid_mismatch")
        if not self._subreaper_enabled:
            reasons.append("child_subreaper_unavailable")
        try:
            if pwd.getpwnam(self.policy.runtime_user).pw_uid != self.policy.runtime_uid:
                reasons.append("runtime_user_uid_mismatch")
        except KeyError:
            reasons.append("runtime_user_missing")
        if not self._subid_present(Path("/etc/subuid"), self.policy.runtime_user, self.policy.uid_mappings):
            reasons.append("subuid_mapping_missing")
        if not self._subid_present(Path("/etc/subgid"), self.policy.runtime_user, self.policy.gid_mappings):
            reasons.append("subgid_mapping_missing")
        try:
            if not _trusted_regular(self.policy.crun_path, executable=True):
                reasons.append("crun_binary_untrusted")
            elif _sha256_file(self.policy.crun_path) != self.policy.crun_sha256:
                reasons.append("crun_sha256_mismatch")
        except OSError:
            reasons.append("crun_binary_unreadable")
        try:
            if not _trusted_regular(self.policy.seccomp_profile):
                reasons.append("seccomp_profile_untrusted")
            elif _sha256_file(self.policy.seccomp_profile) != self.policy.seccomp_sha256:
                reasons.append("seccomp_profile_mismatch")
        except OSError:
            reasons.append("seccomp_profile_missing")
        if not self._private_dir(self.policy.runtime_state_root, self.policy.runtime_uid):
            reasons.append("runtime_state_root_not_private")
        if not self._private_dir(self.policy.operation_root, self.policy.runtime_uid):
            reasons.append("operation_root_not_private")
        bus = Path(f"/run/user/{self.policy.runtime_uid}/bus")
        try:
            if not stat.S_ISSOCK(bus.stat().st_mode):
                reasons.append("runtime_dbus_socket_missing")
        except OSError:
            reasons.append("runtime_dbus_socket_missing")
        for target in self.policy.approved_execution_targets:
            if not self._target_ready(target):
                reasons.append("approved_rootfs_or_executable_unready")
                break
        try:
            if not _trusted_regular(self.policy.qualification_stamp):
                reasons.append("runtime_qualification_stamp_untrusted")
            stamp = json.loads(self.policy.qualification_stamp.read_text(encoding="utf-8"))
            expected = {"schema": _QUALIFICATION_SCHEMA, "policy_digest": self.policy.profile_digest(), "revision_008_native_host_qualified": True, "apparmor_stack": ["climax-crun", "climax-w"], "launcher_apparmor_sha256": self.policy.launcher_apparmor_sha256, "workload_apparmor_sha256": self.policy.workload_apparmor_sha256, "network_deny": True, "resource_limits": True, "closed_broker_surface": True, "subreaper_exit_status": True}
            if stamp != expected:
                reasons.append("runtime_qualification_stamp_mismatch")
        except (OSError, json.JSONDecodeError):
            reasons.append("runtime_qualification_stamp_missing")
        if not reasons:
            version = self.runner.run(self.commands.version(), timeout=10.0)
            text = (version.stdout + b"\n" + version.stderr).decode("utf-8", "replace")
            if version.returncode != 0 or self.policy.crun_version not in text:
                reasons.append("crun_version_mismatch")
        return BrokerReadiness(not reasons, tuple(dict.fromkeys(reasons)), f"crun:{self.policy.crun_version}:systemd:{self.policy.crun_sha256[:16]}", self.policy.runtime_uid, self.policy.policy_id)

    def _target(self, request: SandboxExecutionRequest) -> ApprovedExecutionTarget:
        target = self.policy.targets.get((request.execution_image_id, request.executable_path, request.executable_sha256))
        if target is None:
            raise KernelError(ErrorCode.POLICY_REJECTED, "execution target is not R-policy approved")
        if not self._target_ready(target):
            raise KernelError(ErrorCode.CONTAINMENT_REJECTED, "approved rootfs or executable identity changed after readiness")
        return target

    def _read_stdin(self, request: SandboxExecutionRequest, stdin_fd: int | None) -> bytes:
        if request.stdin_mode == "none":
            if stdin_fd is not None:
                raise KernelError(ErrorCode.POLICY_REJECTED, "unexpected stdin descriptor")
            return b""
        if stdin_fd is None:
            raise KernelError(ErrorCode.POLICY_REJECTED, "stdin descriptor missing")
        data = os.pread(stdin_fd, request.stdin_length_bytes + 1, 0)
        if len(data) != request.stdin_length_bytes or hashlib.sha256(data).hexdigest() != request.stdin_sha256:
            raise KernelError(ErrorCode.CONTAINMENT_REJECTED, "stdin descriptor identity mismatch")
        return data

    @staticmethod
    def _copy_writable_tree(src: Path, dst: Path) -> None:
        for root, dirs, files in os.walk(src):
            rel = Path(root).relative_to(src)
            out_root = dst / rel
            os.chmod(out_root, 0o777)
            for name in dirs:
                (out_root / name).mkdir(mode=0o777)
            for name in files:
                source = Path(root) / name
                target = out_root / name
                with source.open("rb") as r, target.open("xb") as w:
                    shutil.copyfileobj(r, w, length=1024 * 1024)
                os.chmod(target, 0o666)

    def _config(self, op: _PreparedOperation, target: ApprovedExecutionTarget, resource: ResourcePolicy) -> dict[str, object]:
        try:
            seccomp_bytes = self.policy.seccomp_profile.read_bytes()
            if hashlib.sha256(seccomp_bytes).hexdigest() != self.policy.seccomp_sha256:
                raise KernelError(ErrorCode.CONTAINMENT_REJECTED, "pinned seccomp profile identity changed after readiness")
            seccomp = json.loads(seccomp_bytes.decode("utf-8"))
        except KernelError:
            raise
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise KernelError(ErrorCode.CONTAINMENT_REJECTED, "pinned seccomp profile unreadable") from exc
        cwd = "/workspace/out" if op.request.cwd_ref == "." else "/workspace/out/" + op.request.cwd_ref
        caps = {key: [] for key in _CAPABILITY_KEYS}
        args = list(op.request.argv)
        env = [f"{k}={v}" for k, v in sorted(op.request.environment.items())]
        suffix = op.identity.removeprefix("arch-gpt-")
        return {"ociVersion": "1.0.2", "process": {"terminal": False, "user": {"uid": self.policy.workload_uid, "gid": self.policy.workload_gid, "additionalGids": []}, "args": args, "env": env, "cwd": cwd, "capabilities": caps, "noNewPrivileges": True, "apparmorProfile": self.policy.apparmor_profile}, "root": {"path": str(target.rootfs_path), "readonly": True}, "hostname": "climax-w-" + suffix[:12], "mounts": [{"destination": "/proc", "type": "proc", "source": "proc", "options": ["nosuid", "noexec", "nodev"]}, {"destination": "/dev", "type": "tmpfs", "source": "tmpfs", "options": ["nosuid", "nodev", "noexec", "mode=0555", "size=65536"]}, {"destination": "/tmp", "type": "tmpfs", "source": "tmpfs", "options": ["nosuid", "nodev", "mode=1777", f"size={resource.tmpfs_bytes}"]}, {"destination": "/workspace/in", "type": "bind", "source": str(op.workspace_in), "options": ["rbind", "ro", "nosuid", "nodev", "noexec"]}, {"destination": "/workspace/out", "type": "bind", "source": str(op.workspace_out), "options": ["rbind", "rw", "nosuid", "nodev", "noexec"]}], "linux": {"uidMappings": [{"containerID": c, "hostID": h, "size": n} for c, h, n in self.policy.uid_mappings], "gidMappings": [{"containerID": c, "hostID": h, "size": n} for c, h, n in self.policy.gid_mappings], "namespaces": [{"type": value} for value in _NAMESPACE_TYPES], "resources": {"memory": {"limit": resource.memory_bytes}, "pids": {"limit": resource.pids_limit}, "cpu": {"quota": resource.cpu_quota, "period": resource.cpu_period}}, "cgroupsPath": f"{self.policy.systemd_slice}:climax-{suffix[:24]}", "seccomp": seccomp}}

    @staticmethod
    def _state(result: CommandResult) -> tuple[str, int | None]:
        if result.returncode != 0:
            return "unknown", None
        try:
            raw = json.loads(result.stdout.decode("utf-8"))
            status = str(raw.get("status", "unknown")).lower()
            pid = int(raw.get("pid", 0)) or None
            if status not in {"created", "running", "stopped"}:
                return "unknown", pid
            return status, pid
        except (UnicodeDecodeError, json.JSONDecodeError, AttributeError, TypeError, ValueError):
            return "unknown", None

    def _state_for(self, identity: str) -> tuple[str, int | None]:
        return self._state(self.runner.run(self.commands.state(identity), timeout=10.0))

    @staticmethod
    def _child_ppid(pid: int) -> int | None:
        try:
            for line in Path(f"/proc/{pid}/status").read_text(encoding="utf-8").splitlines():
                if line.startswith("PPid:"):
                    return int(line.split(":", 1)[1].strip())
        except (OSError, ValueError):
            return None
        return None

    def _prove_adopted_child(self, pid: int) -> None:
        for _ in range(50):
            if self._child_ppid(pid) == os.getpid():
                try:
                    info = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                except ChildProcessError as exc:
                    raise KernelError(ErrorCode.CONTAINMENT_REJECTED, "crun init is not waitable by R subreaper") from exc
                if info is not None:
                    raise KernelError(ErrorCode.CONTAINMENT_REJECTED, "container init exited before T1/start")
                return
            time.sleep(0.01)
        raise KernelError(ErrorCode.CONTAINMENT_REJECTED, "crun init was not adopted by the dedicated R subreaper")

    @staticmethod
    def _waitable_exit(pid: int | None, *, reap: bool = False) -> int | None:
        if pid is None:
            return None
        options = os.WEXITED | os.WNOHANG
        if not reap:
            options |= os.WNOWAIT
        try:
            info = os.waitid(os.P_PID, pid, options)
        except ChildProcessError:
            return None
        if info is None:
            return None
        code = getattr(info, "si_code", 0)
        status = int(getattr(info, "si_status", 0))
        if code == getattr(os, "CLD_EXITED", 1):
            return status
        return 128 + status

    def _verify_effective_cgroup(self, pid: int, identity: str, resource: ResourcePolicy) -> None:
        try:
            line = next(value for value in Path(f"/proc/{pid}/cgroup").read_text(encoding="utf-8").splitlines() if value.startswith("0::"))
            path = line[3:]
            suffix = identity.removeprefix("arch-gpt-")
            expected_scope = f"climax-{suffix[:24]}.scope"
            parts = tuple(part for part in path.split("/") if part)
            if len(parts) < 3 or parts[-1] != "container" or parts[-2] != expected_scope or "app.slice" not in parts[:-2]:
                raise KernelError(ErrorCode.CONTAINMENT_REJECTED, "actual workload cgroup is outside the fixed systemd scope/container model")
            cgdir = Path("/sys/fs/cgroup") / path.lstrip("/")
            memory = (cgdir / "memory.max").read_text(encoding="ascii").strip()
            pids = (cgdir / "pids.max").read_text(encoding="ascii").strip()
            cpu = (cgdir / "cpu.max").read_text(encoding="ascii").strip()
            expected_cpu = f"{resource.cpu_quota} {resource.cpu_period}"
            if memory != str(resource.memory_bytes) or pids != str(resource.pids_limit) or cpu != expected_cpu:
                raise KernelError(ErrorCode.CONTAINMENT_REJECTED, "effective cgroup limits do not match the frozen resource policy")
        except KernelError:
            raise
        except (OSError, StopIteration, ValueError) as exc:
            raise KernelError(ErrorCode.CONTAINMENT_REJECTED, "effective workload cgroup could not be verified") from exc

    def prepare(self, request: SandboxExecutionRequest, input_fd: int, stdin_fd: int | None) -> str:
        request.validate()
        target = self._target(request)
        try:
            if not _trusted_regular(self.policy.crun_path, executable=True) or _sha256_file(self.policy.crun_path) != self.policy.crun_sha256:
                raise KernelError(ErrorCode.CONTAINMENT_REJECTED, "pinned crun identity changed after readiness")
        except OSError as exc:
            raise KernelError(ErrorCode.CONTAINMENT_REJECTED, "pinned crun identity is unreadable") from exc
        resource = self.policy.resources.get(request.resource_policy_id)
        if resource is None:
            raise KernelError(ErrorCode.POLICY_REJECTED, "resource policy is not R-policy approved")
        with self._lock:
            if request.operation_id in self._operations:
                raise KernelError(ErrorCode.CONTAINMENT_REJECTED, "sandbox operation already prepared")
        identity = request.sandbox_identity
        root = self.policy.operation_root / identity
        bundle = root / "bundle"
        workspace_in = root / "workspace-in"
        workspace_out = root / "workspace-out"
        try:
            root.mkdir(mode=0o700)
        except FileExistsError as exc:
            raise KernelError(ErrorCode.CONTAINMENT_REJECTED, "sandbox runtime state already exists") from exc
        op: _PreparedOperation | None = None
        try:
            bundle.mkdir(mode=0o700)
            workspace_in.mkdir(mode=0o700)
            workspace_out.mkdir(mode=0o700)
            input_root_fd = os.open(workspace_in, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                materialize_tree_bundle(request.input_manifest, input_fd, input_root_fd)
            finally:
                os.close(input_root_fd)
            self._copy_writable_tree(workspace_in, workspace_out)
            os.chmod(workspace_in, 0o555)
            stdin_payload = self._read_stdin(request, stdin_fd)
            op = _PreparedOperation(request, identity, root, bundle, workspace_in, workspace_out, stdin_payload)
            config = self._config(op, target, resource)
            config_path = bundle / "config.json"
            metadata_path = root / "metadata.json"
            with config_path.open("x", encoding="utf-8") as f:
                json.dump(config, f, sort_keys=True, separators=(",", ":"))
                f.write("\n")
            os.chmod(config_path, 0o400)
            with metadata_path.open("x", encoding="utf-8") as f:
                json.dump({"schema": _OPERATION_SCHEMA, "request": request.to_payload(), "identity": identity}, f, sort_keys=True, separators=(",", ":"))
                f.write("\n")
            os.chmod(metadata_path, 0o600)
            handle = self.runner.spawn_create(self.commands.create(bundle, identity), stdout_limit=request.stdout_limit_bytes, stderr_limit=request.stderr_limit_bytes)
            op.handle = handle
            created = handle.wait_created(timeout=30.0)
            if created.returncode != 0:
                raise KernelError(ErrorCode.CONTAINMENT_REJECTED, "direct crun create failed")
            status, pid = self._state_for(identity)
            if status != "created" or pid is None or pid <= 1:
                raise KernelError(ErrorCode.CONTAINMENT_REJECTED, "direct crun create did not yield a stopped created container")
            self._prove_adopted_child(pid)
            self._verify_effective_cgroup(pid, identity, resource)
            op.init_pid = pid
            with self._lock:
                self._operations[request.operation_id] = op
            return identity
        except BaseException:
            if op is not None and op.handle is not None:
                op.handle.terminate_creator()
                try:
                    op.handle.close_stdin()
                except OSError:
                    pass
            self.runner.run(self.commands.kill_all(identity), timeout=10.0)
            self.runner.run(self.commands.delete_force(identity), timeout=10.0)
            shutil.rmtree(root, ignore_errors=True)
            raise

    def _get(self, operation_id: str) -> _PreparedOperation:
        with self._lock:
            value = self._operations.get(operation_id)
        if value is not None:
            return value
        try:
            roots = [p for p in self.policy.operation_root.iterdir() if p.is_dir()]
        except OSError:
            roots = []
        for root in roots:
            try:
                raw = json.loads((root / "metadata.json").read_text(encoding="utf-8"))
                if raw.get("schema") != _OPERATION_SCHEMA:
                    continue
                request = SandboxExecutionRequest.from_payload(raw["request"])
                if request.operation_id != operation_id or raw.get("identity") != request.sandbox_identity or root.name != request.sandbox_identity:
                    continue
                value = _PreparedOperation(request, request.sandbox_identity, root, root / "bundle", root / "workspace-in", root / "workspace-out", b"")
                with self._lock:
                    self._operations[operation_id] = value
                return value
            except (OSError, json.JSONDecodeError, KeyError, TypeError, KernelError):
                continue
        raise KernelError(ErrorCode.BACKEND_INCOMPATIBLE, "unknown sandbox operation")

    def start(self, operation_id: str) -> SandboxStatus:
        op = self._get(operation_id)
        if op.started:
            raise KernelError(ErrorCode.BACKEND_INCOMPATIBLE, "sandbox start is single-use")
        if op.handle is None or op.init_pid is None:
            raise KernelError(ErrorCode.BACKEND_INCOMPATIBLE, "pre-T1 broker restart invalidates start authority")
        status, _ = self._state_for(op.identity)
        if status != "created":
            raise KernelError(ErrorCode.BACKEND_INCOMPATIBLE, "sandbox is not in pre-start created state")
        result = self.runner.run(self.commands.start(op.identity), timeout=10.0)
        if result.returncode != 0:
            raise KernelError(ErrorCode.CONTAINMENT_REJECTED, "direct crun start failed")
        op.started = True
        try:
            if op.request.stdin_mode == "none":
                op.handle.close_stdin()
            else:
                op.handle.begin_stdin(op.stdin_payload)
        except (BrokenPipeError, OSError) as exc:
            raise KernelError(ErrorCode.OUTCOME_UNKNOWN, "container stdin setup failed after start") from exc
        return self.status(operation_id)

    def status(self, operation_id: str) -> SandboxStatus:
        op = self._get(operation_id)
        observed_exit = self._waitable_exit(op.init_pid, reap=False)
        if observed_exit is not None:
            op.exit_code = observed_exit
            return SandboxStatus(operation_id, op.identity, "stopped", exit_code=observed_exit)
        state, pid = self._state_for(op.identity)
        if op.init_pid is None and pid is not None:
            op.init_pid = pid
        if state == "stopped" and op.exit_code is None:
            return SandboxStatus(operation_id, op.identity, "unknown", exit_code=None, cleanup_proven=False)
        return SandboxStatus(operation_id, op.identity, state, exit_code=op.exit_code, cleanup_proven=False)

    def cancel(self, operation_id: str) -> SandboxStatus:
        op = self._get(operation_id)
        self.runner.run(self.commands.kill_all(op.identity), timeout=10.0)
        if op.handle is not None:
            if op.request.stdin_mode == "none":
                op.handle.close_stdin()
            else:
                op.handle.finish_stdin(timeout=2.0)
        return self.status(operation_id)

    def collect(self, operation_id: str) -> SandboxCollection:
        op = self._get(operation_id)
        status = self.status(operation_id)
        if status.state in {"running", "created", "unknown", "absent"}:
            raise KernelError(ErrorCode.BACKEND_INCOMPATIBLE, "sandbox is not terminally collectable")
        if op.collected:
            raise KernelError(ErrorCode.BACKEND_INCOMPATIBLE, "sandbox result already collected")
        if op.handle is None:
            raise KernelError(ErrorCode.OUTCOME_UNKNOWN, "container stdio evidence unavailable after runtime recovery")
        result_root_fd = os.open(op.workspace_out, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            manifest, fd = tree_bundle(result_root_fd)
        finally:
            os.close(result_root_fd)
        exit_code = status.exit_code
        if exit_code is None:
            os.close(fd)
            raise KernelError(ErrorCode.OUTCOME_UNKNOWN, "waitable container exit status is unavailable")
        reaped = self._waitable_exit(op.init_pid, reap=True)
        if reaped is None or reaped != exit_code:
            os.close(fd)
            raise KernelError(ErrorCode.OUTCOME_UNKNOWN, "container exit status could not be reaped exactly")
        op.exit_code = exit_code
        if not op.handle.finish_stdin(timeout=2.0):
            os.close(fd)
            raise KernelError(ErrorCode.OUTCOME_UNKNOWN, "container stdin transport did not settle after target exit")
        stdout, stderr, stdout_truncated, stderr_truncated = op.handle.output(final=True)
        op.collected = True
        terminal = "succeeded" if exit_code == 0 else "failed"
        return SandboxCollection(operation_id, op.identity, exit_code, terminal, manifest, fd, stdout, stderr, stdout_truncated, stderr_truncated)

    def _absent(self, identity: str) -> bool:
        state_dir = self.policy.runtime_state_root / identity
        if state_dir.exists() or state_dir.is_symlink():
            return False
        result = self.runner.run(self.commands.state(identity), timeout=10.0)
        return result.returncode != 0

    def destroy(self, operation_id: str) -> SandboxStatus:
        try:
            op = self._get(operation_id)
        except KernelError:
            return SandboxStatus(operation_id, "unknown", "unknown", cleanup_proven=False)
        self.runner.run(self.commands.kill_all(op.identity), timeout=10.0)
        if op.handle is not None and op.request.stdin_mode == "none":
            op.handle.close_stdin()
        if op.init_pid is not None:
            for _ in range(100):
                if self._waitable_exit(op.init_pid, reap=True) is not None:
                    break
                time.sleep(0.01)
        if op.handle is not None and not op.handle.finish_stdin(timeout=2.0):
            return SandboxStatus(operation_id, op.identity, "unknown", cleanup_proven=False)
        deleted = self.runner.run(self.commands.delete_force(op.identity), timeout=15.0)
        shutil.rmtree(op.root, ignore_errors=True)
        cleanup = deleted.returncode == 0 and self._absent(op.identity) and not op.root.exists()
        if cleanup:
            with self._lock:
                self._operations.pop(operation_id, None)
        return SandboxStatus(operation_id, op.identity, "destroyed" if cleanup else "unknown", cleanup_proven=cleanup)


__all__ = ["ApprovedExecutionTarget", "CommandResult", "CreateHandle", "CrunCommandFactory", "CrunRunner", "DirectCrunBackend", "DirectCrunPolicy", "ResourcePolicy", "SubprocessCrunRunner"]