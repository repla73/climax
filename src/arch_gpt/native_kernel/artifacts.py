from __future__ import annotations

import fcntl
import hashlib
import os
import stat
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

from .errors import ErrorCode, KernelError
from .model import ExecutableIdentity, RuntimeArtifactMount


@dataclass(frozen=True, slots=True)
class OpenedArtifact:
    identity: ExecutableIdentity
    fd: int
    elf_interpreter: str | None


@dataclass(frozen=True, slots=True)
class OpenedRuntimeArtifact:
    spec: RuntimeArtifactMount
    fd: int


def _elf_interpreter(fd: int) -> str | None:
    """Return PT_INTERP for a valid ELF executable, or None for static ELF.

    Non-ELF artifacts are rejected so a shebang cannot smuggle an unpinned
    interpreter path across the descriptor-bound execution boundary.
    """
    ident = os.pread(fd, 64, 0)
    if len(ident) < 16 or ident[:4] != b"\x7fELF":
        raise KernelError(ErrorCode.POLICY_REJECTED, "capability executable must be an ELF artifact")
    elf_class = ident[4]
    data = ident[5]
    if data == 1:
        endian = "<"
    elif data == 2:
        endian = ">"
    else:
        raise KernelError(ErrorCode.POLICY_REJECTED, "unsupported ELF byte order")
    if elf_class == 2:
        if len(ident) < 64:
            raise KernelError(ErrorCode.POLICY_REJECTED, "truncated ELF header")
        e_phoff = struct.unpack_from(endian + "Q", ident, 32)[0]
        e_phentsize = struct.unpack_from(endian + "H", ident, 54)[0]
        e_phnum = struct.unpack_from(endian + "H", ident, 56)[0]
        ph_fmt = endian + "IIQQQQQQ"
        off_idx, size_idx = 2, 5
    elif elf_class == 1:
        hdr = os.pread(fd, 52, 0)
        if len(hdr) < 52:
            raise KernelError(ErrorCode.POLICY_REJECTED, "truncated ELF header")
        e_phoff = struct.unpack_from(endian + "I", hdr, 28)[0]
        e_phentsize = struct.unpack_from(endian + "H", hdr, 42)[0]
        e_phnum = struct.unpack_from(endian + "H", hdr, 44)[0]
        ph_fmt = endian + "IIIIIIII"
        off_idx, size_idx = 1, 4
    else:
        raise KernelError(ErrorCode.POLICY_REJECTED, "unsupported ELF class")
    ph_size = struct.calcsize(ph_fmt)
    if e_phentsize < ph_size or e_phnum > 4096:
        raise KernelError(ErrorCode.POLICY_REJECTED, "invalid ELF program header table")
    for i in range(e_phnum):
        raw = os.pread(fd, e_phentsize, e_phoff + i * e_phentsize)
        if len(raw) < ph_size:
            raise KernelError(ErrorCode.POLICY_REJECTED, "truncated ELF program header")
        fields = struct.unpack_from(ph_fmt, raw)
        if fields[0] != 3:
            continue
        p_offset = fields[off_idx]
        p_filesz = fields[size_idx]
        if p_filesz <= 1 or p_filesz > 4096:
            raise KernelError(ErrorCode.POLICY_REJECTED, "invalid ELF interpreter record")
        value = os.pread(fd, p_filesz, p_offset)
        if len(value) != p_filesz or not value.endswith(b"\0"):
            raise KernelError(ErrorCode.POLICY_REJECTED, "invalid ELF interpreter string")
        try:
            interp = value[:-1].decode("utf-8")
        except UnicodeDecodeError as exc:
            raise KernelError(ErrorCode.POLICY_REJECTED, "invalid ELF interpreter encoding") from exc
        if not interp.startswith("/") or ".." in interp.split("/"):
            raise KernelError(ErrorCode.POLICY_REJECTED, "unsafe ELF interpreter path")
        return interp
    return None


def _source_snapshot(fd: int) -> tuple[int, int, int, int, int, int]:
    st = os.fstat(fd)
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_nlink)


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError("short memfd write")
        view = view[written:]


def _seal_snapshot(fd: int) -> None:
    required = (
        getattr(fcntl, "F_SEAL_WRITE", 0)
        | getattr(fcntl, "F_SEAL_GROW", 0)
        | getattr(fcntl, "F_SEAL_SHRINK", 0)
        | getattr(fcntl, "F_SEAL_SEAL", 0)
    )
    if not required or not hasattr(fcntl, "F_ADD_SEALS"):
        raise KernelError(ErrorCode.CONTAINMENT_REJECTED, "memfd sealing is required for immutable runtime artifacts")
    fcntl.fcntl(fd, fcntl.F_ADD_SEALS, required)
    if hasattr(fcntl, "F_GET_SEALS"):
        actual = fcntl.fcntl(fd, fcntl.F_GET_SEALS)
        if actual & required != required:
            raise KernelError(ErrorCode.CONTAINMENT_REJECTED, "runtime artifact memfd seals are incomplete")


def _create_immutable_memfd(name: str) -> int:
    flags = os.MFD_CLOEXEC | getattr(os, "MFD_ALLOW_SEALING", 0)
    # Linux 6.3+ may require an explicit executable memfd under vm.memfd_noexec.
    # Older kernels reject MFD_EXEC, so retry the legacy default-executable form.
    mfd_exec = getattr(os, "MFD_EXEC", 0x0010)
    try:
        return os.memfd_create(name, flags | mfd_exec)
    except OSError as exc:
        if exc.errno != 22:
            raise
        return os.memfd_create(name, flags)


class ArtifactRegistry:
    """Control-plane registry that snapshots verified bytes into sealed memfds.

    Host registry paths are discovery inputs only. Execution/runtime mounting uses
    the sealed snapshot FD, so a later same-inode host write cannot change the
    admitted bytes.
    """

    def __init__(self, artifacts: Mapping[str, Path]) -> None:
        self._artifacts = {key: Path(value) for key, value in artifacts.items()}

    def _open_verified_fd(self, artifact_id: str, expected_sha256: str) -> int:
        path = self._artifacts.get(artifact_id)
        if path is None:
            raise KernelError(ErrorCode.POLICY_REJECTED, "unknown runtime artifact id")
        if not hasattr(os, "memfd_create"):
            raise KernelError(ErrorCode.CONTAINMENT_REJECTED, "memfd_create is required for immutable runtime artifacts")
        flags = os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
        source = os.open(path, flags)
        snapshot = -1
        try:
            before = _source_snapshot(source)
            st = os.fstat(source)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                raise KernelError(ErrorCode.CONTAINMENT_REJECTED, "runtime artifact must be a unique regular file")
            snapshot = _create_immutable_memfd(f"arch-gpt-artifact-{artifact_id}")
            digest = hashlib.sha256()
            offset = 0
            while True:
                chunk = os.pread(source, 1024 * 1024, offset)
                if not chunk:
                    break
                digest.update(chunk)
                _write_all(snapshot, chunk)
                offset += len(chunk)
            after = _source_snapshot(source)
            if after != before:
                raise KernelError(ErrorCode.BACKEND_INCOMPATIBLE, "runtime artifact mutated during immutable snapshot")
            if digest.hexdigest() != expected_sha256:
                raise KernelError(ErrorCode.BACKEND_INCOMPATIBLE, "runtime artifact digest mismatch")
            os.lseek(snapshot, 0, os.SEEK_SET)
            _seal_snapshot(snapshot)
            return snapshot
        except Exception:
            if snapshot >= 0:
                os.close(snapshot)
            raise
        finally:
            os.close(source)

    def open_verified(self, identity: ExecutableIdentity) -> OpenedArtifact:
        identity.validate()
        fd = self._open_verified_fd(identity.artifact_id, identity.sha256)
        try:
            return OpenedArtifact(identity, fd, _elf_interpreter(fd))
        except Exception:
            os.close(fd)
            raise

    def open_runtime_verified(self, spec: RuntimeArtifactMount) -> OpenedRuntimeArtifact:
        spec.validate()
        return OpenedRuntimeArtifact(spec, self._open_verified_fd(spec.artifact_id, spec.sha256))
