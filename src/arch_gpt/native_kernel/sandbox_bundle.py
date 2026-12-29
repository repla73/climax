from __future__ import annotations

import errno
import fcntl
import hashlib
import os
import stat
from typing import Any, Mapping

from .errors import ErrorCode, KernelError
from .workspace import RESOLVE_BENEATH, RESOLVE_NO_MAGICLINKS, RESOLVE_NO_SYMLINKS, openat2

MAX_TREE_ENTRIES = 100_000
MAX_TREE_BYTES = 512 * 1024 * 1024
MAX_FILE_BYTES = 128 * 1024 * 1024


def _reject(message: str) -> KernelError:
    return KernelError(ErrorCode.CONTAINMENT_REJECTED, message)


def seal_memfd(name: str, payload: bytes) -> int:
    if len(payload) > MAX_TREE_BYTES:
        raise _reject("sandbox bundle exceeds byte limit")
    if not hasattr(os, "memfd_create"):
        raise OSError(errno.ENOSYS, "memfd_create unavailable")
    fd = os.memfd_create(name, os.MFD_CLOEXEC | getattr(os, "MFD_ALLOW_SEALING", 0))
    try:
        view = memoryview(payload)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError(errno.EIO, "short sealed-bundle write")
            view = view[written:]
        seals = (
            getattr(fcntl, "F_SEAL_WRITE", 0)
            | getattr(fcntl, "F_SEAL_GROW", 0)
            | getattr(fcntl, "F_SEAL_SHRINK", 0)
            | getattr(fcntl, "F_SEAL_SEAL", 0)
        )
        if not seals or not hasattr(fcntl, "F_ADD_SEALS"):
            raise OSError(errno.ENOSYS, "memfd sealing unavailable")
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, seals)
        os.lseek(fd, 0, os.SEEK_SET)
        return fd
    except BaseException:
        os.close(fd)
        raise


def is_fully_sealed(fd: int) -> bool:
    if not hasattr(fcntl, "F_GET_SEALS"):
        return False
    required = (
        getattr(fcntl, "F_SEAL_WRITE", 0)
        | getattr(fcntl, "F_SEAL_GROW", 0)
        | getattr(fcntl, "F_SEAL_SHRINK", 0)
        | getattr(fcntl, "F_SEAL_SEAL", 0)
    )
    try:
        return required != 0 and (fcntl.fcntl(fd, fcntl.F_GET_SEALS) & required) == required
    except OSError:
        return False


def _safe_relpath(value: str) -> str:
    if not value or value.startswith("/") or "\x00" in value:
        raise _reject("invalid sandbox bundle path")
    parts = value.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise _reject("invalid sandbox bundle path")
    return value


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError(errno.EIO, "short write")
        view = view[written:]


def _read_exact(fd: int, offset: int, size: int) -> bytes:
    chunks: list[bytes] = []
    left = size
    cursor = offset
    while left:
        chunk = os.pread(fd, min(left, 1024 * 1024), cursor)
        if not chunk:
            raise _reject("short sandbox bundle")
        chunks.append(chunk)
        cursor += len(chunk)
        left -= len(chunk)
    return b"".join(chunks)


def tree_bundle(root_fd: int) -> tuple[dict[str, Any], int]:
    """Serialize one no-follow regular-file/directory inode domain to a sealed FD."""
    dirs: list[dict[str, Any]] = []
    files: list[dict[str, Any]] = []
    payload = bytearray()
    entry_count = 0

    def account(size: int = 0) -> None:
        nonlocal entry_count
        entry_count += 1
        if entry_count > MAX_TREE_ENTRIES:
            raise _reject("sandbox tree exceeds entry limit")
        if size > MAX_FILE_BYTES or len(payload) + size > MAX_TREE_BYTES:
            raise _reject("sandbox tree exceeds byte limit")

    def walk(dir_fd: int, prefix: str) -> None:
        for name in sorted(os.listdir(dir_fd)):
            if name in (".", "..") or "/" in name or "\x00" in name:
                raise _reject("invalid sandbox tree entry")
            rel = f"{prefix}/{name}" if prefix else name
            st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            mode = stat.S_IMODE(st.st_mode) & 0o777
            if stat.S_ISDIR(st.st_mode):
                account()
                dirs.append({"path": rel, "mode": mode})
                child = openat2(
                    dir_fd, name,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0),
                    resolve=RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_SYMLINKS,
                )
                try:
                    walk(child, rel)
                finally:
                    os.close(child)
            elif stat.S_ISREG(st.st_mode) and st.st_nlink == 1:
                fd = openat2(
                    dir_fd, name,
                    os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0),
                    resolve=RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_SYMLINKS,
                )
                try:
                    opened = os.fstat(fd)
                    if not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1:
                        raise _reject("mutable sandbox tree alias")
                    account(opened.st_size)
                    before = (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns)
                    data = _read_exact(fd, 0, opened.st_size)
                    after = os.fstat(fd)
                    if before != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
                        raise _reject("sandbox tree file mutated during snapshot")
                    offset = len(payload)
                    payload.extend(data)
                    files.append({
                        "path": rel, "mode": mode, "offset": offset, "size": len(data),
                        "sha256": hashlib.sha256(data).hexdigest(),
                    })
                finally:
                    os.close(fd)
            else:
                raise _reject(f"special/hard-linked sandbox object rejected: {rel}")

    walk(root_fd, "")
    manifest = {
        "version": 1,
        "dirs": dirs,
        "files": files,
        "entry_count": entry_count,
        "payload_sha256": hashlib.sha256(payload).hexdigest(),
    }
    return manifest, seal_memfd("arch-gpt-sandbox-tree", bytes(payload))


def materialize_tree_bundle(manifest: Mapping[str, Any], bundle_fd: int, root_fd: int) -> None:
    if manifest.get("version") != 1 or not is_fully_sealed(bundle_fd):
        raise _reject("unsealed/invalid sandbox bundle")
    dirs = manifest.get("dirs")
    files = manifest.get("files")
    if not isinstance(dirs, list) or not isinstance(files, list):
        raise _reject("invalid sandbox bundle manifest")
    if len(dirs) + len(files) > MAX_TREE_ENTRIES or manifest.get("entry_count") != len(dirs) + len(files):
        raise _reject("sandbox bundle entry count mismatch")
    payload_size = os.fstat(bundle_fd).st_size
    if payload_size > MAX_TREE_BYTES:
        raise _reject("sandbox bundle exceeds byte limit")
    hasher = hashlib.sha256()
    cursor = 0
    while cursor < payload_size:
        chunk = os.pread(bundle_fd, min(1024 * 1024, payload_size - cursor), cursor)
        if not chunk:
            raise _reject("short sandbox bundle payload")
        hasher.update(chunk)
        cursor += len(chunk)
    if hasher.hexdigest() != manifest.get("payload_sha256"):
        raise _reject("sandbox bundle payload digest mismatch")

    seen: set[str] = set()
    for raw in sorted(dirs, key=lambda e: str(e.get("path", "")).count("/")):
        if not isinstance(raw, dict):
            raise _reject("invalid directory entry")
        rel = _safe_relpath(str(raw.get("path", "")))
        if rel in seen:
            raise _reject("duplicate sandbox bundle path")
        seen.add(rel)
        mode = int(raw.get("mode", 0)) & 0o777
        parent, _, leaf = rel.rpartition("/")
        parent_fd = os.dup(root_fd) if not parent else openat2(
            root_fd, parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC,
            resolve=RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_SYMLINKS,
        )
        try:
            os.mkdir(leaf, mode=0o700, dir_fd=parent_fd)
        finally:
            os.close(parent_fd)

    extents: list[tuple[int, int]] = []
    for raw in files:
        if not isinstance(raw, dict):
            raise _reject("invalid file entry")
        offset, size = int(raw.get("offset", -1)), int(raw.get("size", -1))
        if offset < 0 or size < 0 or size > MAX_FILE_BYTES or offset + size > payload_size:
            raise _reject("invalid sandbox bundle extent")
        extents.append((offset, size))
    cursor = 0
    for offset, size in sorted(extents):
        if offset != cursor:
            raise _reject("non-canonical sandbox bundle extents")
        cursor += size
    if cursor != payload_size:
        raise _reject("sandbox bundle payload not fully described")

    for raw in files:
        rel = _safe_relpath(str(raw.get("path", "")))
        if rel in seen:
            raise _reject("duplicate sandbox bundle path")
        seen.add(rel)
        offset, size = int(raw.get("offset", -1)), int(raw.get("size", -1))
        mode = int(raw.get("mode", 0)) & 0o777
        data = _read_exact(bundle_fd, offset, size)
        if hashlib.sha256(data).hexdigest() != raw.get("sha256"):
            raise _reject("sandbox bundle file digest mismatch")
        parent, _, leaf = rel.rpartition("/")
        parent_fd = os.dup(root_fd) if not parent else openat2(
            root_fd, parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC,
            resolve=RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_SYMLINKS,
        )
        try:
            fd = os.open(
                leaf,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0),
                mode, dir_fd=parent_fd,
            )
            try:
                _write_all(fd, data)
                os.fchmod(fd, mode)
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            os.close(parent_fd)
    for raw in sorted(dirs, key=lambda e: str(e.get("path", "")).count("/"), reverse=True):
        os.chmod(_safe_relpath(str(raw.get("path", ""))), int(raw.get("mode", 0)) & 0o777, dir_fd=root_fd)
    os.fsync(root_fd)


__all__ = ["MAX_TREE_BYTES", "MAX_TREE_ENTRIES", "is_fully_sealed", "materialize_tree_bundle", "seal_memfd", "tree_bundle"]
