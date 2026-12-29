"""Legacy pipx service controls for CLImax.

Every mutation in this module is an explicit local operator action. No command
changes Nginx, DNS, TLS, firewall, ChatGPT, Descope, Auth0, or OpenClaw.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import secrets
import shutil
import stat
import subprocess
import tarfile
from contextlib import contextmanager, suppress
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import BinaryIO, Callable, Iterator

import click

from arch_gpt._direct_unit_compat import render_user_unit
from arch_gpt.direct import DirectProfile, DirectProfileError
from arch_gpt.mcp import ReadOnlyToolCatalog
from arch_gpt.runtime_root import RuntimeRootError, resolve_runtime_root
from arch_gpt.security import SecurityProfile

APP = "arch-gpt"
UNIT_NAME = "arch-gpt-direct.service"
LIFECYCLE_LOCK_NAME = ".lifecycle.lock"
MAX_BACKUP_FILES = 10_000
MAX_BACKUP_MEMBERS = 20_003
MAX_BACKUP_BYTES = 256 * 1024 * 1024
MAX_BACKUP_ARCHIVE_BYTES = 512 * 1024 * 1024
MAX_BACKUP_NAME_BYTES = 4_096
MAX_BACKUP_METADATA_BYTES = 16_384
TEMPORARY_CREATE_ATTEMPTS = 32
MAX_BACKUP_RAW_HEADERS = MAX_BACKUP_MEMBERS * 3 + 8
MAX_BACKUP_RAW_METADATA_BYTES = 64 * 1024 * 1024
MAX_BACKUP_EXTENSION_CHAIN = 2
MAX_BACKUP_DECOMPRESSED_TAR_BYTES = (
    MAX_BACKUP_BYTES
    + MAX_BACKUP_RAW_METADATA_BYTES
    + MAX_BACKUP_RAW_HEADERS * tarfile.BLOCKSIZE
    + tarfile.RECORDSIZE
)

_EXTENDED_HEADER_TYPES = frozenset(
    {
        tarfile.XHDTYPE,
        tarfile.XGLTYPE,
        tarfile.SOLARIS_XHDTYPE,
        tarfile.GNUTYPE_LONGNAME,
        tarfile.GNUTYPE_LONGLINK,
    }
)


@dataclass(frozen=True)
class UnitState:
    load_state: str
    active_state: str
    sub_state: str
    unit_file_state: str


SAFE_INSTALLED_STATE = UnitState("loaded", "inactive", "dead", "disabled")
SAFE_ABSENT_STATE = UnitState("not-found", "inactive", "dead", "")


_GNU_SPARSE_ERROR = "GNU sparse PAX metadata is forbidden"


class _BoundedTarInfo(tarfile.TarInfo):
    """Bound raw headers and reject GNU sparse metadata before its parser runs."""

    @classmethod
    def fromtarfile(cls, archive: tarfile.TarFile) -> tarfile.TarInfo:
        # TarFile.next otherwise treats a bad header after a valid prefix as EOF.
        try:
            return super().fromtarfile(archive)
        except tarfile.EOFHeaderError:
            raise
        except tarfile.HeaderError as exc:
            raise tarfile.ReadError(str(exc)) from exc

    def _proc_gnusparse_00(self, next_member: tarfile.TarInfo, raw_headers: object) -> None:
        del next_member, raw_headers
        raise tarfile.InvalidHeaderError(_GNU_SPARSE_ERROR)

    def _proc_gnusparse_01(self, next_member: tarfile.TarInfo, pax_headers: object) -> None:
        del next_member, pax_headers
        raise tarfile.InvalidHeaderError(_GNU_SPARSE_ERROR)

    def _proc_gnusparse_10(
        self,
        next_member: tarfile.TarInfo,
        pax_headers: object,
        archive: tarfile.TarFile,
    ) -> None:
        del next_member, pax_headers, archive
        raise tarfile.InvalidHeaderError(_GNU_SPARSE_ERROR)

    def _proc_pax(self, archive: tarfile.TarFile) -> tarfile.TarInfo:
        """Parse bounded PAX data while rejecting sparse keys before dispatch."""

        buffer = archive.fileobj.read(self._block(self.size))
        pax_headers = archive.pax_headers if self.type == tarfile.XGLTYPE else archive.pax_headers.copy()
        position = 0
        encoding: str | None = None
        raw_headers: list[tuple[int, bytes, bytes]] = []
        while len(buffer) > position and buffer[position] != 0x00:
            match = tarfile._header_length_prefix_re.match(buffer, position)
            if match is None:
                raise tarfile.InvalidHeaderError("invalid PAX header")
            try:
                length = int(match.group(1))
            except ValueError as exc:
                raise tarfile.InvalidHeaderError("invalid PAX header") from exc
            if length < 5 or position + length > len(buffer):
                raise tarfile.InvalidHeaderError("invalid PAX header")

            end = match.start(1) + length - 1
            raw_keyword, equals, raw_value = buffer[match.end(1) + 1 : end].partition(b"=")
            if not raw_keyword or equals != b"=" or buffer[end] != 0x0A:
                raise tarfile.InvalidHeaderError("invalid PAX header")
            if raw_keyword.startswith(b"GNU.sparse."):
                raise tarfile.InvalidHeaderError(_GNU_SPARSE_ERROR)
            raw_headers.append((length, raw_keyword, raw_value))
            if raw_keyword == b"hdrcharset" and encoding is None:
                encoding = archive.encoding if raw_value == b"BINARY" else "utf-8"
            position += length

        if encoding is None:
            encoding = "utf-8"
        for _, raw_keyword, raw_value in raw_headers:
            keyword = self._decode_pax_field(raw_keyword, "utf-8", "utf-8", archive.errors)
            if keyword in tarfile.PAX_NAME_FIELDS:
                value = self._decode_pax_field(raw_value, encoding, archive.encoding, archive.errors)
            else:
                value = self._decode_pax_field(raw_value, "utf-8", "utf-8", archive.errors)
            pax_headers[keyword] = value

        try:
            next_member = self.fromtarfile(archive)
        except tarfile.HeaderError as exc:
            raise tarfile.SubsequentHeaderError(str(exc)) from None

        if self.type in (tarfile.XHDTYPE, tarfile.SOLARIS_XHDTYPE):
            next_member._apply_pax_info(pax_headers, archive.encoding, archive.errors)
            next_member.offset = self.offset
            if "size" in pax_headers:
                offset = next_member.offset_data
                if next_member.isreg() or next_member.type not in tarfile.SUPPORTED_TYPES:
                    offset += next_member._block(next_member.size)
                archive.offset = offset
        return next_member

    def _proc_member(self, archive: tarfile.TarFile) -> tarfile.TarInfo:
        if self.size < 0:
            raise tarfile.InvalidHeaderError("negative tar member size is forbidden")

        if self.type in (tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.SOLARIS_XHDTYPE):
            if self.size > MAX_BACKUP_METADATA_BYTES:
                raise tarfile.InvalidHeaderError("pax metadata exceeds reviewed bound")
        elif self.type in (tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK):
            if self.size > MAX_BACKUP_NAME_BYTES:
                raise tarfile.InvalidHeaderError("GNU long-name metadata exceeds reviewed bound")
        elif self.type == tarfile.GNUTYPE_SPARSE:
            raise tarfile.InvalidHeaderError("sparse archive entries are forbidden")

        raw_headers = int(getattr(archive, "_arch_gpt_raw_headers", 0)) + 1
        if raw_headers > MAX_BACKUP_RAW_HEADERS:
            raise tarfile.InvalidHeaderError("raw tar header count exceeds reviewed bound")
        setattr(archive, "_arch_gpt_raw_headers", raw_headers)

        padded_size = ((self.size + tarfile.BLOCKSIZE - 1) // tarfile.BLOCKSIZE) * tarfile.BLOCKSIZE
        decompressed_bytes = int(getattr(archive, "_arch_gpt_decompressed_bytes", 0))
        decompressed_bytes += tarfile.BLOCKSIZE + padded_size
        if decompressed_bytes > MAX_BACKUP_DECOMPRESSED_TAR_BYTES:
            raise tarfile.InvalidHeaderError("decompressed tar stream exceeds reviewed bound")
        setattr(archive, "_arch_gpt_decompressed_bytes", decompressed_bytes)

        if self.type in _EXTENDED_HEADER_TYPES:
            metadata_bytes = int(getattr(archive, "_arch_gpt_raw_metadata_bytes", 0)) + self.size
            if metadata_bytes > MAX_BACKUP_RAW_METADATA_BYTES:
                raise tarfile.InvalidHeaderError("aggregate raw tar metadata exceeds reviewed bound")
            setattr(archive, "_arch_gpt_raw_metadata_bytes", metadata_bytes)

            chain = tuple(getattr(archive, "_arch_gpt_extension_chain", ()))
            if self.type in chain or len(chain) >= MAX_BACKUP_EXTENSION_CHAIN:
                raise tarfile.InvalidHeaderError("nested or repeated extended-header chain is forbidden")
            setattr(archive, "_arch_gpt_extension_chain", chain + (self.type,))
            try:
                return super()._proc_member(archive)
            finally:
                setattr(archive, "_arch_gpt_extension_chain", chain)

        setattr(archive, "_arch_gpt_extension_chain", ())
        return super()._proc_member(archive)


def _xdg(name: str, fallback: Path) -> Path:
    value = os.environ.get(name)
    path = Path(value).expanduser() if value else fallback
    if not path.is_absolute():
        raise click.ClickException(f"{name} must be absolute")
    return path


def paths() -> dict[str, Path]:
    home = Path.home()
    config_base = _xdg("XDG_CONFIG_HOME", home / ".config")
    runtime_value = os.environ.get("XDG_RUNTIME_DIR")
    if runtime_value:
        runtime_base = Path(runtime_value).expanduser()
        if not runtime_base.is_absolute():
            raise click.ClickException("XDG_RUNTIME_DIR must be absolute")
        runtime = runtime_base / APP
    else:
        runtime = home / ".local" / "state" / APP / "runtime"
    return {
        "config": config_base / APP,
        "data": _xdg("XDG_DATA_HOME", home / ".local" / "share") / APP,
        "state": _xdg("XDG_STATE_HOME", home / ".local" / "state") / APP,
        "cache": _xdg("XDG_CACHE_HOME", home / ".cache") / APP,
        "runtime": runtime,
        "user_unit": config_base / "systemd" / "user" / UNIT_NAME,
    }


def _emit(payload: object) -> None:
    click.echo(json.dumps(payload, sort_keys=True, separators=(",", ":")))


def _load(root: Path | None) -> tuple[Path, DirectProfile]:
    try:
        runtime_root = resolve_runtime_root(root)
        return runtime_root, DirectProfile.load(runtime_root)
    except (RuntimeRootError, DirectProfileError, OSError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc


def _regular_directory(path: Path, *, private: bool) -> None:
    path.mkdir(parents=True, exist_ok=True, mode=0o700 if private else 0o755)
    metadata = path.lstat()
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
        raise click.ClickException(f"directory must be a regular non-symlink: {path}")
    if private and metadata.st_mode & 0o077:
        raise click.ClickException(f"directory must not be group/world accessible: {path}")


def _fsync_directory(path: Path) -> None:
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise click.ClickException(f"unable to open directory for durable update: {path}") from exc
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISDIR(metadata.st_mode):
            raise click.ClickException(f"durable update parent is not a directory: {path}")
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _same_inode(path: Path, expected: os.stat_result) -> bool:
    try:
        observed = path.lstat()
    except FileNotFoundError:
        return False
    return (
        stat.S_ISREG(observed.st_mode)
        and observed.st_dev == expected.st_dev
        and observed.st_ino == expected.st_ino
    )


@contextmanager
def _exclusive_output(
    target: Path, *, check_published: Callable[[int], None] | None = None
) -> Iterator[BinaryIO]:
    """Create, fsync and publish a new regular file without following links."""

    required_flags = ("O_NOFOLLOW", "O_CLOEXEC")
    if any(not hasattr(os, name) for name in required_flags):
        raise click.ClickException("secure no-follow temporary-file support is unavailable")
    flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    for _ in range(TEMPORARY_CREATE_ATTEMPTS):
        temporary = target.with_name(f".{target.name}.tmp-{secrets.token_hex(16)}")
        try:
            descriptor = os.open(temporary, flags, 0o600)
            break
        except FileExistsError:
            continue
        except OSError as exc:
            raise click.ClickException(f"unable to create secure temporary file for {target}") from exc
    else:
        raise click.ClickException(f"unable to allocate an exclusive temporary file for {target}")

    # Keep the inode open through cleanup. A reused pathname is not our file.
    metadata = None
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or not _same_inode(temporary, metadata):
            raise click.ClickException("secure temporary file identity validation failed")
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "w+b", closefd=False) as handle:
            yield handle
            handle.flush()
            written = os.fstat(descriptor)
            os.fsync(descriptor)

        _fsync_directory(target.parent)
        if not _same_inode(temporary, metadata) or os.fstat(descriptor).st_ctime_ns != written.st_ctime_ns:
            raise click.ClickException("temporary file changed before publication")
        try:
            os.link(temporary, target, follow_symlinks=False)
        except FileExistsError as exc:
            raise click.ClickException(f"refusing to replace existing output: {target}") from exc
        except OSError as exc:
            raise click.ClickException(f"unable to publish output atomically: {target}") from exc
        try:
            _fsync_directory(target.parent)
            if not _same_inode(target, metadata) or not _same_inode(temporary, metadata):
                raise click.ClickException("file identity changed during publication")
            temporary.unlink()
            _fsync_directory(target.parent)
            if check_published is not None:
                check_published(descriptor)
                if not _same_inode(target, metadata):
                    raise click.ClickException("file identity changed during publication")
        except Exception:
            if _same_inode(target, metadata):
                target.unlink(missing_ok=True)
                try:
                    _fsync_directory(target.parent)
                except Exception:
                    pass
            raise
    finally:
        try:
            if metadata is not None and _same_inode(temporary, metadata):
                temporary.unlink(missing_ok=True)
        finally:
            os.close(descriptor)


@contextmanager
def _lifecycle_lock(resolved: dict[str, Path]) -> Iterator[None]:
    _regular_directory(resolved["config"], private=True)
    lock_path = resolved["config"] / LIFECYCLE_LOCK_NAME
    flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        descriptor = os.open(lock_path, flags, 0o600)
    except OSError as exc:
        raise click.ClickException(f"unable to open lifecycle lock: {lock_path}") from exc
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or not _same_inode(lock_path, metadata):
            raise click.ClickException("lifecycle lock must be a stable regular file")
        os.fchmod(descriptor, 0o600)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise click.ClickException("another CLImax operation holds the lock. Wait for it to finish.") from exc
        _fsync_directory(lock_path.parent)
        yield
    finally:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
        finally:
            os.close(descriptor)


def _systemctl(*arguments: str) -> subprocess.CompletedProcess[str]:
    executable = shutil.which("systemctl")
    if executable is None:
        raise click.ClickException("systemctl is unavailable")
    try:
        return subprocess.run(
            [executable, "--user", *arguments],
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
    except subprocess.TimeoutExpired as exc:
        raise click.ClickException("systemctl command timed out") from exc


def _query_unit_state() -> UnitState:
    return _query_named_unit_state(UNIT_NAME)


def _query_named_unit_state(unit: str) -> UnitState:
    properties = ("LoadState", "ActiveState", "SubState", "UnitFileState")
    completed = _systemctl(
        "show",
        unit,
        "--no-pager",
        *(f"--property={property_name}" for property_name in properties),
    )
    if completed.returncode != 0:
        detail = completed.stderr.strip() or completed.stdout.strip() or "unknown error"
        raise click.ClickException(f"systemd unit-state query failed for {unit}: {detail}")
    values: dict[str, str] = {}
    for line in completed.stdout.splitlines():
        if "=" not in line:
            raise click.ClickException(f"systemd returned malformed unit-state output for {unit}")
        key, value = line.split("=", 1)
        if key not in properties or key in values:
            raise click.ClickException(f"systemd returned unexpected unit-state output for {unit}")
        values[key] = value
    if set(values) != set(properties):
        raise click.ClickException(f"systemd unit-state output was incomplete for {unit}")
    return UnitState(
        load_state=values["LoadState"],
        active_state=values["ActiveState"],
        sub_state=values["SubState"],
        unit_file_state=values["UnitFileState"],
    )


def _require_unit_state(state: UnitState, allowed: set[UnitState], operation: str) -> None:
    if state not in allowed:
        rendered = json.dumps(asdict(state), sort_keys=True, separators=(",", ":"))
        raise click.ClickException(f"{operation} requires an exact safe systemd state; observed {rendered}")


def _daemon_reload() -> None:
    completed = _systemctl("daemon-reload")
    if completed.returncode != 0:
        raise click.ClickException(f"systemd user daemon-reload failed: {completed.stderr.strip()}")


def _safe_unlink_regular(path: Path) -> None:
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISREG(metadata.st_mode):
        raise click.ClickException(f"refusing to remove unsafe path: {path}")
    path.unlink()
    _fsync_directory(path.parent)


@click.group()
def main() -> None:
    """Manage the CLImax read-only service."""


@main.command("paths")
def show_paths() -> None:
    _emit({key: str(value) for key, value in paths().items()})


@main.group("config")
def config_group() -> None:
    """Validate immutable package configuration."""


@config_group.command("validate")
@click.option("--root", type=click.Path(path_type=Path, exists=True, file_okay=False))
def config_validate(root: Path | None) -> None:
    runtime_root, profile = _load(root)
    ReadOnlyToolCatalog(runtime_root)
    SecurityProfile.load(runtime_root)
    _emit(
        {
            "status": "pass",
            "runtime_root": str(runtime_root),
            "profile_id": profile.profile_id,
            "activation_state": profile.activation_state,
            "resource": profile.resource_uri,
        }
    )


@main.command("doctor")
@click.option("--root", type=click.Path(path_type=Path, exists=True, file_okay=False))
@click.option("--runtime", "runtime_check", is_flag=True)
def doctor(root: Path | None, runtime_check: bool) -> None:
    runtime_root, profile = _load(root)
    ReadOnlyToolCatalog(runtime_root)
    security = SecurityProfile.load(runtime_root)
    resolved = paths()
    checks: dict[str, object] = {
        "runtime_assets": "pass",
        "profile": "pass",
        "inactive": profile.activation_state == "inactive_operator_install_required",
        "single_worker": profile.runtime_workers == security.maximum_runtime_workers == 1,
        "loopback": profile.backend_bind == "127.0.0.1",
        "secondary_reserved_range_untouched": not 8778 <= profile.service_port <= 8878,
        "systemctl_available": shutil.which("systemctl") is not None,
        "unit_installed": resolved["user_unit"].is_file() and not resolved["user_unit"].is_symlink(),
        "environment_file": (resolved["config"] / "direct.env").is_file(),
    }
    if runtime_check:
        try:
            profile.resolve_environment()
        except Exception as exc:
            raise click.ClickException(f"runtime environment failed validation: {exc}") from exc
        checks["runtime_environment"] = "pass"
    informational = {"unit_installed", "environment_file"}
    required = [value for key, value in checks.items() if key not in informational]
    _emit({"status": "pass" if all(value in {True, "pass"} for value in required) else "fail", "checks": checks})


@main.group("service")
def service_group() -> None:
    """Manage the dedicated user service."""


@service_group.command("install")
@click.option("--user", "user_mode", is_flag=True, required=True)
@click.option("--root", type=click.Path(path_type=Path, exists=True, file_okay=False))
def service_install(user_mode: bool, root: Path | None) -> None:
    del user_mode
    _, profile = _load(root)
    resolved = paths()
    with _lifecycle_lock(resolved):
        target = resolved["user_unit"]
        if target.exists() or target.is_symlink():
            raise click.ClickException("service unit already exists; uninstall it explicitly first")
        _require_unit_state(_query_unit_state(), {SAFE_ABSENT_STATE}, "service install")
        for key in ("state", "runtime"):
            _regular_directory(resolved[key], private=True)
        _regular_directory(target.parent, private=False)
        published = False
        try:
            with _exclusive_output(target) as handle:
                handle.write(render_user_unit(profile, resolved).encode("utf-8"))
            published = True
            _daemon_reload()
            state = _query_unit_state()
            _require_unit_state(state, {SAFE_INSTALLED_STATE}, "service install")
        except Exception:
            if published:
                try:
                    _safe_unlink_regular(target)
                finally:
                    try:
                        _daemon_reload()
                    except Exception:
                        pass
            raise
    _emit(
        {
            "status": "installed_inactive",
            "unit": str(target),
            "systemd": asdict(state),
            "started": False,
            "profile_id": profile.profile_id,
        }
    )


@service_group.command("status")
def service_status() -> None:
    target = paths()["user_unit"]
    state = _query_unit_state()
    _emit(
        {
            "installed": target.is_file() and not target.is_symlink(),
            "unit": str(target),
            "systemd": asdict(state),
        }
    )


@service_group.command("stop")
def service_stop() -> None:
    resolved = paths()
    with _lifecycle_lock(resolved):
        completed = _systemctl("stop", UNIT_NAME)
        if completed.returncode != 0:
            raise click.ClickException(f"service stop failed: {completed.stderr.strip()}")
        state = _query_unit_state()
        _require_unit_state(state, {SAFE_INSTALLED_STATE}, "service stop")
    _emit({"status": "stopped", "unit": UNIT_NAME, "systemd": asdict(state)})


@service_group.command("uninstall")
@click.option("--user", "user_mode", is_flag=True, required=True)
def service_uninstall(user_mode: bool) -> None:
    del user_mode
    resolved = paths()
    target = resolved["user_unit"]
    with _lifecycle_lock(resolved):
        exists = target.exists() or target.is_symlink()
        state = _query_unit_state()
        _require_unit_state(
            state,
            {SAFE_INSTALLED_STATE} if exists else {SAFE_ABSENT_STATE},
            "service uninstall",
        )
        if exists:
            _safe_unlink_regular(target)
            _daemon_reload()
            state = _query_unit_state()
            _require_unit_state(state, {SAFE_ABSENT_STATE}, "service uninstall")
    _emit({"status": "uninstalled", "unit": str(target), "systemd": asdict(state)})


@main.group("backup")
def backup_group() -> None:
    """Create and verify bounded local backups."""


@backup_group.command("create")
@click.option("--output", type=click.Path(path_type=Path), required=True)
def backup_create(output: Path) -> None:
    """Create an archive whose accepted hardlinked paths remain regular members."""

    if not output.is_absolute():
        raise click.ClickException("backup output must be absolute")
    resolved = paths()
    with _lifecycle_lock(resolved):
        if output.exists() or output.is_symlink():
            raise click.ClickException("backup output already exists")
        _regular_directory(output.parent, private=True)
        total_files = total_bytes = total_members = 0

        def check_published(descriptor: int) -> None:
            # Linking changes ctime. Match the bytes of the held inode to the checked report.
            before = os.fstat(descriptor)
            if before.st_size != archive_size:
                raise click.ClickException("backup changed during publication")
            with os.fdopen(descriptor, "rb", closefd=False) as linked:
                linked.seek(0)
                actual = hashlib.file_digest(linked, "sha256").hexdigest()
            if actual != report["sha256"] or os.fstat(descriptor).st_ctime_ns != before.st_ctime_ns:
                raise click.ClickException("backup changed during publication")

        with _exclusive_output(output, check_published=check_published) as handle:
            staging = os.fstat(handle.fileno())
            lock = resolved["config"] / LIFECYCLE_LOCK_NAME
            with tarfile.open(
                fileobj=handle,
                mode="w:gz",
                format=tarfile.PAX_FORMAT,
                dereference=True,
            ) as archive:
                for label in ("config", "data", "state"):
                    root = resolved[label]
                    for path, is_file in _backup_entries(root, lock, staging):
                        arcname = (Path(label) / path.relative_to(root)).as_posix()
                        total_members += 1
                        if total_members > MAX_BACKUP_MEMBERS:
                            raise click.ClickException("backup exceeds member-count bound")
                        if is_file:
                            with _open_regular_readonly(path) as source:
                                info = archive.gettarinfo(fileobj=source, arcname=arcname)
                                if info is None or info.type not in {tarfile.REGTYPE, tarfile.AREGTYPE} or info.linkname:
                                    raise click.ClickException("cannot archive file as an independent member")
                                total_files += 1
                                total_bytes += info.size
                                if total_files > MAX_BACKUP_FILES or total_bytes > MAX_BACKUP_BYTES:
                                    raise click.ClickException("backup exceeds file or byte bounds")
                                info.uid = info.gid = 0
                                info.uname = info.gname = ""
                                archive.addfile(info, source)
                        else:
                            info = archive.gettarinfo(str(path), arcname=arcname)
                            if info is None or info.type != tarfile.DIRTYPE or info.linkname:
                                raise click.ClickException("backup directory did not serialize safely")
                            info.uid = info.gid = 0
                            info.uname = info.gname = ""
                            archive.addfile(info)
            # Apply the same reader and resource limits before the name becomes visible.
            archive_size = handle.tell()
            handle.seek(0)
            report = _backup_report(handle)
            if (report["members"], report["files"], report["bytes"]) != (total_members, total_files, total_bytes):
                raise click.ClickException("backup contents changed before publication")
    _emit({"status": "created", "archive": str(output), **report})


@backup_group.command("verify")
@click.option("--archive", "archive_path", type=click.Path(path_type=Path, exists=True, dir_okay=False), required=True)
def backup_verify(archive_path: Path) -> None:
    try:
        with _open_regular_readonly(archive_path, maximum_size=MAX_BACKUP_ARCHIVE_BYTES) as handle:
            report = _backup_report(handle)
    except (RecursionError, MemoryError, OverflowError, ValueError) as exc:
        raise click.ClickException(
            "backup archive validation failed: resource-exhausting tar metadata or malformed tar metadata was rejected"
        ) from exc
    except OSError as exc:
        raise click.ClickException(f"backup archive validation failed: {exc}") from exc
    _emit({"status": "verified", "archive": str(archive_path), **report})


def _archive_read_errors() -> tuple[type[Exception], ...]:
    # tarfile can pass through codec errors while reading later members or the trailer.
    errors = [tarfile.TarError, OSError, EOFError]
    with suppress(ImportError):
        import zlib
        errors.append(zlib.error)
    with suppress(ImportError):
        from lzma import LZMAError
        errors.append(LZMAError)
    with suppress(ImportError):
        from compression.zstd import ZstdError
        errors.append(ZstdError)
    return tuple(errors)


def _backup_report(handle: BinaryIO) -> dict[str, int | str]:
    total_files = total_bytes = 0
    seen: set[str] = set()
    before = os.fstat(handle.fileno())
    if before.st_size > MAX_BACKUP_ARCHIVE_BYTES:
        raise click.ClickException("file exceeds the reviewed input-size bound")
    digest = hashlib.file_digest(handle, "sha256").hexdigest()
    handle.seek(0)
    try:
        with tarfile.open(fileobj=handle, mode="r:*", tarinfo=_BoundedTarInfo, stream=True) as archive:
            for member in archive:
                if len(seen) >= MAX_BACKUP_MEMBERS:
                    raise click.ClickException("backup exceeds member-count bound")
                _validate_archive_member(member, seen)
                if member.type in {tarfile.REGTYPE, tarfile.AREGTYPE}:
                    total_files += 1
                    total_bytes += member.size
                if total_files > MAX_BACKUP_FILES or total_bytes > MAX_BACKUP_BYTES:
                    raise click.ClickException("backup exceeds file or declared-byte bounds")
            # The tar iterator consumes the first end block. Read through the
            # second and the zero padding so the decoder checks its trailer.
            padding = 0
            while chunk := archive.fileobj.read(64 * 1024):
                if archive.fileobj.tell() > MAX_BACKUP_DECOMPRESSED_TAR_BYTES or chunk.strip(b"\0"):
                    raise tarfile.ReadError("invalid or oversized tar padding")
                padding += len(chunk)
            if padding < tarfile.BLOCKSIZE or padding % tarfile.BLOCKSIZE:
                raise tarfile.ReadError("incomplete tar end blocks")
    except _archive_read_errors() as exc:
        raise click.ClickException(f"backup archive validation failed: {exc}") from exc
    if os.fstat(handle.fileno()).st_ctime_ns != before.st_ctime_ns:
        raise click.ClickException("backup changed while being checked")
    return {"sha256": digest, "members": len(seen), "files": total_files, "bytes": total_bytes}


@main.group("data")
def data_group() -> None:
    """Manage mutable application data."""


@data_group.command("purge")
@click.option("--confirm", type=click.Choice(["DELETE-CLImax-DATA"]), required=True)
def data_purge(confirm: str) -> None:
    del confirm
    resolved = paths()
    with _lifecycle_lock(resolved):
        state = _query_unit_state()
        _require_unit_state(state, {SAFE_INSTALLED_STATE, SAFE_ABSENT_STATE}, "data purge")
        removed: list[str] = []
        for key in ("data", "state", "cache", "runtime"):
            path = resolved[key]
            if path.name not in {APP, "runtime"} or path.is_symlink():
                raise click.ClickException(f"refusing to purge unsafe path: {path}")
            if path.exists():
                if not path.is_dir():
                    raise click.ClickException(f"refusing to purge non-directory: {path}")
                shutil.rmtree(path)
                removed.append(str(path))
    _emit(
        {
            "status": "purged",
            "removed": removed,
            "config_preserved": str(resolved["config"]),
            "systemd": asdict(state),
        }
    )


def _backup_entries(root: Path, lock: Path, staging: os.stat_result) -> list[tuple[Path, bool]]:
    """Include the root and every readable entry, excluding our lock and output inode."""
    try:
        try:
            root_mode = root.lstat().st_mode
        except FileNotFoundError:
            return []
        if not stat.S_ISDIR(root_mode):
            raise click.ClickException(f"backup root must be a regular non-symlink directory: {root}")

        entries = [(root, False)]
        pending = [root]
        while pending:
            # rglob silently skips inaccessible subtrees, producing incomplete backups.
            with os.scandir(pending.pop()) as children:
                for child in children:
                    path = Path(child.path)
                    if path == lock:
                        continue
                    item = child.stat(follow_symlinks=False)
                    if (item.st_dev, item.st_ino) == (staging.st_dev, staging.st_ino):
                        continue
                    if stat.S_ISDIR(item.st_mode):
                        pending.append(path)
                    elif not stat.S_ISREG(item.st_mode):
                        raise click.ClickException(f"backup contains a forbidden entry: {path}")
                    entries.append((path, stat.S_ISREG(item.st_mode)))
                    if len(entries) > MAX_BACKUP_MEMBERS:
                        raise click.ClickException("backup exceeds member-count bound")
    except OSError as exc:
        raise click.ClickException(f"Cannot read backup input {exc.filename or root}. {exc.strerror}") from exc
    entries.sort(key=lambda entry: entry[0].as_posix())
    return entries


@contextmanager
def _open_regular_readonly(path: Path, *, maximum_size: int | None = None) -> Iterator[BinaryIO]:
    try:
        expected = path.lstat()
    except OSError as exc:
        raise click.ClickException(f"unable to inspect regular file: {path}") from exc
    if stat.S_ISLNK(expected.st_mode) or not stat.S_ISREG(expected.st_mode):
        raise click.ClickException(f"file must be a regular non-symlink: {path}")
    if maximum_size is not None and expected.st_size > maximum_size:
        raise click.ClickException("file exceeds the reviewed input-size bound")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise click.ClickException(f"unable to open regular file securely: {path}") from exc
    observed = os.fstat(descriptor)
    if (
        not stat.S_ISREG(observed.st_mode)
        or observed.st_dev != expected.st_dev
        or observed.st_ino != expected.st_ino
        or (maximum_size is not None and observed.st_size > maximum_size)
    ):
        os.close(descriptor)
        raise click.ClickException(f"regular-file identity changed while opening: {path}")
    handle = os.fdopen(descriptor, "rb", closefd=True)
    try:
        yield handle
    finally:
        handle.close()


def _validate_archive_member(member: tarfile.TarInfo, seen: set[str]) -> None:
    try:
        name_bytes = member.name.encode("utf-8", "strict")
        link_bytes = member.linkname.encode("utf-8", "strict")
        metadata_bytes = sum(
            len(str(key).encode("utf-8", "strict"))
            + len(str(value).encode("utf-8", "strict"))
            + 2
            for key, value in member.pax_headers.items()
        )
    except UnicodeError as exc:
        raise click.ClickException(
            "backup contains non-UTF-8 metadata. Use UTF-8 file and directory names, then create the backup again."
        ) from exc
    if (
        len(name_bytes) > MAX_BACKUP_NAME_BYTES
        or len(link_bytes) > MAX_BACKUP_NAME_BYTES
        or metadata_bytes > MAX_BACKUP_METADATA_BYTES
    ):
        raise click.ClickException("backup member metadata exceeds reviewed bounds")
    path = Path(member.name)
    if (
        member.name in seen
        or path.is_absolute()
        or ".." in path.parts
        or not path.parts
        or path.parts[0] not in {"config", "data", "state"}
    ):
        raise click.ClickException("backup contains an unsafe or duplicate path")
    seen.add(member.name)
    if member.sparse is not None or member.type not in {tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE}:
        raise click.ClickException("backup contains a forbidden entry type")
    if member.type == tarfile.DIRTYPE:
        if member.size != 0 or member.linkname:
            raise click.ClickException("backup directory metadata is invalid")
    else:
        if member.size < 0 or member.linkname:
            raise click.ClickException("backup regular-file metadata is invalid")


if __name__ == "__main__":
    raise SystemExit("arch_gpt._lifecycle_impl is private and not executable")
