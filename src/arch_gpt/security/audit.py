"""Redacted, bounded, hash-chained security audit records."""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import stat
import struct
from collections import deque
from collections.abc import Callable, Iterable, Mapping
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from threading import Lock
from typing import Any

ZERO_HASH = "0" * 64
_CATEGORIES = frozenset({"authentication", "authorization", "rate_limit", "mcp_request", "metadata"})
_OUTCOMES = frozenset({"allowed", "denied", "error", "completed"})


class AuditError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class AuditEvent:
    event_id: str
    occurred_at: str
    category: str
    outcome: str
    principal_id: str | None
    http_method: str
    path: str
    status_code: int
    mcp_method: str | None = None
    correlation_id: str | None = None
    error_code: str | None = None
    request_bytes: int = 0
    response_bytes: int = 0
    latency_ms: int = 0

    def validate(self) -> None:
        if not self.event_id or len(self.event_id) > 128:
            raise AuditError("invalid event_id")
        _parse_timestamp(self.occurred_at)
        if self.category not in _CATEGORIES or self.outcome not in _OUTCOMES:
            raise AuditError("invalid audit category or outcome")
        if self.principal_id is not None and not self.principal_id.startswith("principal:"):
            raise AuditError("principal_id must be a redacted stable identifier")
        if self.http_method not in {"GET", "POST", "DELETE", "OPTIONS"}:
            raise AuditError("unsupported HTTP method")
        if not self.path.startswith("/") or len(self.path) > 256:
            raise AuditError("invalid audit path")
        if not 100 <= self.status_code <= 599:
            raise AuditError("invalid status code")
        for value in (self.request_bytes, self.response_bytes, self.latency_ms):
            if not 0 <= value <= 2_147_483_647:
                raise AuditError("invalid numeric audit field")
        for value in (self.mcp_method, self.correlation_id, self.error_code):
            if value is not None and (not value or len(value) > 128):
                raise AuditError("invalid optional audit field")

    def payload(self) -> dict[str, Any]:
        self.validate()
        return asdict(self)


@dataclass(frozen=True, slots=True)
class AuditRecord:
    sequence: int
    previous_hash: str
    record_hash: str
    event: Mapping[str, Any]

    def payload(self) -> dict[str, Any]:
        return {
            "sequence": self.sequence,
            "previous_hash": self.previous_hash,
            "record_hash": self.record_hash,
            "event": dict(self.event),
        }


class HashChainAuditLog:
    """Append-only record builder with an optional server-owned durable appender.

    Historical records are streamed and verified on restart; they are not loaded
    into memory. ``records`` is a bounded window of this writer's recent records.
    """

    def __init__(
        self,
        *,
        maximum_event_bytes: int = 8_192,
        append_record: Callable[[bytes], None] | None = None,
        initial_sequence: int = 0,
        initial_hash: str = ZERO_HASH,
        initial_records: Iterable[AuditRecord] = (),
    ) -> None:
        if not 1_024 <= maximum_event_bytes <= 65_536:
            raise ValueError("maximum_event_bytes must be between 1024 and 65536")
        if not isinstance(initial_sequence, int) or initial_sequence < 0:
            raise ValueError("initial_sequence must be a non-negative integer")
        if not _is_hash(initial_hash):
            raise ValueError("initial_hash must be a lowercase SHA-256 digest")
        records = tuple(initial_records)
        if records:
            if initial_sequence or initial_hash != ZERO_HASH or not self.verify(records):
                raise AuditError("initial audit chain is invalid")
            initial_sequence = records[-1].sequence
            initial_hash = records[-1].record_hash
        elif initial_sequence == 0 and initial_hash != ZERO_HASH:
            raise ValueError("empty audit chain must use the zero hash")
        elif initial_sequence > 0 and initial_hash == ZERO_HASH:
            raise ValueError("non-empty audit chain must have a non-zero head hash")
        self.maximum_event_bytes = maximum_event_bytes
        self._append_record = append_record
        self._records: deque[AuditRecord] = deque(maxlen=256)
        self._fenced = False
        self._sequence = initial_sequence
        self._head_hash = initial_hash
        self._lock = Lock()

    @classmethod
    def from_jsonl(cls, path: Path, *, maximum_event_bytes: int = 8_192,
                   on_failed_intent: Callable[[str], None] | None = None) -> "HashChainAuditLog":
        appender = JsonlAuditAppender(path)
        try:
            sequence, head_hash = appender.scan_head(maximum_record_bytes=maximum_event_bytes + 2_048)
            return cls(
                maximum_event_bytes=maximum_event_bytes,
                append_record=appender,
                initial_sequence=sequence,
                initial_hash=head_hash,
            )
        except Exception:
            try:
                # The protected lease is synced before the JSONL append. A torn
                # segment cannot authorize any action or replace the committed
                # head. Its independently valid intent can still withdraw access.
                if on_failed_intent is not None:
                    pending = appender.lease_intent()
                    if pending is not None:
                        on_failed_intent(pending)
            finally:
                appender.close()
            raise

    @property
    def records(self) -> tuple[AuditRecord, ...]:
        with self._lock:
            return tuple(self._records)

    @property
    def sequence(self) -> int:
        with self._lock:
            return self._sequence

    @property
    def head_hash(self) -> str:
        with self._lock:
            return self._head_hash

    def verification_intent(self, expected: str | None, pending: str | None) -> None:
        """Serialize association checks with the same writer that records denial."""
        with self._lock:
            if self._fenced or not isinstance(self._append_record, JsonlAuditAppender):
                raise AuditError("verification requires the leased audit writer")
            self._append_record.verification_intent(expected, pending)

    @property
    def interrupted_verification(self) -> str | None:
        with self._lock:
            if not isinstance(self._append_record, JsonlAuditAppender):
                raise AuditError("verification requires the leased audit writer")
            return self._append_record.interrupted_verification

    def append(self, event: AuditEvent) -> AuditRecord:
        event_payload = event.payload()
        encoded_event = _canonical_json(event_payload)
        if len(encoded_event) > self.maximum_event_bytes:
            raise AuditError("audit event exceeds maximum_event_bytes")
        with self._lock:
            if self._fenced:
                raise AuditError("audit writer requires reconciliation")
            sequence = self._sequence + 1
            previous_hash = self._head_hash
            digest_input = previous_hash.encode("ascii") + b"\n" + encoded_event
            record_hash = hashlib.sha256(digest_input).hexdigest()
            record = AuditRecord(sequence, previous_hash, record_hash, event_payload)
            encoded_record = _canonical_json(record.payload()) + b"\n"
            if self._append_record is not None:
                # A short write, failed sync or interrupted return can all leave
                # bytes on disk. Never reuse this sequence on the same writer.
                self._fenced = True
                self._append_record(encoded_record)
            self._sequence = sequence
            self._head_hash = record_hash
            self._records.append(record)
            self._fenced = False
            return record

    def close(self) -> None:
        with self._lock:
            self._fenced = True
            closer = getattr(self._append_record, "close", None)
            if callable(closer):
                closer()

    @staticmethod
    def verify(records: Iterable[AuditRecord]) -> bool:
        previous = ZERO_HASH
        expected_sequence = 1
        for record in records:
            if record.sequence != expected_sequence or record.previous_hash != previous:
                return False
            encoded = _canonical_json(dict(record.event))
            expected_hash = hashlib.sha256(previous.encode("ascii") + b"\n" + encoded).hexdigest()
            if record.record_hash != expected_hash:
                return False
            previous = record.record_hash
            expected_sequence += 1
        return True


class JsonlAuditAppender:
    """Append to one fixed file while holding one lifetime writer lease."""

    # The existing writer lease outlives the process. Commit the exact next
    # head before writing its bytes. A short or missing append cannot turn
    # the previous valid prefix into a new starting point on reopen.
    _HEAD = struct.Struct(">4sQQ32s67s")

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lease_descriptor: int | None = None
        if not path.is_absolute():
            raise ValueError("audit path must be absolute")
        _require_real_parent(path.parent)
        if path.exists() and (path.is_symlink() or not path.is_file()):
            raise ValueError("audit path must be a non-symlink regular file")
        if path.exists() and (path.stat().st_mode & 0o077):
            raise ValueError("existing audit file must not grant group or other permissions")
        self._lock = Lock()
        self._lease_descriptor, self._fresh_lease = self._acquire_writer_lease()
        self._identity = None
        self._fenced = False
        self._anchor = b""
        self._pending: str | None = None
        self.interrupted_verification: str | None = None
        self._sequence, self._head = 0, ZERO_HASH

    def _read_anchor(self) -> bytes:
        self._check_lease()
        raw = os.pread(self._lease_descriptor, self._HEAD.size + 33, 0)
        if raw and (len(raw) != self._HEAD.size + 32 or hashlib.sha256(raw[:-32]).digest() != raw[-32:]):
            raise AuditError("invalid audit lease commitment")
        return raw

    def _commit_head(self, inode: int, sequence: int, head: str, pending: str | None) -> None:
        if self._read_anchor() != self._anchor:
            raise AuditError("audit lease commitment changed")
        body = self._HEAD.pack(b"CA01", inode, sequence, bytes.fromhex(head), (pending or "").encode("ascii"))
        raw = body + hashlib.sha256(body).digest()
        if os.pwrite(self._lease_descriptor, raw, 0) != len(raw):
            raise AuditError("incomplete audit lease commitment")
        os.fdatasync(self._lease_descriptor)
        if not self._anchor:
            parent = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(parent)
            finally:
                os.close(parent)
        self._anchor = raw
        self._sequence, self._head, self._pending = sequence, head, pending

    def lease_intent(self) -> str | None:
        raw = self._read_anchor()
        if not raw:
            return None
        version, _, _, _, intent = self._HEAD.unpack(raw[:-32])
        if version != b"CA01":
            raise AuditError("invalid verification intent version")
        return self._decode_intent(intent)

    @staticmethod
    def _decode_intent(intent: bytes) -> str | None:
        try:
            pending = intent.rstrip(b"\0").decode("ascii") or None
        except UnicodeError as exc:
            raise AuditError("invalid verification intent") from exc
        if pending and (not pending.startswith("id:") or not _is_hash(pending[3:])):
            raise AuditError("invalid verification intent")
        return pending

    def _reconcile(self, inode: int, sequence: int, head: str) -> None:
        raw = self._read_anchor()
        if not raw:
            # A legacy lease carries no proof that a denial was not removed.
            # Only the exclusive creator can commit an empty initial head.
            if not self._fresh_lease or self._anchor or inode or sequence or head != ZERO_HASH:
                raise AuditError("unanchored audit history requires verified custody")
            self._commit_head(inode, sequence, head, None)
            return
        version, owner, count, digest, intent = self._HEAD.unpack(raw[:-32])
        if (version, owner, count, digest.hex()) != (b"CA01", inode, sequence, head):
            raise AuditError("audit segment does not match lease commitment")
        pending = self._decode_intent(intent)
        self._sequence, self._head, self._anchor = sequence, head, raw
        self._pending = self.interrupted_verification = pending

    def verification_intent(self, expected: str | None, pending: str | None) -> None:
        with self._lock:
            self._require_open()
            if self._pending != expected or (pending and (not pending.startswith("id:") or not _is_hash(pending[3:]))):
                raise AuditError("unresolved verification intent")
            self._fenced = True
            try:
                inode = 0
                if self._identity is not None or self.path.exists():
                    fd = self._open_file(os.O_RDONLY)
                    try:
                        inode = self._check_file(fd)[1]
                    finally:
                        os.close(fd)
                    if self._identity is None:
                        raise AuditError("unexpected audit segment")
                self._commit_head(inode, self._sequence, self._head, pending)
                self.interrupted_verification = None
                self._check_lease()
            except OSError as exc:
                raise AuditError("verification intent sync failed") from exc
            self._fenced = False

    def scan_head(self, *, maximum_record_bytes: int) -> tuple[int, str]:
        self._require_open()
        if not 1_024 <= maximum_record_bytes <= 131_072:
            raise ValueError("maximum_record_bytes is outside the supported bound")
        if not self.path.exists() and self._identity is None:
            self._reconcile(0, 0, ZERO_HASH)
            return 0, ZERO_HASH
        descriptor = self._open_file(os.O_RDONLY)
        sequence = 0
        previous = ZERO_HASH
        try:
            fcntl.flock(descriptor, fcntl.LOCK_SH | fcntl.LOCK_NB)
            self._check_lease()
            identity = self._check_file(descriptor)
            with os.fdopen(os.dup(descriptor), "rb") as handle:
                while line := handle.readline(maximum_record_bytes + 1):
                    line_number = sequence + 1
                    if not line.endswith(b"\n") or len(line) > maximum_record_bytes:
                        raise AuditError(f"invalid or oversized audit record at line {line_number}")
                    record = _decode_record(line[:-1], line_number)
                    if record.sequence != sequence + 1 or record.previous_hash != previous:
                        raise AuditError("persisted audit sequence or previous hash drifted")
                    encoded = _canonical_json(dict(record.event))
                    expected_hash = hashlib.sha256(previous.encode("ascii") + b"\n" + encoded).hexdigest()
                    if record.record_hash != expected_hash:
                        raise AuditError("persisted audit chain verification failed")
                    sequence = record.sequence
                    previous = record.record_hash
            self._reconcile(identity[1], sequence, previous)
            # A failed sync may have left the exact intended line visible.
            # Establish durability before allocating the following sequence.
            os.fsync(descriptor)
            self._identity = identity
            self._check_file(descriptor)
            self._check_lease()
        except OSError as exc:
            raise AuditError("unable to read audit file") from exc
        finally:
            os.close(descriptor)
        return sequence, previous

    def __call__(self, record: bytes) -> None:
        if not record.endswith(b"\n") or b"\x00" in record:
            raise AuditError("invalid JSONL audit record")
        with self._lock:
            self._require_open()
            self._fenced = True
            flags = os.O_WRONLY | os.O_APPEND
            if self._identity is None:
                flags |= os.O_CREAT | os.O_EXCL
            descriptor = self._open_file(flags, mode=0o600)
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                self._check_lease()
                before = self._check_file(descriptor)
                row = _decode_record(record[:-1], self._sequence + 1)
                if row.sequence != self._sequence + 1 or row.previous_hash != self._head:
                    raise AuditError("audit head conflict")
                self._commit_head(before[1], row.sequence, row.record_hash, self._pending)
                view = memoryview(record)
                while view:
                    written = os.write(descriptor, view)
                    if written <= 0:
                        raise AuditError("audit append made no progress")
                    view = view[written:]
                os.fsync(descriptor)
                if self._identity is None:
                    parent = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                    try:
                        os.fsync(parent)
                    finally:
                        os.close(parent)
                after = self._check_file(descriptor, changed=True)
                if after[2] != before[2] + len(record):
                    raise AuditError("audit append size drifted")
                self._check_lease()
                self._identity = after
            except OSError as exc:
                raise AuditError("audit append failed") from exc
            finally:
                os.close(descriptor)
            self._fenced = False

    def _check_file(self, descriptor: int, *, changed: bool = False) -> tuple[int, ...]:
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_mode & 0o077
                or not os.path.samestat(info, self.path.lstat())):
            raise AuditError("audit file custody changed")
        identity = info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns
        if not changed and self._identity is not None and self._identity != identity:
            raise AuditError("audit file changed outside writer")
        return identity

    def close(self) -> None:
        with self._lock:
            descriptor = self._lease_descriptor
            self._lease_descriptor = None
            if descriptor is not None:
                try:
                    fcntl.flock(descriptor, fcntl.LOCK_UN)
                finally:
                    os.close(descriptor)

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def _require_open(self) -> None:
        if self._fenced:
            raise AuditError("audit writer requires reconciliation")
        self._check_lease()

    def _check_lease(self) -> None:
        if self._lease_descriptor is None:
            raise AuditError("audit writer is closed")
        try:
            lease = os.fstat(self._lease_descriptor)
            named = self.path.with_name(self.path.name + ".lock").lstat()
        except OSError as exc:
            raise AuditError("audit writer lease missing") from exc
        if lease.st_nlink != 1 or lease.st_mode & 0o077 or not os.path.samestat(lease, named):
            raise AuditError("audit writer lease changed")

    def _acquire_writer_lease(self) -> tuple[int, bool]:
        lease = self.path.with_name(self.path.name + ".lock")
        fresh = not lease.exists() and not self.path.exists()
        flags = os.O_RDWR | os.O_CREAT | os.O_EXCL if fresh else os.O_RDWR
        descriptor = self._open_named_file(lease.name, flags, mode=0o600)
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise AuditError("audit writer lease is not a regular file")
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise AuditError("another audit writer already holds the journal lease") from exc
            if not fresh and not os.fstat(descriptor).st_size:
                raise AuditError("unanchored audit history requires verified custody")
            os.fchmod(descriptor, 0o600)
            return descriptor, fresh
        except Exception:
            os.close(descriptor)
            raise

    def _open_file(self, flags: int, *, mode: int = 0o600) -> int:
        return self._open_named_file(self.path.name, flags, mode=mode)

    def _open_named_file(self, name: str, flags: int, *, mode: int = 0o600) -> int:
        parent_flags = os.O_RDONLY
        if hasattr(os, "O_DIRECTORY"):
            parent_flags |= os.O_DIRECTORY
        if hasattr(os, "O_NOFOLLOW"):
            parent_flags |= os.O_NOFOLLOW
            flags |= os.O_NOFOLLOW
        if hasattr(os, "O_CLOEXEC"):
            parent_flags |= os.O_CLOEXEC
            flags |= os.O_CLOEXEC
        try:
            parent_descriptor = os.open(self.path.parent, parent_flags)
            try:
                return os.open(name, flags | os.O_NONBLOCK, mode, dir_fd=parent_descriptor)
            finally:
                os.close(parent_descriptor)
        except OSError as exc:
            raise AuditError("audit file open failed") from exc


def redact_identifier(value: str) -> str:
    if not value:
        raise ValueError("identifier is required")
    return f"id:{hashlib.sha256(value.encode('utf-8')).hexdigest()}"


def utc_timestamp(clock: Callable[[], datetime] | None = None) -> str:
    value = (clock or (lambda: datetime.now(timezone.utc)))()
    if value.tzinfo is None:
        raise AuditError("audit clock must be timezone-aware")
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _decode_record(raw: bytes, line_number: int) -> AuditRecord:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise AuditError(f"duplicate audit JSON member at line {line_number}")
            result[key] = value
        return result

    try:
        payload = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs)
        if not isinstance(payload, dict) or set(payload) != {"sequence", "previous_hash", "record_hash", "event"}:
            raise ValueError("record fields drifted")
        if not isinstance(payload["sequence"], int) or isinstance(payload["sequence"], bool):
            raise ValueError("invalid sequence")
        if not isinstance(payload["previous_hash"], str) or not _is_hash(payload["previous_hash"]):
            raise ValueError("invalid previous hash")
        if not isinstance(payload["record_hash"], str) or not _is_hash(payload["record_hash"]):
            raise ValueError("invalid record hash")
        if not isinstance(payload["event"], dict):
            raise ValueError("invalid event")
        event = AuditEvent(**payload["event"])
        event.validate()
    except AuditError:
        raise
    except Exception as exc:
        raise AuditError(f"invalid audit record at line {line_number}") from exc
    return AuditRecord(payload["sequence"], payload["previous_hash"], payload["record_hash"], payload["event"])


def _require_real_parent(parent: Path) -> None:
    if not parent.is_dir():
        raise ValueError("audit parent must be an existing directory")
    try:
        if parent.resolve(strict=True) != parent.absolute():
            raise ValueError("audit parent path must not traverse symlinks")
    except OSError as exc:
        raise ValueError("unable to resolve audit parent") from exc


def _is_hash(value: str) -> bool:
    return len(value) == 64 and all(char in "0123456789abcdef" for char in value)


def _canonical_json(value: Mapping[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def _parse_timestamp(value: str) -> None:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise AuditError("invalid audit timestamp") from exc
    if parsed.tzinfo is None:
        raise AuditError("audit timestamp must include timezone")


__all__ = [
    "AuditError",
    "AuditEvent",
    "AuditRecord",
    "HashChainAuditLog",
    "JsonlAuditAppender",
    "ZERO_HASH",
    "redact_identifier",
    "utc_timestamp",
]
