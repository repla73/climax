"""Disposable diagnostics, with no identity, authorization or recovery inputs.

The existing diagnostic pathname and atomic snapshot format are retained. A
separate format marker admits repair of subsequently damaged log-only bytes.
Unmarked legacy data is adopted only after every record is positively typed;
foreign records are always refused, even in a marked store. Quarantine is kept.
"""
from __future__ import annotations

from contextlib import contextmanager, ExitStack
import fcntl
import json
import os
from pathlib import Path
import stat
import time

from arch_gpt.diagnostics import DiagnosticLog, project_event

DEFAULT_RETENTION_MS = 7 * 24 * 60 * 60 * 1000
MAX_BYTES = 16_777_216


def _need(ok, code):
    if not ok:
        raise ValueError(code)


def _canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'),
                       ensure_ascii=True, allow_nan=False) + '\n').encode()


def _pairs(items):
    result = {}
    for key, value in items:
        _need(key not in result, 'session_log_duplicate_key')
        result[key] = value
    return result


def _clean(row):
    _need(type(row) is dict and row.get('schema') == 'climax.diagnostic/1',
          'session_log_unclassified')
    timestamp = row.get('timestamp_ms')
    _need(type(timestamp) is int and 0 <= timestamp <= 9007199254740991,
          'session_log_invalid_record')
    clean = project_event(row)
    clean['timestamp_ms'] = timestamp
    # Do not silently drop future fields or reinterpret protected records.
    _need(clean == row, 'session_log_unclassified')
    return clean


class SessionLog(DiagnosticLog):
    """Optional store. Construction performs no I/O and cannot gate startup.

    Existing native diagnostics settings still supply max_events/retention_ms.
    The existing seven-day default is preserved when no setting is supplied;
    30 and 90 days are supported within the existing one-year bound. No log field is read
    to select native identity, permissions, configuration or an operation owner.
    """
    def __init__(self, path: Path, *, max_events=1024, retention_ms=DEFAULT_RETENTION_MS):
        path = Path(path)
        _need(type(max_events) is int and 1 <= max_events <= 10000
              and type(retention_ms) is int and 1000 <= retention_ms <= 31536000000,
              'session_log_bounds')
        _need(path.is_absolute() and path.name.endswith('.diagnostics')
              and '..' not in path.parts, 'session_log_path')
        self.path, self.max_events, self.retention_ms = path, max_events, retention_ms

    @contextmanager
    def _directory(self):
        _need(os.getuid() == os.geteuid() and self.path.parent.resolve(strict=True) == self.path.parent,
              'session_log_parent')
        with super()._directory() as directory:
            held = os.fstat(directory)
            def check():
                named = self.path.parent.lstat()
                _need(stat.S_ISDIR(named.st_mode) and
                      (held.st_dev, held.st_ino, held.st_uid, held.st_gid, held.st_mode) ==
                      (named.st_dev, named.st_ino, named.st_uid, named.st_gid, named.st_mode),
                      'session_log_parent_changed')
            check()
            yield directory
            check()

    @property
    def _marker_name(self):
        return self.path.name + '.session-log.json'

    def _marker_bytes(self):
        return _canonical({'schema': 'climax.optional-session-log/1',
                           'file': self.path.name, 'record_schema': 'climax.diagnostic/1'})

    def _marked(self, directory):
        try:
            with self._file(directory, self._marker_name, os.O_RDONLY) as fd:
                _need(self._read(fd) == self._marker_bytes(), 'session_log_marker_changed')
            return True
        except FileNotFoundError:
            return False

    @contextmanager
    def _locked(self, *, write):
        # The lock is never replaced or unlinked, including clear and repair.
        # Reads/dry runs create neither a lock nor a staging directory.
        with self._directory() as directory, ExitStack() as stack:
            data_stack = stack.enter_context(ExitStack())
            lock_name = self.path.name + '.lock'
            try:
                lock = stack.enter_context(self._file(directory, lock_name,
                    os.O_RDWR | os.O_CREAT if write else os.O_RDONLY))
            except FileNotFoundError:
                lock = None
            if lock is not None:
                fcntl.flock(lock, (fcntl.LOCK_EX if write else fcntl.LOCK_SH) | fcntl.LOCK_NB)
                self._check_identity(directory, lock_name, lock)
            marked = self._marked(directory)
            try:
                fd = data_stack.enter_context(self._file(directory, self.path.name, os.O_RDONLY))
            except FileNotFoundError:
                fd = None
            if fd is not None:
                # Respect already active readers and legacy diagnostic writers.
                fcntl.flock(fd, (fcntl.LOCK_EX if write else fcntl.LOCK_SH) | fcntl.LOCK_NB)
                self._check_identity(directory, self.path.name, fd)
            raw = b'' if fd is None else self._read(fd)
            stamp = lambda m: (m.st_dev, m.st_ino, m.st_uid, m.st_gid, m.st_mode,
                               m.st_nlink, m.st_size, m.st_mtime_ns, m.st_ctime_ns)
            original = None if fd is None else stamp(os.fstat(fd))
            def check_original():
                if fd is not None:
                    _need(stamp(os.fstat(fd)) == original == stamp(os.stat(self.path.name,
                          dir_fd=directory, follow_symlinks=False)), 'session_log_data_changed')
                else:
                    try:
                        os.stat(self.path.name, dir_fd=directory, follow_symlinks=False)
                    except FileNotFoundError:
                        return
                    raise ValueError('session_log_data_changed')
            check_original()
            yield directory, raw, marked, fd is not None, data_stack.close, check_original
            if lock is not None:
                self._check_identity(directory, lock_name, lock)

    @staticmethod
    def _classify(raw, marked):
        rows, damaged = [], False
        _need(len(raw) <= MAX_BYTES, 'session_log_bounds')
        for line in raw.splitlines():
            try:
                row = json.loads(line, object_pairs_hook=_pairs)
            except (ValueError, UnicodeError, RecursionError):
                _need(marked, 'session_log_unclassified')
                damaged = True
                continue
            # Foreign/unrecognized complete objects are never disposable.
            rows.append(_clean(row))
            _need(len(rows) <= 10000, 'session_log_bounds')
        return rows, damaged

    def _retained(self, rows, now):
        # A clock regression does not authorize deletion of future records.
        return [row for row in rows if now - row['timestamp_ms'] < self.retention_ms][-self.max_events:]

    def _physical(self, directory):
        total, logical, quarantine = 0, 0, 0
        seen = set()
        def add(m):
            nonlocal total, logical
            key = (m.st_dev, m.st_ino)
            if key not in seen:
                total += m.st_blocks * 512
                logical += m.st_size
                seen.add(key)
        names = [self.path.name, self.path.name + '.lock', self._marker_name,
                 self.path.name + '.corrupt', self.path.name + '.staging']
        for name in names:
            try:
                m = os.stat(name, dir_fd=directory, follow_symlinks=False)
            except FileNotFoundError:
                continue
            _need(not stat.S_ISLNK(m.st_mode) and m.st_uid == os.getuid(), 'session_log_custody')
            add(m)
            if name.endswith('.corrupt'):
                quarantine += m.st_blocks * 512
            if stat.S_ISDIR(m.st_mode):
                _need(name.endswith('.staging') and not m.st_mode & 0o077, 'session_log_custody')
                staging = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                  dir_fd=directory)
                try:
                    entries = set(os.listdir(staging))
                    _need({'owner'} <= entries <= {'owner', 'pending'}, 'session_log_unclassified')
                    for entry in entries:
                        with self._file(staging, entry, os.O_RDONLY, links=(1, 2)) as fd:
                            child = os.fstat(fd)
                            if entry == 'owner':
                                _need(self._read(fd) == _canonical({'schema': 'climax.diagnostic-staging/1',
                                      'file': self.path.name}), 'session_log_unclassified')
                            add(child)
                finally:
                    os.close(staging)
            else:
                linked_quarantine = False
                if name.endswith('.corrupt') and m.st_nlink == 2:
                    pending = os.stat(self.path.name + '.staging/pending', dir_fd=directory,
                                      follow_symlinks=False)
                    linked_quarantine = (m.st_dev, m.st_ino) == (pending.st_dev, pending.st_ino)
                _need(stat.S_ISREG(m.st_mode) and (m.st_nlink == 1 or linked_quarantine) and not m.st_mode & 0o077,
                      'session_log_custody')
        return {'allocated_bytes': total, 'logical_bytes': logical,
                'retained_quarantine_allocated_bytes': quarantine}

    def _publish_rows(self, directory, raw, rows, marked, present, damaged, check_original):
        data = b''.join(_canonical(row) for row in rows)
        _need(len(data) <= MAX_BYTES, 'session_log_bounds')
        check_original()
        _need(self._marked(directory) == marked, 'session_log_marker_changed')
        with self._staging(directory) as staging:
            if not marked:
                # Complete legacy classification already succeeded under both
                # locks. The marker names only a disposable record format.
                self._publish(directory, staging, self._marker_name,
                              self._marker_bytes(), replace=False)
            if damaged:
                self._preserve_corrupt(directory, staging, raw)
            check_original()
            self._publish(directory, staging, self.path.name, data, replace=present)

    def append(self, value):
        clean = _clean(value)
        with self._locked(write=True) as (directory, raw, marked, present, _, check):
            rows, damaged = self._classify(raw, marked)
            rows = self._retained([*rows, clean], int(time.time() * 1000))
            self._publish_rows(directory, raw, rows, marked, present, damaged, check)

    def read(self, *, correlation=None, limit=20):
        from arch_gpt.diagnostics import REFERENCE
        _need(type(limit) is int and 1 <= limit <= 100, 'session_log_bounds')
        _need(correlation is None or type(correlation) is str and REFERENCE.fullmatch(correlation),
              'session_log_correlation')
        try:
            with self._locked(write=False) as (_, raw, marked, _, _, check):
                rows, damaged = self._classify(raw, marked)
                _need(not damaged, 'session_log_repair_required')
                retained = self._retained(rows, int(time.time() * 1000))
                check()
                return [r for r in retained if correlation is None or r['correlation_id'] == correlation][-limit:]
        except FileNotFoundError:
            return []

    def maintain(self, action='status', *, dry_run=True):
        _need(action in ('status', 'clear', 'repair') and type(dry_run) is bool,
              'session_log_action')
        write = action != 'status' and not dry_run
        # All results are observations, never native/security evidence. A
        # failed or uncertain publication is retried only as log maintenance.
        with self._locked(write=write) as (directory, raw, marked, present, close_data, check):
            before = self._physical(directory)
            rows, damaged = self._classify(raw, marked)
            retained = [] if action == 'clear' else self._retained(rows, int(time.time() * 1000))
            result = {'schema': 'climax.session-log-maintenance/1', 'authority': 'none',
                      'action': action, 'dry_run': not write, 'path': str(self.path),
                      'state': 'damaged' if damaged else 'ready' if present else 'missing',
                      'classified_records': len(rows), 'retained_records': len(retained),
                      'retention_ms': self.retention_ms, 'max_events': self.max_events,
                      'legacy_unmarked': present and not marked, 'before': before,
                      'quarantine_preserved': damaged or before['retained_quarantine_allocated_bytes'] > 0}
            if write:
                self._publish_rows(directory, raw, retained, marked, present, damaged, check)
                # Retain the gate while closing our old inode and measuring.
                # This is an actual st_blocks delta for these owned files, not
                # a free-space estimate or a promise about filesystem df.
                close_data()
                result['after'] = self._physical(directory)
                result['observed_allocated_reduction_bytes'] = max(0,
                    before['allocated_bytes'] - result['after']['allocated_bytes'])
                result['measurement'] = 'owned log files under exclusive gate after old descriptor close'
        return result
