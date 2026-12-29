"""Bounded Linux invalidations for diagnostics, never admission or authority.

The fixed hint has no caller-selected pathname and no configuration contents.
Inotify is an optimization: every consumer retains an absolute monotonic five
second authenticated resample. Missing, forged or lost hints cannot admit work.
"""
from __future__ import annotations

import asyncio
import ctypes
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import selectors
import signal
import stat
import struct
import time

OBSERVATION_DIRECTORY = Path('/run/climax-connections')
OBSERVATION_PATH = OBSERVATION_DIRECTORY / 'observation.json'
OBSERVATION_SCHEMA = 'climax.connection-observation/1'
MAX_SEQUENCE = (1 << 64) - 1
RESAMPLE_SECONDS = 5.0
MIN_REFRESH_SECONDS = .5
_EVENT = struct.Struct('iIII')
_MODIFY, _ATTRIB, _CLOSE_WRITE = 2, 4, 8
_MOVED_FROM, _MOVED_TO, _CREATE, _DELETE = 64, 128, 256, 512
_DELETE_SELF, _MOVE_SELF, _UNMOUNT, _OVERFLOW, _IGNORED = 1024, 2048, 8192, 16384, 32768
_ONLYDIR, _DONT_FOLLOW = 0x01000000, 0x02000000
_MASK = (_MODIFY | _ATTRIB | _CLOSE_WRITE | _MOVED_FROM | _MOVED_TO |
         _CREATE | _DELETE | _DELETE_SELF | _MOVE_SELF | _UNMOUNT)
_LOST = _DELETE_SELF | _MOVE_SELF | _UNMOUNT | _IGNORED | _OVERFLOW


def _identity():
    return os.getpid(), os.getuid(), os.geteuid()


def _stamp(info):
    return tuple(getattr(info, name) for name in (
        'st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid', 'st_nlink',
        'st_size', 'st_mtime_ns', 'st_ctime_ns'))


def _named_stamp(path):
    try:
        return _stamp(os.stat(path, follow_symlinks=False))
    except OSError:
        return None


def _need(condition):
    if not condition:
        raise ValueError('connection_observation_unavailable')


class PathInvalidation:
    """One bounded inotify queue, watched parents before named metadata sampling.

    All pathname information is untrusted notification input. No bytes are read
    and nothing observed here is usable as a positive custody/admission proof.
    Ancestor watches catch directory substitution; the five second caller check
    also covers missed events and metadata restoration. Watch failures degrade
    to that check rather than creating a busy retry loop.
    """
    def __init__(self, paths):
        self.identity = _identity()
        self.closed = False
        self.paths = tuple(dict.fromkeys(Path(path) for path in paths))
        _need(len(self.paths) <= 256 and all(path.is_absolute() for path in self.paths))
        self._directories = {}
        for path in self.paths:
            for item in (path, *path.parents[:-1]):
                self._directories.setdefault(item.parent, set()).add(os.fsencode(item.name))
        _need(len(self._directories) <= 2048)
        self._watches = {}
        self._by_directory = {}
        self._rearm = False
        self._stamps = None
        self._libc = ctypes.CDLL(None, use_errno=True)
        self._libc.inotify_init1.argtypes = [ctypes.c_int]
        self._libc.inotify_init1.restype = ctypes.c_int
        self._libc.inotify_add_watch.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
        self._libc.inotify_add_watch.restype = ctypes.c_int
        self._libc.inotify_rm_watch.argtypes = [ctypes.c_int, ctypes.c_int]
        self._libc.inotify_rm_watch.restype = ctypes.c_int
        self.fd = self._libc.inotify_init1(os.O_CLOEXEC | os.O_NONBLOCK)
        # An unavailable notification facility must not remove the fallback.
        if self.fd < 0:
            self.fd = None
        self.resample()

    def _scope(self):
        _need(not self.closed and self.identity == _identity())

    def fileno(self):
        self._scope()
        return self.fd

    def _arm(self):
        if self.fd is None:
            fd = self._libc.inotify_init1(os.O_CLOEXEC | os.O_NONBLOCK)
            if fd < 0:return
            self.fd = fd
        # add_watch is idempotent for an unchanged inode and retains the FD,
        # including while asyncio has registered a reader on it.
        watches, directories = {}, {}
        for directory, names in self._directories.items():
            wd = self._libc.inotify_add_watch(self.fd, os.fsencode(directory),
                _MASK | _ONLYDIR | _DONT_FOLLOW)
            if wd < 0:
                continue
            directories[directory] = wd
            watches.setdefault(wd, set()).update(names)
        for wd in self._watches.keys() - watches.keys():
            self._libc.inotify_rm_watch(self.fd, wd)
        self._watches, self._by_directory = watches, directories
        self._rearm = False

    def drain(self):
        self._scope()
        if self.fd is None:
            return False
        dirty = False
        # Bound each drain, even under continuous hostile directory activity.
        # Leaving queued events is safe: callers keep one dirty bit and rate cap.
        for _ in range(4):
            try:
                data = os.read(self.fd, 65536)
            except BlockingIOError:
                break
            except OSError:
                os.close(self.fd); self.fd = None
                return True
            if not data:
                os.close(self.fd); self.fd = None
                return True
            offset = 0
            while offset + _EVENT.size <= len(data):
                wd, mask, _, length = _EVENT.unpack_from(data, offset)
                offset += _EVENT.size
                if offset + length > len(data):
                    dirty = self._rearm = True
                    break
                name = data[offset:offset + length].split(b'\0', 1)[0]
                offset += length
                if mask & _LOST:
                    dirty = self._rearm = True
                    if mask & _IGNORED:
                        self._watches.pop(wd, None)
                        self._by_directory = {p: w for p, w in self._by_directory.items() if w != wd}
                elif wd in self._watches and (not name or name in self._watches[wd]):
                    dirty = True
            if offset != len(data):
                dirty = self._rearm = True
        else:
            dirty = True  # A saturated queue is one bounded invalidation.
        return dirty

    def resample(self):
        self._scope()
        self._arm()
        stamps = tuple(_named_stamp(path) for path in self.paths)
        changed = self._stamps is not None and stamps != self._stamps
        self._stamps = stamps
        # Register, sample, then drain: a concurrent replacement is not lost.
        return self.drain() or changed

    def close(self):
        if not self.closed:
            self.closed = True
            if self.fd is not None:
                os.close(self.fd); self.fd = None


def _directory_stamp(info):
    return info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid


class _DirectoryCapture:
    """Held original ancestors, checked without unrelated directory timestamps."""
    def __init__(self, path, *, create=False):
        _need(path.is_absolute())
        self.path = path
        self.chain = []
        try:
            fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
            root = os.fstat(fd)
            self.chain.append((fd, '/', _directory_stamp(root)))
            _need(root.st_uid == 0 and root.st_gid == 0 and not root.st_mode & 0o022)
            for index, component in enumerate(path.parts[1:]):
                parent = self.chain[-1][0]
                last = index == len(path.parts) - 2
                made = None
                if create and last:
                    try:
                        os.mkdir(component, 0o755, dir_fd=parent)
                        made = _directory_stamp(os.stat(component, dir_fd=parent, follow_symlinks=False))
                    except FileExistsError:
                        pass
                child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=parent)
                info = os.fstat(child)
                self.chain.append((child, component, _directory_stamp(info)))
                _need(info.st_uid == 0 and info.st_gid == 0 and not info.st_mode & 0o022
                      and _directory_stamp(os.stat(component, dir_fd=parent, follow_symlinks=False)) == _directory_stamp(info))
                if made is not None:
                    _need(_directory_stamp(os.fstat(child)) == made)
                    os.fchmod(child, 0o755)
                    self.chain[-1] = child, component, _directory_stamp(os.fstat(child))
            self.fd = self.chain[-1][0]
            self.check()
        except BaseException:
            self.close(); raise

    def check(self):
        for index, (fd, name, stamp) in enumerate(self.chain):
            info = os.fstat(fd)
            named = os.stat(name, dir_fd=self.chain[index - 1][0] if index else None, follow_symlinks=False)
            _need(_directory_stamp(info) == stamp == _directory_stamp(named)
                  and stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and info.st_gid == 0
                  and not info.st_mode & 0o022)
        _need(stat.S_IMODE(os.fstat(self.fd).st_mode) == 0o755)

    def close(self):
        for fd, _, _ in reversed(self.chain):
            os.close(fd)
        self.chain.clear()


def _capture_entry(directory, name, *, partial=False):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=directory)
    try:
        info = os.fstat(fd)
        _need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_gid == 0
              # A crash before the new pending file's fchmod may leave0600
              # under umask077. Only this reserved partial name accepts it.
              and stat.S_IMODE(info.st_mode) in ((0o600, 0o644)
                  if partial and name == '.observation.pending' else (0o644,))
              and info.st_nlink == 1
              and (0 <= info.st_size <= 256 if partial else 0 < info.st_size <= 256)
              and _stamp(os.stat(name, dir_fd=directory, follow_symlinks=False)) == _stamp(info))
        return fd, _stamp(info)
    except BaseException:
        os.close(fd); raise


def _hint_bytes(generation, sequence):
    return json.dumps({'schema': OBSERVATION_SCHEMA, 'generation': generation,
        'sequence': sequence}, sort_keys=True, separators=(',', ':')).encode() + b'\n'


def _decode_hint(fd, stamp):
    raw = os.pread(fd, 257, 0)
    _need(len(raw) == stamp[6] and _stamp(os.fstat(fd)) == stamp)
    value = json.loads(raw)
    _need(isinstance(value, dict) and set(value) == {'schema', 'generation', 'sequence'}
          and value['schema'] == OBSERVATION_SCHEMA and isinstance(value['generation'], str)
          and re.fullmatch('[0-9a-f]{32}', value['generation']) is not None
          and type(value['sequence']) is int and 0 <= value['sequence'] <= MAX_SEQUENCE
          and _hint_bytes(value['generation'], value['sequence']) == raw)
    return value['generation'], value['sequence']


def read_hint():
    """Strict fixed public hint read. Its result is only an invalidation token."""
    capture = _DirectoryCapture(OBSERVATION_DIRECTORY)
    fd = None
    try:
        fd, stamp = _capture_entry(capture.fd, OBSERVATION_PATH.name)
        value = _decode_hint(fd, stamp)
        capture.check()
        _need(_stamp(os.stat(OBSERVATION_PATH.name, dir_fd=capture.fd, follow_symlinks=False)) == stamp)
        return value
    finally:
        if fd is not None:
            os.close(fd)
        capture.close()


class ObservationPublisher:
    """Single root collection owner; the lock inode survives manager restarts."""
    def __init__(self):
        _need(os.getuid() == 0 and os.geteuid() == 0)
        self.identity = _identity()
        self.capture = None
        self.directory = self.lock = self.owned_fd = None
        self.owned = None
        self.published = False
        self.closed = False
        self.generation = secrets.token_hex(16)
        self.sequence = -1
        try:
            self.capture = _DirectoryCapture(OBSERVATION_DIRECTORY, create=True)
            self.directory = self.capture.fd
            self.lock = os.open('observation.lock', os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
                0o600, dir_fd=self.directory)
            info = os.fstat(self.lock)
            _need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_gid == 0
                  and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1 and info.st_size == 0)
            self.lock_stamp = _stamp(info)
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self._check()
            entries = set(os.listdir(self.directory))
            _need(entries <= {'observation.lock', 'observation.json', '.observation.pending'})
            # A crashed owner's reserved partial write is recoverable only when
            # its exact safe descriptor/name still agrees under the live lock.
            if '.observation.pending' in entries:
                pending_fd, stamp = _capture_entry(self.directory, '.observation.pending', partial=True)
                try:
                    self._check()
                    _need(_stamp(os.stat('.observation.pending', dir_fd=self.directory, follow_symlinks=False)) == stamp)
                    os.unlink('.observation.pending', dir_fd=self.directory)
                finally:
                    os.close(pending_fd)
            # Retain the former safe hint's exact descriptor until replacement.
            if 'observation.json' in entries:
                self.owned_fd, self.owned = _capture_entry(self.directory, 'observation.json')
                _decode_hint(self.owned_fd, self.owned)
            self.publish()
        except BaseException:
            self.close(); raise

    def _check(self):
        _need(not self.closed and self.identity == _identity())
        self.capture.check()
        _need(_stamp(os.fstat(self.lock)) == self.lock_stamp
              and _stamp(os.stat('observation.lock', dir_fd=self.directory, follow_symlinks=False)) == self.lock_stamp)

    def check(self):
        self._check()
        _need(self.owned is not None and self.owned_fd is not None
              and _stamp(os.fstat(self.owned_fd)) == self.owned
              and _named_stamp(OBSERVATION_PATH) == self.owned
              and set(os.listdir(self.directory)) == {'observation.lock', 'observation.json'})

    def publish(self):
        self._check()
        _need(self.sequence < MAX_SEQUENCE)
        if self.owned is not None:
            _need(_named_stamp(OBSERVATION_PATH) == self.owned)
        _need(set(os.listdir(self.directory)) <= {'observation.lock', 'observation.json'})
        sequence = self.sequence + 1
        raw = _hint_bytes(self.generation, sequence)
        pending = '.observation.pending'
        fd = None
        pending_stamp = None
        try:
            fd = os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
                0o644, dir_fd=self.directory)
            os.fchmod(fd, 0o644)
            pending_stamp = _stamp(os.fstat(fd))
            written = os.write(fd, raw)
            pending_stamp = _stamp(os.fstat(fd))
            _need(written == len(raw))
            self._check()
            _need(_stamp(os.stat(pending, dir_fd=self.directory, follow_symlinks=False)) == pending_stamp)
            if self.owned is not None:
                _need(_named_stamp(OBSERVATION_PATH) == self.owned)
            os.rename(pending, OBSERVATION_PATH.name, src_dir_fd=self.directory, dst_dir_fd=self.directory)
            self.sequence = sequence
            self.published = True
            if self.owned_fd is not None:
                os.close(self.owned_fd)
            self.owned_fd = fd
            self.owned = _stamp(os.fstat(fd))
            fd = None
            _need(_named_stamp(OBSERVATION_PATH) == self.owned)
        finally:
            if fd is not None:
                os.close(fd)
            try:
                if pending_stamp is not None and _stamp(os.stat(pending, dir_fd=self.directory, follow_symlinks=False)) == pending_stamp:
                    os.unlink(pending, dir_fd=self.directory)
            except FileNotFoundError:
                pass

    def close(self):
        if self.closed:
            return
        if self.directory is not None and self.lock is not None and self.owned is not None and self.published and self.identity == _identity():
            try:
                self._check()
                if _named_stamp(OBSERVATION_PATH) == self.owned:
                    os.unlink(OBSERVATION_PATH.name, dir_fd=self.directory)
            except (OSError, ValueError):
                pass  # Never remove foreign/replaced entries.
        self.closed = True
        for name in ('owned_fd', 'lock'):
            fd = getattr(self, name)
            if fd is not None:
                os.close(fd); setattr(self, name, None)
        if self.capture is not None:
            self.capture.close(); self.capture = None; self.directory = None


def observation_paths(config, projection_path=None, projection=None, deployment=None):
    """Only already selected local paths; never data supplied by hint bytes."""
    paths = []
    if projection_path:
        paths.append(projection_path)
    if projection:
        paths.extend(ref['path'] for ref in projection.get('instance', {}).get('secret_refs', {}).values())
    selected = config.get('connection', config.get('trial', {}))
    if selected.get('metadata_credential'):
        paths.append(selected['metadata_credential'])
    if deployment is not None:
        for pin in (getattr(deployment, 'policy', None), getattr(deployment, 'locator', None),
                    getattr(deployment, 'manifest', None), *getattr(deployment, 'assets', ()),
                    *getattr(deployment, 'runtime_pins', ())):
            if pin is not None and getattr(pin, 'path', None):
                paths.append(pin.path)
    return tuple(dict.fromkeys(paths))


def verification_deadline(row):
    try:
        value = row['settings']['authentication']['profile']['verification_expires_ms']
    except (KeyError, TypeError):
        return None
    return value if type(value) is int and 0 <= value <= (1 << 63) - 1 else None


class BackgroundObservation:
    """Bounded one-bit background schedule, with realtime diagnostic expiry."""
    def __init__(self, paths=(), *, monotonic=time.monotonic, realtime=time.time):
        self.identity = _identity()
        self.closed = False
        self.monotonic, self.realtime = monotonic, realtime
        self.watcher = PathInvalidation((OBSERVATION_PATH, *paths))
        self.dirty = False
        self.inflight = False
        self.not_before = 0.0
        self.resample_at = self.monotonic() + RESAMPLE_SECONDS
        self.deadline = None
        self.deadline_consumed = False
        self.last_wall = self.realtime()
        self.hint = None
        self.retired_generations = set()
        self.hint_available = False
        self._sample_hint()
        self.dirty = self.watcher.drain()

    def _scope(self):
        _need(not self.closed and self.identity == _identity())

    def fileno(self):
        self._scope()
        return self.watcher.fileno()

    def _sample_hint(self):
        try:
            hint = read_hint()
            _need(self.hint is None or hint[0] != self.hint[0] or hint[1] >= self.hint[1])
            if self.hint is not None and hint[0] != self.hint[0]:
                # Manager death normally drains this scope. Bound history even
                # under repeated corrupt replacements; fallback remains live.
                _need(hint[0] not in self.retired_generations and len(self.retired_generations) < 32)
                self.retired_generations.add(self.hint[0])
            self.hint, self.hint_available = hint, True
        except (OSError, ValueError):
            self.hint_available = False

    def drain(self):
        self._scope()
        self.dirty = self.watcher.drain() or self.dirty
        return self.dirty

    def _deadline_delay(self):
        wall = self.realtime()
        if wall < self.last_wall and self.deadline is not None and wall * 1000 < self.deadline:
            self.deadline_consumed = False
        self.last_wall = wall
        if self.deadline is None or self.deadline_consumed:
            return None
        return max(0.0, self.deadline / 1000 - wall)

    def timeout(self):
        self._scope()
        now = self.monotonic()
        deadline = self.resample_at
        delay = self._deadline_delay()
        if delay is not None:
            deadline = min(deadline, now + delay)
        if self.dirty:
            deadline = min(deadline, self.not_before)
        return max(0.0, max(self.not_before, deadline) - now)

    def due(self):
        return not self.inflight and self.timeout() == 0

    def begin(self):
        self._scope()
        _need(not self.inflight)
        self.drain()
        self.watcher.resample()
        self._sample_hint()
        # Everything sampled before the query is covered by that query. Kernel
        # events arriving during it remain pending and complete() preserves them.
        self.dirty = False
        self.inflight = True
        self.not_before = self.monotonic() + MIN_REFRESH_SECONDS
        if self.deadline is not None and self.realtime() * 1000 >= self.deadline:
            self.deadline_consumed = True

    def complete(self, row=None, *, failed=False):
        self._scope()
        self.inflight = False
        now = self.monotonic()
        self.resample_at = now + RESAMPLE_SECONDS
        # Failure has no eager retry timer; a new event may still request one.
        self.not_before = max(self.not_before, now + MIN_REFRESH_SECONDS)
        deadline = None if failed else verification_deadline(row)
        if deadline != self.deadline:
            self.deadline = deadline
            self.deadline_consumed = False
        # Already-expired values have just been authenticated by this query.
        if deadline is not None and deadline <= self.realtime() * 1000:
            self.deadline_consumed = True
        self.drain()

    async def wait(self, *tasks):
        """Wait for due work or one caller-owned task; never cancel its task."""
        while True:
            self.drain()
            if any(task.done() for task in tasks):
                return False
            if self.due():
                return True
            loop = asyncio.get_running_loop()
            event = loop.create_future()
            fd = self.fileno()
            # Once dirty, ignore level readiness until the capped refresh. This
            # avoids spinning on a constantly readable flooded inotify queue.
            listening = fd is not None and not self.dirty
            if listening:
                loop.add_reader(fd, lambda: not event.done() and event.set_result(True))
            try:
                await asyncio.wait({event, *tasks}, timeout=self.timeout(), return_when=asyncio.FIRST_COMPLETED)
            finally:
                if listening:
                    loop.remove_reader(fd)
                event.cancel()

    def close(self):
        if not self.closed:
            self.closed = True
            self.watcher.close()


class SignalWake:
    """Scoped signal self-pipe. Caller keeps its stop flag and handler policy.

    Existing callable handlers chain after the wake. Must be constructed/closed
    by the main thread; Python enforces that rule rather than silently ignoring
    signal handling in a worker thread.
    """
    def __init__(self, signals=(signal.SIGCHLD,)):
        self.identity = _identity()
        self.closed = False
        self.previous = {}
        self.handlers = {}
        self.read_fd, self.write_fd = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
        try:
            for item in signals:
                previous = signal.getsignal(item)
                def handler(signum, frame, previous=previous):
                    self.wake()
                    if callable(previous):
                        previous(signum, frame)
                signal.signal(item, handler)
                self.previous[item] = previous
                self.handlers[item] = handler
        except BaseException:
            self.close(); raise

    def fileno(self):
        _need(not self.closed and self.identity == _identity())
        return self.read_fd

    def wake(self):
        if self.closed or self.identity != _identity():
            return
        try:
            os.write(self.write_fd, b'x')
        except (BlockingIOError, OSError):
            pass

    def drain(self):
        _need(not self.closed and self.identity == _identity())
        while True:
            try:
                if not os.read(self.read_fd, 4096):
                    break
            except BlockingIOError:
                break

    def close(self):
        if not self.closed:
            if self.identity == _identity():
                for item, previous in self.previous.items():
                    if signal.getsignal(item) is self.handlers[item]:
                        signal.signal(item, previous)
            self.closed = True
            os.close(self.read_fd); os.close(self.write_fd)


class GenerationWait:
    """Owner-only projection checks, child-exit and shutdown wake without polling.

    Signal handlers remain owned/restored by the generation loop. A temporary
    SIGCHLD handler only wakes the same pipe; previous callable handlers chain.
    The pipe is drained rather than closed until scope end, avoiding EOF spin.
    """
    def __init__(self, paths, *, monotonic=time.monotonic):
        self.identity = _identity()
        self.closed = False
        self.monotonic = monotonic
        self.watcher = PathInvalidation(paths)
        self.deadline = monotonic() + RESAMPLE_SECONDS
        self.not_before = 0.0
        self.dirty = self.watcher.drain()
        self.signals = SignalWake()

    def replace_paths(self, paths):
        _need(not self.closed and self.identity == _identity())
        replacement = PathInvalidation(paths)
        self.dirty = self.watcher.drain() or self.dirty
        self.watcher.close()
        self.watcher = replacement
        self.dirty = self.watcher.drain() or self.dirty

    def wake(self):
        self.signals.wake()

    def wait(self):
        _need(not self.closed and self.identity == _identity())
        self.dirty = self.watcher.drain() or self.dirty
        now = self.monotonic()
        timeout = max(0, max(self.not_before, min(self.deadline, self.not_before if self.dirty else self.deadline)) - now)
        with selectors.DefaultSelector() as poll:
            poll.register(self.signals.fileno(), selectors.EVENT_READ)
            fd = self.watcher.fileno()
            if fd is not None and not self.dirty:
                poll.register(fd, selectors.EVENT_READ)
            poll.select(timeout)
        self.signals.drain()
        self.dirty = self.watcher.drain() or self.dirty
        now = self.monotonic()
        if now >= self.not_before and (self.dirty or now >= self.deadline):
            self.dirty = False
            self.watcher.resample()
            self.not_before = now + MIN_REFRESH_SECONDS
            self.deadline = now + RESAMPLE_SECONDS
            return True
        return False

    def close(self):
        if not self.closed:
            self.closed = True
            self.watcher.close()
            self.signals.close()
