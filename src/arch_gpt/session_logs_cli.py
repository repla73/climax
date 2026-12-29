"""Packaged optional-log maintenance; no native client, configuration writer or replay.

An explicit --path is restricted to the calling OS owner's diagnostic store.
Installed selection uses a root-owned slot only to locate its fixed log path.
Root drops permanently to that backend UID in a child before opening any log.
"""
import json
import os
from pathlib import Path
import pwd
import re
import stat

from arch_gpt.session_logs import SessionLog, DEFAULT_RETENTION_MS

SLOTS = Path('/etc/climax/connections')
NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,95}\Z')


def need(value, code):
    if not value:
        raise ValueError(code)


def _slot(path):
    # Read locator data, never executable code or authority from a log record.
    need(path.parent == SLOTS and NAME.fullmatch(path.stem), 'session_log_connection')
    for parent in [SLOTS, *SLOTS.parents]:
        m = parent.lstat()
        need(stat.S_ISDIR(m.st_mode) and m.st_uid == 0 and not m.st_mode & 0o022,
             'session_log_slot_custody')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_uid == before.st_gid == 0
             and stat.S_IMODE(before.st_mode) == 0o644 and before.st_nlink == 1
             and before.st_size <= 65536, 'session_log_slot_custody')
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            raw = stream.read(65537)
        named = path.lstat()
        stamp = lambda m: (m.st_dev, m.st_ino, m.st_uid, m.st_gid, m.st_mode,
                           m.st_nlink, m.st_size, m.st_mtime_ns, m.st_ctime_ns)
        need(stamp(before) == stamp(os.fstat(fd)) == stamp(named), 'session_log_slot_changed')
    finally:
        os.close(fd)
    from arch_gpt.session_logs import _pairs
    value = json.loads(raw, object_pairs_hook=_pairs)
    need(type(value) is dict and value.get('schema') == 'climax.installed-connection-slot/1'
         and value.get('connection') == path.stem, 'session_log_slot_schema')
    backend = value.get('backend')
    need(type(backend) is dict and set(backend) == {'uid', 'gid', 'name'}
         and type(backend['uid']) is int and 0 < backend['uid'] < 2**32
         and type(backend['gid']) is int and 0 < backend['gid'] < 2**32,
         'session_log_slot_owner')
    account = pwd.getpwuid(backend['uid'])
    need(account.pw_name == backend['name'] and account.pw_gid == backend['gid'], 'session_log_slot_owner')
    expected = '/var/lib/climax/connections/' + path.stem + '/audit/events.jsonl'
    need(value.get('audit_path') == expected, 'session_log_slot_path')
    return backend, Path(expected + '.diagnostics')


def _perform(path, args):
    retention = DEFAULT_RETENTION_MS if args.retention_days is None else args.retention_days * 86400000
    result = SessionLog(path, retention_ms=retention).maintain(args.action, dry_run=not args.yes)
    result['retention_scope'] = 'this maintenance command; runtime uses its configured diagnostics.retention_ms'
    return result


def _as_owner(backend, path, args):
    uid, gid = backend['uid'], backend['gid']
    if os.getuid() == os.geteuid() == uid:
        return _perform(path, args)
    need(os.getuid() == os.geteuid() == 0, 'session_log_backend_owner_required')
    readfd, writefd = os.pipe2(os.O_CLOEXEC)
    try:
        pid = os.fork()
    except BaseException:
        os.close(readfd); os.close(writefd)
        raise
    if pid == 0:
        try:
            # No inherited native/control/credential descriptors survive.
            for name in os.listdir('/proc/self/fd'):
                fd = int(name)
                if fd > 2 and fd != writefd:
                    try: os.close(fd)
                    except OSError: pass
            os.setgroups([])
            os.setresgid(gid, gid, gid)
            os.setresuid(uid, uid, uid)
            need(os.getuid() == os.geteuid() == uid and os.getgid() == os.getegid() == gid,
                 'session_log_backend_owner_required')
            result = {'ok': _perform(path, args)}
        except (ValueError, OSError, KeyError, TypeError):
            result = {'error': 'session_log_maintenance_unavailable'}
        try:
            data = json.dumps(result, sort_keys=True).encode()
            need(len(data) <= 65536, 'session_log_response_bounds')
            while data:
                count = os.write(writefd, data)
                need(count > 0, 'session_log_response_write')
                data = data[count:]
        finally:
            os._exit(0)
    os.close(writefd)
    try:
        with os.fdopen(readfd, 'rb') as stream:
            raw = stream.read(65537)
        _, status = os.waitpid(pid, 0)
        need(status == 0 and len(raw) <= 65536, 'session_log_response_unavailable')
        result = json.loads(raw)
        need(set(result) == {'ok'}, result.get('error', 'session_log_response_unavailable'))
        return result['ok']
    finally:
        # Reap the child even if response decoding or the pipe read failed.
        try: os.waitpid(pid, 0)
        except ChildProcessError: pass


def run(args):
    need(os.getuid() == os.geteuid(), 'session_log_owner')
    need(args.action == 'status' or args.yes != args.dry_run, 'session_log_confirmation_required')
    need(args.action != 'status' or not (args.yes or args.dry_run), 'session_log_status_readonly')
    need(args.retention_days is None or 1 <= args.retention_days <= 365, 'session_log_retention')
    if args.path is not None:
        need(args.connection is None, 'session_log_selection')
        return _perform(Path(args.path), args)
    if args.connection is not None:
        need(NAME.fullmatch(args.connection), 'session_log_connection')
        return _as_owner(*_slot(SLOTS / (args.connection + '.json')), args)
    # A single eligible existing slot is unambiguous. Never infer or create an
    # installation, session, backend account or log target from missing data.
    candidates = []
    paths = sorted(SLOTS.glob('*.json'))
    need(len(paths) <= 128, 'session_log_slot_bounds')
    for path in paths:
        backend, log = _slot(path)
        if os.getuid() in (0, backend['uid']):
            candidates.append((backend, log))
    need(len(candidates) == 1, 'session_log_connection_required')
    return _as_owner(*candidates[0], args)
