"""Installed ordinary-operator execution and explicit native access controller.

The operator keeps their own OS identity. This module never executes workload
argv, borrows a service identity, grants through root, or retries a dispatch.
Local receipts are non-authoritative references to the original native request.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack, contextmanager
import errno
import fcntl
from functools import partial
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
import unicodedata
import uuid



def _pin_package_imports():
    """Keep this entrypoint's siblings available through lazy operation scopes.

    -I still excludes cwd, PYTHONPATH and user site packages. Only this executing
    file's directory is admitted; a requested target release never selects code.
    Mixing sibling modules from another release in one interpreter fails closed.
    """
    package=Path(__file__).absolute().parent
    for sibling in package.glob('*.py'):
        if sibling.stem not in sys.modules:continue
        origin=getattr(sys.modules[sibling.stem],'__file__',None)
        if not isinstance(origin,str) or Path(origin).absolute()!=sibling:
            raise ValueError('package_module_conflict')
    location=str(package)
    sys.path[:]=[location,*[item for item in sys.path if item!=location]]
    return package


_PACKAGE=_pin_package_imports()

ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,95}\Z')
PROFILE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:/+-]{0,127}\Z')
DIGEST = re.compile(r'[0-9a-f]{64}\Z')
MAX_LOCAL_RESPONSE = 1048576
MAX_ACCESS_RECEIPT = 262144


def need(ok, code):
    if not ok:
        raise ValueError(code)


def canonical(value):
    from arch_gpt.configuration import native_canonical
    return native_canonical(value)


def identifier(value):
    need(isinstance(value, str) and ID.fullmatch(value) is not None, 'invalid_request_id')
    return value


def operator(config):
    uid = config['operator_uid']
    need(type(uid) is int and os.getuid() == os.geteuid() == uid > 0
         and config['authority']['uid'] == uid, 'operator_identity')
    return uid


def private_directory(path):
    """Check canonical owner-only receipts and the entire protected ancestry."""
    uid = os.getuid()
    need(uid == os.geteuid() and uid > 0 and path.is_absolute()
         and path.resolve(strict=True) == path, 'receipt_custody')
    for directory in [path, *path.parents]:
        info = directory.lstat()
        need(stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode)
             and info.st_uid in (0, uid) and info.st_mode & 0o022 == 0, 'receipt_custody')
        if directory == path:
            need(info.st_uid == uid and stat.S_IMODE(info.st_mode) == 0o700, 'receipt_custody')


class _PolicyReadScope:
    """Private same-process continuation of one full immutable-code check.

    This type lives in the imported client module, so facade.py running as
    __main__ and its imported sibling use the same type. No manifest, flag or
    serialized receipt can replace its live code scope. Mutable selection and
    qualification are reread at each consumer and before output.
    """
    def __init__(self, code, release, records):
        from release_closure import _InstalledCodeScope
        need(isinstance(code, _InstalledCodeScope), 'policy_read_scope_required')
        self._code = code
        self._release = release
        self._records = records
        self._closed = False

    def __reduce__(self):
        raise TypeError('policy_read_scope_not_serializable')

    def inputs(self):
        from facade import _checked_installed_selection
        need(not self._closed, 'policy_read_scope_closed')
        try:
            return _checked_installed_selection(self._code, self._release, self._records)
        except BaseException:
            self._closed = True
            raise


class _ExecutionScope:
    """Live full-code continuation, separate from readonly observations."""
    def __init__(self, code, release, records):
        from release_closure import _InstalledCodeScope
        need(isinstance(code, _InstalledCodeScope), 'execution_scope_required')
        self._code, self._release, self._records = code, release, records
        self._closed = False
        self._mutation_id = None

    def __reduce__(self):
        raise TypeError('execution_scope_not_serializable')

    def inputs(self, *, preparing_cancel=False):
        from facade import _checked_installed_selection
        need(not self._closed, 'execution_scope_closed')
        try:
            return _checked_installed_selection(self._code, self._release, self._records,
                                                preparing_cancel=preparing_cancel)
        except BaseException:
            self._closed = True
            raise


def _installed_context(*, execution, _policy_read=None, _execution=None, preparing_cancel=False):
    from facade import installed, control_session
    from install import System, file_bytes
    from release_closure import verify_installed_code
    from arch_gpt.configuration import decode
    if _execution is not None:
        need(execution and _policy_read is None and isinstance(_execution, _ExecutionScope),
             'execution_scope_required')
        locator, record, release, manifest = _execution.inputs(preparing_cancel=preparing_cancel)
    elif _policy_read is None:
        locator, record, release, manifest = installed()
    else:
        need(not execution and isinstance(_policy_read, _PolicyReadScope), 'policy_read_scope_required')
        locator, record, release, manifest = _policy_read.inputs()
    control_session(locator)
    role = locator['accounts']['operator']
    need(role == locator['accounts']['host'] and os.getuid() == os.geteuid() == role['uid'] > 0,
         'operator_identity')
    root = Path(locator['layout']['host_root'])
    system = System()
    system.allowed_owners = frozenset({0, role['uid']})
    config = {'schema': 'climax.operator-client/1', 'operator_uid': role['uid'],
              'authority': {'socket': str(Path(locator['layout']['authority_parent']) / 'operator.sock'), 'uid': role['uid']},
              'attempts': str(root / 'local-attempts')}
    if not execution:
        # Read-only administration works without an execution endpoint or writes.
        config['schema'] = 'climax.authority-client/1'
        if 'desired_view' in locator['layout']:
            config['desired_view'] = locator['layout']['desired_view']
        return config, None, None
    endpoint = decode(file_bytes(root / 'config/operator-execution.json', system,
                                 uid=role['uid'], mode=0o600))
    need(endpoint in [
        {'schema': 'climax.operator-execution-endpoint/1', 'socket': str(root / 'run/operator.sock'), 'uid': role['uid']},
        *[{'schema': 'climax.operator-execution-endpoint/2', 'socket': str(root / 'run/operator.sock'),
           'uid': role['uid'], 'submit_enabled': enabled} for enabled in (True, False)]
    ] and (endpoint.get('schema') != 'climax.operator-execution-endpoint/2'
           or type(endpoint.get('submit_enabled')) is bool), 'operator_endpoint_identity')
    config['broker'] = {'socket': endpoint['socket'], 'uid': role['uid']}
    ensure_attempts(config)
    # Both assets belong to the selected immutable manifest. No PATH override or
    # desired-configuration module name can choose executable code.
    rows = {row['path']: row for row in manifest['files']}
    node = manifest['runtime_node']['path']
    bridge = 'application/local-cli.mjs'
    for relative in [node, bridge]:
        need(relative in rows and rows[relative]['mode'] in (0o444, 0o555), 'local_cli_asset_missing')
        path = release / relative
        need(path.resolve() == path and path.is_file() and not path.is_symlink()
             and (_execution is not None or hashlib.sha256(path.read_bytes()).hexdigest() == rows[relative]['sha256']),
             'local_cli_asset_changed')
    if _execution is None:
        need(verify_installed_code(release, record['release']) == manifest, 'local_cli_release_changed')
    # In a live execution scope invoke() checks this selection again for
    # every dispatch, including later pages and cancellation after its wait.
    return config, release / node, release / bridge


def installed_authority_client():
    """Selected ordinary operator and native authority; no execution prerequisite."""
    return _installed_context(execution=False)[0]


def _policy_catalog_from_scope(context):
    """Exact facade-owned readonly continuation; direct entry stays fresh."""
    need(isinstance(context, _PolicyReadScope), 'policy_read_scope_required')
    config = _installed_context(execution=False, _policy_read=context)[0]
    from guided_access import catalog
    return catalog(config)


def installed_client(*, _execution=None, preparing_cancel=False):
    return _installed_context(execution=True, _execution=_execution, preparing_cancel=preparing_cancel)


def ensure_attempts(config):
    """Allocate the existing receipt directory only for an explicit operation."""
    operator(config)
    path = Path(config['attempts'])
    private_directory(path.parent)
    try:
        path.mkdir(mode=0o700)
    except FileExistsError:
        pass
    private_directory(path)
    # Retry this barrier even when a prior mkdir succeeded but its acknowledgment
    # was lost. A durable child alone cannot preserve an unsynced ancestor name.
    sync_directory(path.parent)
    return path


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


EXECUTION_RECEIPTS = frozenset(f'{name}.json' for name in
    ('intent', 'request', 'dispatch', 'result', 'failure', 'cancel', 'reference'))
EXECUTION_PUBLISHER = re.compile(r'\.(?:result|reference)-[a-f0-9-]{36}\.pending\Z')
EXECUTION_REFERENCE_NS = 60 * 60 * 1_000_000_000
EXECUTION_FAILURE_NS = 24 * EXECUTION_REFERENCE_NS
EXECUTION_CACHE_COUNT = 64
EXECUTION_CACHE_BYTES = 1024 * 1024


def prune_execution_receipts(root, now_ns):
    """Called with the execution journal lock. Access receipts have their own custody."""
    retained = []
    for path in root.iterdir():
        if not ID.fullmatch(path.name):
            continue
        meta = path.lstat()
        if not (stat.S_ISDIR(meta.st_mode) and meta.st_uid == os.getuid() and
                stat.S_IMODE(meta.st_mode) == 0o700):
            continue
        owned = {}
        for entry in path.iterdir():
            if entry.name not in EXECUTION_RECEIPTS and not EXECUTION_PUBLISHER.fullmatch(entry.name):
                continue
            info = entry.lstat()
            if stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o600:
                owned[entry.name] = info
        if not owned:
            # An interrupted mkdir may leave an empty reservation. Keep its
            # short recovery window; never remove an access receipt directory.
            if any(path.iterdir()):
                continue
            if now_ns - meta.st_ctime_ns < EXECUTION_REFERENCE_NS:
                retained.append((meta.st_ctime_ns, path, owned, 4096, False))
                continue
            retained.append((meta.st_ctime_ns, path, owned, 4096, True))
            continue
        # Age from the oldest original stage. A clock step backwards provides
        # no positive expiry evidence.
        stamps = [min(info.st_mtime_ns, info.st_ctime_ns) for info in owned.values()]
        since = min(stamps)
        ttl = EXECUTION_FAILURE_NS if set(owned) == {'failure.json'} else EXECUTION_REFERENCE_NS
        size = sum(max(info.st_size, info.st_blocks * 512) for info in owned.values()) + 4096
        pending = bool(owned.keys() & {'dispatch.json','cancel.json'})
        retained.append((since, path, owned, size, not pending and now_ns - since >= ttl))
    count = sum(not row[4] for row in retained)
    size = sum(row[3] for row in retained if not row[4])
    for _, path, owned, cost, expired in sorted(retained, key=lambda row: (row[0], row[1])):
        # The original send barrier is the only local locator until an exact
        # native lookup permits compaction. A pending cancel is also unresolved.
        # Pressure, expiry and failed acknowledgement cannot erase either.
        if owned.keys() & {'dispatch.json', 'cancel.json'}:
            continue
        if not expired and count <= EXECUTION_CACHE_COUNT and size <= EXECUTION_CACHE_BYTES:
            continue
        for name, expected in owned.items():
            entry = path / name
            try:
                current = entry.lstat()
            except FileNotFoundError:
                continue
            need((current.st_dev, current.st_ino) == (expected.st_dev, expected.st_ino), 'receipt_changed')
            entry.unlink()
        sync_directory(path)
        # Keep a directory that also holds an unrelated access or management receipt.
        if not any(path.iterdir()):
            try:
                path.rmdir()
            except OSError as exc:
                if exc.errno not in (errno.ENOENT, errno.ENOTEMPTY):
                    raise
            sync_directory(root)
        if not expired:
            count -= 1
            size -= cost
    return count, size


def _lock_receipts(fd, deadline, mode):
    while True:
        try:
            fcntl.flock(fd, mode | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            if time.monotonic() >= deadline:
                raise OSError(errno.EBUSY, 'local execution receipt lock is busy')
            time.sleep(0.02)


@contextmanager
def _receipt_lease(path, deadline, *, shared=False):
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1 and
             stat.S_IMODE(info.st_mode) == 0o600, 'receipt_custody')
        _lock_receipts(fd, deadline, fcntl.LOCK_SH if shared else fcntl.LOCK_EX)
        named = path.lstat()
        need((named.st_dev, named.st_ino) == (info.st_dev, info.st_ino), 'receipt_changed')
        yield fd
    finally:
        os.close(fd)


@contextmanager
def execution_receipt_lock(config, deadline, *, new_operation=None, cancel=False):
    root = ensure_attempts(config)
    # Serialize normal writers and cancellation independently. Both inherit
    # the original journal lease. Only exclusive ownership permits pruning
    # or checking space for a new intent. Never wait on a bridge to cancel.
    lane = '.execution-cancel.lock' if cancel else '.execution-normal.lock'
    with _receipt_lease(root / lane, deadline) as control, _receipt_lease(
            root / '.execution.lock', deadline, shared=cancel) as journal:
        if cancel:
            # Cancellation never allocates an original slot. A shared journal
            # lease already excludes pruning. Converting it to exclusive would
            # drop that protection and charge unrelated history to the stop.
            need(new_operation is None, 'invalid_request')
            yield control, journal
            return

        def maintain():
            try:
                fcntl.flock(journal, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return
            return prune_execution_receipts(root, time.time_ns())

        usage = maintain()
        if new_operation is not None and not (root / identifier(new_operation)).exists():
            need(usage is not None and usage[0] < EXECUTION_CACHE_COUNT and
                 usage[1] < EXECUTION_CACHE_BYTES, 'local_receipt_capacity')
        # Conversion can drop the prior lease even on failure. Acquire
        # shared ownership explicitly before starting either bridge.
        _lock_receipts(journal, deadline, fcntl.LOCK_SH)
        try:
            yield control, journal
        finally:
            maintain()


def receipt_bytes(path, *, links=(1,)):
    """Read bounded, stable owner-private bytes without trusting a cache."""
    private_directory(path.parent)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink in links
             and stat.S_IMODE(info.st_mode) == 0o600 and info.st_size <= MAX_ACCESS_RECEIPT, 'receipt_custody')
        raw = os.read(fd, MAX_ACCESS_RECEIPT + 1); after = os.fstat(fd)
        need(len(raw) == info.st_size and (info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_nlink) ==
             (after.st_size, after.st_mtime_ns, after.st_ctime_ns, after.st_nlink), 'receipt_changed')
        return raw, info
    finally:
        os.close(fd)


def published_receipt(path):
    """Read a complete publication without changing an interrupted boundary.

    Two links are accepted only for the exact digest-named publisher twin in
    this private directory. Foreign links are never reviewable or repairable.
    """
    raw, info = receipt_bytes(path, links=(1, 2)); publisher = None
    if info.st_nlink == 2:
        prefix = '.' + path.name + '.' + hashlib.sha256(raw).hexdigest() + '.'
        candidates = []
        for candidate in path.parent.iterdir():
            if candidate.name.startswith(prefix) and re.fullmatch(r'[0-9a-f]{32}\.pending', candidate.name[len(prefix):]):
                meta = candidate.lstat()
                if stat.S_ISREG(meta.st_mode) and (meta.st_dev, meta.st_ino) == (info.st_dev, info.st_ino):
                    candidates.append(candidate)
        need(len(candidates) == 1, 'receipt_custody')
        publisher = candidates[0]
    return raw, info, publisher


def recover_pending(path):
    """Explicitly finish only a known complete publisher's hardlink boundary.

    A final name is linked only after its complete bytes were synced. Unknown
    hardlinks, partial final bytes and foreign publisher names are preserved.
    """
    raw, info, publisher = published_receipt(path)
    if publisher is not None:
        publisher.unlink()
    # Repeating both barriers also recovers a lost directory acknowledgment.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        now = os.fstat(fd)
        need((now.st_dev, now.st_ino, now.st_nlink) == (info.st_dev, info.st_ino, 1), 'receipt_changed')
        os.fsync(fd)
    finally:
        os.close(fd)
    sync_directory(path.parent)
    return raw


def save(path, value):
    """Crash-safe immutable publication in the existing private attempt.

    No native send can observe an empty/truncated final intent. Interrupted
    private publishers remain as evidence; an exact approved retry may publish
    identical bytes but can never replace an existing or foreign final object.
    """
    private_directory(path.parent)
    raw = canonical(value); need(len(raw) <= MAX_ACCESS_RECEIPT, 'receipt_limit')
    if path.exists() or path.is_symlink():
        existing, _ = receipt_bytes(path, links=(1, 2))
        need(existing == raw, 'receipt_conflict')
        recover_pending(path)
        return
    temporary = path.with_name('.' + path.name + '.' + hashlib.sha256(raw).hexdigest() + '.' + uuid.uuid4().hex + '.pending')
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        offset = 0
        while offset < len(raw):
            wrote = os.write(fd, raw[offset:]); need(wrote > 0, 'receipt_write_failed'); offset += wrote
        os.fsync(fd)
        try:
            os.link(temporary, path, follow_symlinks=False)
        except FileExistsError:
            existing, _ = receipt_bytes(path, links=(1, 2)); need(existing == raw, 'receipt_conflict')
            # A competing complete identical publisher owns the final name.
            # Our private temporary is harmless and intentionally preserved.
        recover_pending(path)
    finally:
        os.close(fd)


_CANCEL_PROCESSING = object()


def _run_bridge(argv, *, input, timeout, cancel_deadline, cancel_id=None, **options):
    if cancel_deadline is None:
        return subprocess.run(argv, input=input, timeout=timeout, **options)
    # subprocess.run starts its timeout only after Popen. Process creation
    # can consume a material part of a contested three-second control wait.
    if cancel_id:
        # Pass one absolute bound. The caller still waits at most three
        # seconds. No workload, credential or socket timeout is extended.
        options['env'] = dict(options['env'], CLIMAX_CANCEL_BY_MS=str(int((cancel_deadline + 7) * 1000)))
    with ExitStack() as stack:
        child = stack.enter_context(subprocess.Popen(argv, stdin=subprocess.PIPE, **options))
        try:
            remaining = cancel_deadline - time.monotonic()
            if remaining <= 0:
                child.kill()
                return None  # No request bytes were supplied.
            # Reserve room for cold verification and the closing custody
            # checks. No second request is sent, even on a lost reply.
            marker = ('lookup ' + cancel_id + '\n').encode() if cancel_id else None
            waits = [remaining] if not marker else [min(2, remaining), None]
            for wait in waits:
                try:
                    if wait is None:
                        # Continue reading the same pipes without writing
                        # stdin again. Reserve time for final scope checks.
                        out, err = child.communicate(timeout=max(0, cancel_deadline-time.monotonic()-.2))
                    else:
                        out, err = child.communicate(input, timeout=wait)
                    break
                except subprocess.TimeoutExpired as expired:
                    if (marker and expired.stderr == marker and not expired.output
                            and child.poll() is None):
                        # The one-shot bridge is resolving this original.
                        # Its inherited locks protect it after we exit.
                        from threading import Thread
                        closer = stack.pop_all()
                        try:
                            Thread(target=closer.close, daemon=True).start()
                        except RuntimeError:
                            child.kill()
                            closer.close()
                            raise expired
                        return _CANCEL_PROCESSING
                    if wait is None or wait >= remaining:
                        raise
            if time.monotonic() > cancel_deadline:
                raise subprocess.TimeoutExpired(argv, timeout)
            return subprocess.CompletedProcess(argv, child.returncode, out, err)
        except BaseException:
            child.kill()
            raise


def invoke(config, node, bridge, request, *, _execution=None, deadline=None):
    if deadline is None:
        deadline = time.monotonic() + (3 if request['action'] == 'cancel' else 35)
    operator(config)
    payload = canonical({'configuration': config, **request})
    need(len(payload) <= MAX_LOCAL_RESPONSE, 'local_cli_request_limit')
    operation_id = request.get('command', {}).get('request_id', request.get('operation_id'))
    files = request['action']=='files'
    if files:
        operation_id=request['file']['request_id']
    mutation = (request['action'] in ('run', 'cancel') or 'delivery_ack' in request
                or files and request['file']['op'] in ('create','replace','delete'))
    if _execution is not None:
        need(isinstance(_execution, _ExecutionScope), 'execution_scope_required')
        if request['action'] == 'cancel':
            need(not _execution._closed, 'execution_scope_closed')
            _execution._code._live()
        else:
            # Normal leases may prune receipts before yielding.
            _execution.inputs()
    attempted = False
    try:
        # Inherit the user's own UID/GID. Workload argv is data on private stdin.
        with execution_receipt_lock(config, deadline,
                new_operation=operation_id if request['action']=='run' else None,
                cancel=request['action']=='cancel') as leases:
            if _execution is not None and request['action'] == 'cancel':
                _execution.inputs()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise OSError(errno.EBUSY, 'local execution receipt lock is busy')
            if mutation and _execution is not None:
                # A lost reply after this point cannot establish no effect.
                _execution._mutation_id = operation_id
            attempted = True
            # Keep the same open-file lease in the bridge if this parent dies.
            completed = _run_bridge([str(node), '--max-old-space-size=128', str(bridge)], input=payload,
                cancel_deadline=deadline if request['action']=='cancel' else None,
                cancel_id=operation_id if request['action']=='cancel' else None,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=remaining, close_fds=True, pass_fds=leases,
                env={'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'LC_ALL': 'C.UTF-8'})
            if completed is _CANCEL_PROCESSING:
                return {'error':'cancel_processing', 'operation_id':operation_id, 'recovery':'query_original_retry',
                        'guidance':'Local cancellation is still processing. Authorization and termination are unconfirmed. '
                                   'Query the original ID with climax operation status. Do not resubmit.'}
            if completed is None:
                return {'error':'local_cli_busy', 'operation_id':operation_id}
    except subprocess.TimeoutExpired:
        return transport_failure(operation_id, mutation)
    except (OSError, ValueError) as exc:
        if attempted and mutation:
            return transport_failure(operation_id, True)
        if isinstance(exc,ValueError):
            raise
        if exc.errno == errno.EBUSY:
            return {'error':'local_cli_busy', **({'operation_id':operation_id} if operation_id else {})}
        return {'error': 'local_cli_unavailable', **({'operation_id': operation_id} if operation_id else {})}
    try:
        need(len(completed.stdout) <= MAX_LOCAL_RESPONSE and len(completed.stderr) <= 65536,
             'local_cli_response_limit')
        def unique(pairs):
            result = {}
            for key, value in pairs:
                need(key not in result, 'duplicate_key')
                result[key] = value
            return result
        result = json.loads(completed.stdout, object_pairs_hook=unique,
                            parse_constant=lambda _: (_ for _ in ()).throw(ValueError('invalid_number')))
        need(isinstance(result, dict) and ('ok' in result) != ('error' in result), 'local_cli_response')
        canonical(result)
        if 'ok' in result:
            need(set(result) == {'ok'} and isinstance(result['ok'], dict) and completed.returncode == 0
                 and (result['ok'].get('request_id')==request['file'].get('original',operation_id) if files
                      else operation_id is None or result['ok'].get('operation_id')==operation_id),
                 'local_cli_response')
        else:
            need(set(result) <= {'error', 'operation_id', 'recovery'} and completed.returncode == 2
                 and result['error'] != 'cancel_processing'
                 and isinstance(result['error'], str) and re.fullmatch(r'[a-z_]{1,80}', result['error'])
                 and result.get('operation_id', operation_id) == operation_id, 'local_cli_response')
        return result
    except (ValueError, UnicodeError, TypeError, RecursionError):
        # A killed client or malformed/lost acknowledgement proves no failure of
        # a mutation. Retain the displayed original ID and never invoke again.
        return transport_failure(operation_id, mutation)


def transport_failure(operation_id, mutation):
    return {'error': 'outcome_unknown' if mutation else 'local_cli_response',
            **({'operation_id': operation_id} if operation_id else {}),
            'guidance': 'Query the original ID with climax operation status. No automatic resubmission was attempted.'}


def profile_review(name, profile):
    return {'profile': name, 'principal': profile['identity']['principal'], 'host': profile['target'],
            'workspace': profile['workspace'], 'workspace_identity': profile['identity']['workspace'],
            'run_as': profile['identity']['run_as'], 'bounds': profile['bounds'], 'validity': profile['validity'],
            'command_timeout_ms': profile['timeout_ms']}


def show_review(review, prompt):
    print(prompt, file=sys.stderr)
    print(json.dumps(review, indent=2, sort_keys=True), file=sys.stderr)
    print('Grants standing execution within these native bounds, identity and inventory reads, '
          'and status, output and cancellation of your own operations on this host. '
          'Validity and current native host limits still apply.', file=sys.stderr)


def approve(input_fn):
    print('Authorize these rights? [y/N] ', file=sys.stderr, end='', flush=True)
    try:
        return input_fn('').strip().lower() in ('y', 'yes')
    except EOFError:
        return False


def management_result(result, intent):
    """Bind a native historical receipt to this exact actor, mutation and CAS."""
    body = intent['request']
    digest = hashlib.sha256(canonical({'schema': 'climax.management-request/1',
                                      'kind': 'mutation', 'body': body['mutation']})).hexdigest()
    need(isinstance(result, dict) and set(result) == {'schema', 'actor', 'request_id', 'change_digest',
            'expected_revision', 'committed_revision', 'object_ids'}
         and result['schema'] == 'climax.management-result/1'
         and result['actor'] == intent['review']['principal']['principal_id']
         and result['request_id'] == body['request_id'] and result['change_digest'] == digest
         and type(result['expected_revision']) is int and result['expected_revision'] == body['expected_revision']
         and type(result['committed_revision']) is int
         and result['committed_revision'] == body['expected_revision'] + 1
         and isinstance(result['object_ids'], list) and all(isinstance(i, str) for i in result['object_ids']),
         'management_receipt_mismatch')
    return result


def send_access(client, intent, path):
    rid = intent['request']['request_id']
    received = False
    try:
        result = client.request(intent['request'])
        received = True
        management_result(result, intent)
        save(path / 'access-result.json', {'schema': 'climax.local-access-result/1', 'result': result})
        return {'request_id': rid, 'authorized': True, 'state': 'committed', 'result': result}
    except Exception as exc:
        code = getattr(exc, 'code', 'outcome_unknown')
        if received or code in ('invalid_response', 'invalid_json', 'duplicate_key', 'invalid_number', 'configuration_object_required'):
            code = 'outcome_unknown'
        return {'error': code, 'request_id': rid,
                'guidance': 'Use climax access status ' + rid + '. A missing receipt does not authorize a replacement request.'}


def authorize_profile(config, name, *, yes=False, request_id=None, input_fn=input):
    """Shared setup/CLI review over existing native CAS; no Python policy engine."""
    from arch_gpt.configuration import ControlClient
    operator(config)
    need(isinstance(name, str) and PROFILE.fullmatch(name) is not None, 'invalid_profile')
    rid = identifier(request_id) if request_id is not None else 'access-' + uuid.uuid4().hex
    root = Path(config['attempts'])
    if root.exists() or root.is_symlink():
        private_directory(root)
    path = root / rid
    # Re-entering authorize never becomes a silent replay, even after a crash.
    if path.exists() or path.is_symlink():
        return {'error': 'access_attempt_exists', 'request_id': rid,
                'guidance': 'Use climax access status ' + rid + ' or explicitly review climax access resume ' + rid + '.'}
    client = ControlClient(Path(config['authority']['socket']))
    current = client.inspect()
    managed = current.get('configuration')
    need(managed is not None and name in managed['desired']['profiles'], 'config_profile')
    profile = managed['desired']['profiles'][name]
    review = profile_review(name, profile)
    show_review(review, 'Authorize this native execution profile?')
    if not yes and not approve(input_fn):
        return {'cancelled': True}
    body = {'command': 'manage', 'request_id': rid, 'expected_revision': current['revision'],
            'mutation': {'operation': 'authorize_profile', 'profile': name,
                         'profile_sha256': hashlib.sha256(canonical(profile)).hexdigest()}}
    intent = {'schema': 'climax.local-access-attempt/1', 'authority': config['authority'],
              'request': body, 'review': review}
    # Persist the exact revision, reviewed body and route before the first send.
    ensure_attempts(config)
    path.mkdir(mode=0o700)
    sync_directory(root)
    save(path / 'access-intent.json', intent)
    print('Access request ' + rid, file=sys.stderr, flush=True)
    return send_access(client, intent, path)


def access_intent(config, request_id):
    from arch_gpt.configuration import decode
    operator(config)
    identifier(request_id)
    root = Path(config['attempts'])
    path = root / request_id
    private_directory(root)
    private_directory(path)
    fd = os.open(path / 'access-intent.json', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1
             and stat.S_IMODE(info.st_mode) == 0o600 and info.st_size <= MAX_ACCESS_RECEIPT, 'receipt_custody')
        raw = os.read(fd, MAX_ACCESS_RECEIPT + 1)
        after = os.fstat(fd)
        need(len(raw) == info.st_size and (info.st_size, info.st_mtime_ns, info.st_ctime_ns) ==
             (after.st_size, after.st_mtime_ns, after.st_ctime_ns), 'receipt_changed')
    finally:
        os.close(fd)
    intent = decode(raw)
    body = intent.get('request')
    review = intent.get('review')
    need(isinstance(body, dict) and isinstance(review, dict), 'receipt_invalid')
    mutation = body.get('mutation')
    need(isinstance(mutation, dict) and set(review) == {'profile', 'principal', 'host', 'workspace',
         'workspace_identity', 'run_as', 'bounds', 'validity', 'command_timeout_ms'}
         and isinstance(review['principal'], dict) and isinstance(review['principal'].get('principal_id'), str),
         'receipt_invalid')
    need(set(intent) == {'schema', 'authority', 'request', 'review'}
         and intent['schema'] == 'climax.local-access-attempt/1'
         and set(body) == {'command', 'request_id', 'expected_revision', 'mutation'}
         and body['request_id'] == request_id and body['command'] == 'manage'
         and type(body['expected_revision']) is int and 0 <= body['expected_revision'] < 9007199254740991
         and set(mutation) == {'operation', 'profile', 'profile_sha256'}
         and mutation['operation'] == 'authorize_profile'
         and isinstance(mutation['profile'], str) and PROFILE.fullmatch(mutation['profile']) is not None
         and isinstance(mutation['profile_sha256'], str) and DIGEST.fullmatch(mutation['profile_sha256']) is not None
         and intent['review']['profile'] == mutation['profile'] and canonical(intent) == raw, 'receipt_invalid')
    need(intent['authority'] == config['authority'], 'original_route_unavailable')
    return intent, path


def access_status(config, request_id):
    """Read-only historical commit status; this does not claim current grants."""
    from arch_gpt.configuration import ControlClient
    intent, _ = access_intent(config, request_id)
    result = ControlClient(Path(config['authority']['socket'])).request(
        {'command': 'management_receipt', 'request_id': request_id})
    need(isinstance(result, dict) and set(result) == {'revision', 'result'}
         and type(result['revision']) is int and result['revision'] >= 0, 'management_receipt_mismatch')
    if result['result'] is not None:
        management_result(result['result'], intent)
        need(result['revision'] >= result['result']['committed_revision'], 'management_receipt_mismatch')
    return {'request_id': request_id, 'authorized': result['result'] is not None,
            'state': 'committed' if result['result'] is not None else 'no_receipt_observed', 'receipt': result}


def resume_access(config, request_id, *, yes=False, input_fn=input):
    """Explicit replay of the original reviewed request; never regenerates CAS."""
    from arch_gpt.configuration import ControlClient
    identifier(request_id)
    sync_directory(ensure_attempts(config))
    recover_pending(Path(config['attempts']) / request_id / 'access-intent.json')
    intent, path = access_intent(config, request_id)
    found = access_status(config, request_id)
    if found['authorized']:
        return found
    client = ControlClient(Path(config['authority']['socket']))
    current = client.inspect()
    profile = (current.get('configuration') or {}).get('desired', {}).get('profiles', {}).get(intent['request']['mutation']['profile'])
    if current['revision'] != intent['request']['expected_revision'] or profile is None or \
            hashlib.sha256(canonical(profile)).hexdigest() != intent['request']['mutation']['profile_sha256']:
        return {'error': 'revision_conflict', 'request_id': request_id,
                'guidance': 'Review the current profile with access authorize-profile; this attempt was not replayed.'}
    need(profile_review(intent['request']['mutation']['profile'], profile) == intent['review'], 'receipt_invalid')
    show_review(intent['review'], 'Resume the original reviewed authorization ' + request_id + '?')
    if not yes and not approve(input_fn):
        return {'cancelled': True, 'request_id': request_id}
    return send_access(client, intent, path)


def parser():
    p = argparse.ArgumentParser(prog='climax', description=__doc__)
    sub = p.add_subparsers(dest='area', required=True)
    files = sub.add_parser('files', help='Use the separately granted managed directory')
    files.add_argument('--profile', default='default')
    files.add_argument('--json', action='store_true')
    modes = files.add_subparsers(dest='action', required=True)
    for mode in ('list', 'read', 'create', 'replace', 'delete', 'status'):
        cmd = modes.add_parser(mode, description='Create and replace read up to 16384 bytes from standard input.')
        if mode == 'list':
            cmd.add_argument('--prefix', default='')
            cmd.add_argument('--after', default='')
        elif mode == 'status':
            cmd.add_argument('original', type=identifier)
        else:
            cmd.add_argument('name')
        if mode in ('replace', 'delete'):
            cmd.add_argument('--expected', required=True, help='Version returned by read or list')
        if mode in ('create','replace','delete'):
            cmd.add_argument('--request-id', type=identifier)
    run = sub.add_parser('run', description='Start one command. Keep its operation ID to check or collect the result.',
                         epilog='Example  climax run --shell "printf hello"')
    run.add_argument('--profile', default='default')
    run.add_argument('--request-id')
    run.add_argument('--json', action='store_true')
    run.add_argument('--timeout-ms', type=int)
    run.add_argument('--env', action='append', default=[], metavar='NAME=VALUE',
                     help='Explicit literal invocation environment; repeat for unique names. No expansion or ambient inheritance.')
    modes=run.add_mutually_exclusive_group()
    modes.add_argument('--shell', action='store_true',
                     help='Use the selected native profile shell for a command string; no local shell or PATH fallback.')
    modes.add_argument('--script', action='store_true',
                       help='Execute literal source text with an explicitly selected measured interpreter; use -- before source and script arguments.')
    run.add_argument('--interpreter', help='Existing measured interpreter path; required only with --script. No PATH or role inference.')
    run.add_argument('argv', nargs=argparse.REMAINDER,
                     help='Executable and arguments; --shell: command string and shell -c arguments; --script: literal source text and script arguments.')
    operation = sub.add_parser('operation', description='Follow an original command without submitting it again.')
    operation.add_argument('action', choices=['status', 'collect', 'cancel', 'list', 'generation'])
    operation.add_argument('operation_id', nargs='?', metavar='ID', help='Required for status, collect and cancel')
    operation.add_argument('--cursor', type=int, help='Read one page at this cursor. Plain collect reads available output through EOF.')
    operation.add_argument('--ack-receipt', help='Confirm receipt of a complete successful result at its final cursor.')
    operation.add_argument('--json', action='store_true')
    operation.add_argument('--profile', default='default')
    access = sub.add_parser('access')
    access.add_argument('action', nargs='?', default='menu', choices=['menu', 'authorize-profile', 'status', 'resume'])
    access.add_argument('profile_or_id', nargs='?')
    access.add_argument('--yes', action='store_true')
    access.add_argument('--request-id')
    access.add_argument('--json', action='store_true')
    for name in ('users', 'policy'):
        area = sub.add_parser(name)
        area.add_argument('--json', action='store_true')
    session = sub.add_parser('session')
    logs = session.add_subparsers(dest='session_area', required=True).add_parser('logs')
    logs.add_argument('action', choices=['status', 'clear', 'repair'])
    select = logs.add_mutually_exclusive_group()
    select.add_argument('--connection', help='Existing installed connection; uses its backend OS owner.')
    select.add_argument('--path', help='Explicit .diagnostics log owned by the current OS user.')
    confirm = logs.add_mutually_exclusive_group()
    confirm.add_argument('--dry-run', action='store_true')
    confirm.add_argument('--yes', action='store_true')
    logs.add_argument('--retention-days', type=int,
                      help='Retention for this inspection/repair (1–365); does not change native configuration.')
    logs.add_argument('--json', action='store_true')
    return p


def write_output(stream, data):
    if stream.isatty():
        # Workload output must not issue terminal control/clipboard commands.
        text = data.decode('utf-8', errors='replace')
        stream.write(''.join(c if c in '\n\t' or unicodedata.category(c) not in ('Cc', 'Cf', 'Cs')
                             else ('\\x%02x' % ord(c) if ord(c) < 256 else '\\u%04x' % ord(c)) for c in text))
        stream.flush()
    elif hasattr(stream, 'buffer'):
        stream.buffer.write(data)
        stream.buffer.flush()
    else:
        stream.write(data.decode('utf-8', errors='replace'))


def collect_available(request, fetch):
    """Walk the original from zero. Keep exact bytes across UTF-8 boundaries.

    The broker checks each control. This client checks continuity *between*
    authorized pages and never sends a delivery acknowledgement by itself.
    """
    streams = {'stdout': bytearray(), 'stderr': bytearray()}
    binding = None
    cursor = 0
    while True:
        result = fetch({**request, 'cursor': cursor})
        value = result.get('ok', {})
        if 'error' in result or value.get('unresolved'):
            return result, streams
        page = value.get('output')
        need(value.get('operation_id') == request['operation_id'] and isinstance(value.get('owner'),dict)
             and value.get('cursor') == cursor and type(value['cursor']) is int, 'collection_binding')
        receipt = value.get('receipt')
        settlement = value.get('settlement')
        if receipt is not None:
            need(receipt.get('owner') == value['owner'] and isinstance(receipt.get('attempt_id'),str),
                 'collection_binding')
            if settlement is not None:
                need(settlement.get('owner') == value['owner']
                     and settlement.get('attempt_id') == receipt['attempt_id'], 'collection_binding')
        current = canonical([value['owner'], value.get('initiator'), value.get('plan'), receipt])
        if binding is None:
            binding = current
        need(binding == current, 'collection_binding')
        if page is None:
            return result, streams
        need(type(page['cursor']) is int and page['cursor'] == cursor and type(page['eof']) is bool
             and type(page['next_cursor']) is int, 'collection_cursor')
        for name, data in streams.items():
            encoded = page[name+'_hex']
            need(isinstance(encoded,str) and re.fullmatch('(?:[0-9a-f]{2})*',encoded)
                 and len(data)+len(encoded)//2 <= 65536, 'collection_bounds')
            data.extend(bytes.fromhex(encoded))
        advanced = bool(page['stdout_hex'] or page['stderr_hex'])
        need(page['next_cursor'] == cursor + int(advanced), 'collection_cursor')
        if page['eof']:
            if receipt is not None:
                for name, data in streams.items():
                    commitment = receipt[name]
                    need(type(commitment['retained_bytes']) is int and commitment['retained_bytes']==len(data)
                         and commitment['digest']==hashlib.sha256(data).hexdigest(), 'collection_output_incomplete')
            return result, streams
        # A running receipt may advance before the next read. End this walk
        # at its proven page instead of joining different evidence snapshots.
        if not advanced or (receipt is not None and receipt.get('facts', {}).get('output') == 'unknown'):
            return result, streams
        cursor = page['next_cursor']


def report_refusal(result, as_json):
    # Preserve the complete original request and guidance for uncertain delivery.
    if not as_json and set(result) == {'error'}:
        message = {
            'command_required': 'Supply a command. See climax run --help.',
            'operation_id_required': 'Use the original operation ID with status, collect or cancel. Find it with climax operation list.',
            'invalid_cursor': 'Use a nonnegative --cursor with climax operation collect.',
            'script_interpreter_required': 'Use --script with --interpreter and its absolute path.',
            'interpreter_requires_script': 'Use --interpreter only with --script.',
            'invalid_environment': 'Pass each variable once as --env NAME=VALUE.',
            'native_control_owner_required': 'Run this command as the installed CLImax operator.',
        }.get(result['error'])
        if message:
            print(message, file=sys.stderr)
            return
    print(json.dumps(result, sort_keys=True), file=sys.stdout if as_json else sys.stderr)


def render(result, args):
    if args.json:
        print(json.dumps(result, sort_keys=True))
        return
    if 'error' in result:
        identifier = result.get('operation_id', result.get('request_id', ''))
        print((identifier + ': ' if identifier else '') + str(result['error']), file=sys.stderr)
        if result.get('guidance'):
            print(result['guidance'], file=sys.stderr)
        elif identifier and args.area != 'files':
            print('Use climax ' + ('access' if args.area == 'access' else 'operation') + ' status ' + identifier +
                  ' to query the original attempt.', file=sys.stderr)
        return
    value = result.get('ok', result)
    if args.area == 'files':
        if args.action == 'read':
            print('Version ' + value['version'], file=sys.stderr)
            write_output(sys.stdout, bytes.fromhex(value['content_hex']))
        else:
            print(json.dumps(value, sort_keys=True))
        return
    diagnostic = ''
    if value.get('schema') == 'climax.command-diagnostic/1':
        diagnostic = value['reason']
        if type(value.get('exit_code')) is int:
            diagnostic += ' (exit code ' + str(value['exit_code']) + ')'
        if value.get('truncated') is True:
            print('Warning: output was truncated. Only the retained bytes are available.', file=sys.stderr)
    owner = value.get('owner') or value.get('acknowledgement',{}).get('owner')
    if isinstance(owner,dict) and owner.get('operation_id') and not owner.get('unresolved'):
        print('Original owner ' + json.dumps(owner,sort_keys=True,separators=(',',':')),file=sys.stderr)
    if value.get('receipt_warning'):
        print('Local result receipt unavailable or untrusted; preserved existing bytes and queried the original native retry. '
              'No resubmission was attempted.', file=sys.stderr)
    if value.get('cancelled'):
        print('Authorization cancelled.')
        return
    if args.area == 'access':
        print(value['request_id'] + ': ' + ('change committed (historical receipt)' if value.get('authorized') or value.get('linked') else 'change incomplete; inspect original request'))
    elif args.area == 'run':
        if value.get('repeated'):
            reason = value['owner'].get('reason', 'original owner recorded')
            print(value['operation_id'] + ': ' + reason + '; no resubmission')
        else:
            print(value['operation_id'] + ': accepted; completion not yet observed')
            if isinstance(value.get('effective_limits'), dict):
                print('Effective execution limits: ' + json.dumps(value['effective_limits'], sort_keys=True), file=sys.stderr)
            if type(value.get('deadline_ms')) is int:
                print('Execution deadline (UTC epoch milliseconds): ' + str(value['deadline_ms']), file=sys.stderr)
        print('Check with climax operation status ' + value['operation_id'],file=sys.stderr)
    elif args.action == 'list':
        print('\n'.join(value['operations']) or 'No local operation receipts.')
    elif value.get('unresolved'):
        print(value['operation_id'] + ': ' + value['reason'] + '; no resubmission')
        if value.get('submission_error') == 'local_execution_disabled':
            print('Local execution was disabled at submission.', file=sys.stderr)
        if value.get('submission_error') == 'physical_owner_busy':
            print('The original submission found the execution slot occupied.', file=sys.stderr)
        if value.get('submission_error') == 'capacity_refused':
            print('The original submission received a capacity refusal.', file=sys.stderr)
    elif args.action == 'cancel':
        print(value['operation_id'] + ': cancellation acknowledged; termination not yet proven')
        print('Check with climax operation status ' + value['operation_id'],file=sys.stderr)
    elif args.action == 'generation':
        print(value['execution_generation'])
    elif args.action == 'collect':
        if diagnostic:
            print('Retained diagnostic: ' + diagnostic, file=sys.stderr)
        output = value.get('output')
        streams = getattr(args,'collected',None)
        if streams is not None or output is not None:
            for name, stream in [('stdout', sys.stdout), ('stderr', sys.stderr)]:
                write_output(stream, bytes(streams[name]) if streams is not None else bytes.fromhex(output[name+'_hex']))
        if output is None:
            if value.get('plan') and not (value.get('settlement') or {}).get('terminal'):
                print('Output pending at cursor ' + str(value['cursor']) + '. Collect the same operation again.', file=sys.stderr)
            else:
                print('No retained output is available.', file=sys.stderr)
        else:
            print('Cursor ' + str(output['next_cursor']) + ('; end of output' if output['eof'] else '; more may be available'), file=sys.stderr)
            if (output['eof'] and streams is not None and (value.get('settlement') or {}).get('terminal') is True
                    and value['settlement'].get('outcome') == 'success' and value.get('receipt')):
                print('Receipt digest ' + hashlib.sha256(canonical(value['receipt'])).hexdigest(), file=sys.stderr)
        settlement = value.get('settlement') or {}
        facts = (value.get('receipt') or {}).get('facts') or settlement.get('facts') or {}
        if settlement or facts:
            print('Execution ' + json.dumps({'outcome': settlement.get('outcome','outcome_unknown'),
                'terminal':settlement.get('terminal'), **{k:facts.get(k) for k in
                ('exit','command_exit_codes','truncated','cleanup','cancel')}},sort_keys=True),file=sys.stderr)
    else:
        print(value['operation_id'] + ': ' + json.dumps(value['outcome'], sort_keys=True) +
              ('; terminal' if value['terminal'] else '; not terminal') +
              ('; cancellation requested' if value['cancel_requested'] else '') +
              ('; ' + diagnostic if diagnostic else ''))


def file_guidance(original):
    return ('Check the original with climax files status ' + original +
            ' using the same profile. A missing receipt does not prove absence. Do not resubmit.')


def file_request(args, stream):
    file = {'op':args.action,'request_id':getattr(args,'request_id',None) or 'file-'+uuid.uuid4().hex}
    for key in ('name','prefix','after','original','expected'):
        if hasattr(args,key):
            file[key] = getattr(args,key)
    for key in ('name','prefix','after'):
        if key in file and (key == 'name' or file[key]):
            need(re.fullmatch(r'[A-Za-z0-9_-][A-Za-z0-9_.-]{0,127}',file[key]), 'invalid_file_name')
    if 'expected' in file:
        need(re.fullmatch('[0-9a-f]{64}', file['expected']), 'invalid_file_version')
    if args.action in ('create','replace'):
        data = stream.read(16385)
        need(len(data)<=16384, 'file_too_large')
        file['content_hex']=data.hex()
    return file


def main(arguments=None, *, _execution=None):
    args = parser().parse_args(arguments)
    try:
        need(_execution is None or args.area in ('run', 'operation', 'files') and isinstance(_execution, _ExecutionScope),
             'execution_scope_required')
        call = invoke if _execution is None else partial(invoke, _execution=_execution,
            deadline=time.monotonic()+(3 if getattr(args,'action',None)=='cancel' else 35))
        if args.area == 'session':
            from arch_gpt.session_logs_cli import run as maintain_logs
            result = maintain_logs(args)
            print(json.dumps(result, sort_keys=True))
            return 0
        if args.area in ('users', 'policy') or args.area == 'access' and args.action == 'menu':
            from guided_access import main_menu, catalog
            config = installed_authority_client()
            if args.json:
                print(json.dumps(catalog(config), sort_keys=True))
                return 0
            return main_menu(config, area=args.area)
        if args.area == 'access':
            config = installed_authority_client()
            need(args.profile_or_id is not None, 'profile_or_request_required')
            need(args.action == 'authorize-profile' or args.request_id is None, 'request_id_not_applicable')
            need(args.action != 'status' or not args.yes, 'yes_not_applicable')
            if args.action == 'authorize-profile':
                result = authorize_profile(config, args.profile_or_id, yes=args.yes, request_id=args.request_id)
            elif args.action == 'status':
                from guided_access import status_any
                result = status_any(config, args.profile_or_id)
            else:
                from guided_access import resume_any
                result = resume_any(config, args.profile_or_id, yes=args.yes)
        elif args.area == 'files':
            config, node, bridge = installed_client(_execution=_execution)
            file = file_request(args, getattr(sys.stdin,'buffer',sys.stdin))
            if args.action in ('create','replace','delete'):
                print('File request ' + file['request_id'], file=sys.stderr, flush=True)
            result = call(config,node,bridge,{'action':'files', 'profile':args.profile, 'file':file})
            if 'error' in result:
                result.pop('operation_id',None)
                result['request_id'] = file['request_id']
                if result['error'] in ('file_unconfirmed','outcome_unknown'):
                    result['guidance'] = file_guidance(file.get('original',file['request_id']))
                elif args.action in ('create','replace','delete'):
                    result['guidance'] = 'Check file permissions and the current version before making a new request.'
        elif args.area == 'run':
            argv = args.argv[1:] if args.argv and args.argv[0] == '--' else args.argv
            need(argv, 'command_required')
            need(args.script or args.interpreter is None, 'interpreter_requires_script')
            if args.script:
                need(isinstance(args.interpreter,str) and Path(args.interpreter).is_absolute()
                     and '\0' not in args.interpreter, 'script_interpreter_required')
                need(len(argv[0].encode('utf-8'))<=65536
                     and all('\0' not in value for value in argv[1:]), 'invalid_script')
                invocation={'kind':'script','executable':args.interpreter,'content':argv[0],'args':argv[1:]}
            else:
                invocation = {'kind': 'shell', 'command': argv[0], 'args': argv[1:]} if args.shell else \
                             {'kind': 'exec', 'executable': argv[0], 'argv': argv[1:]}
            # The existing native command builder resolves profile.shell against
            # authenticated inventory. Python never chooses a shell pathname.
            command = {'commands': [invocation]}
            if args.env:
                environment=[];names=set()
                need(len(args.env)<=128,'invalid_environment')
                for item in args.env:
                    name,separator,value=item.partition('=')
                    need(separator and re.fullmatch('[A-Za-z_][A-Za-z0-9_]*',name) is not None
                         and name not in names and '\0' not in value,'invalid_environment')
                    names.add(name);environment.append({'name':name,'value':value})
                command['environment']=environment
            if args.timeout_ms is not None:
                command['timeout_ms'] = args.timeout_ms
            config, node, bridge = installed_client(_execution=_execution)
            if args.request_id is None:
                observed = call(config, node, bridge, {'action': 'execution-generation', 'profile': args.profile})
                generation = observed.get('ok', {}).get('execution_generation')
                need(isinstance(generation, str) and re.fullmatch('[0-9a-f]{64}', generation),
                     observed.get('error', 'execution_generation_unavailable'))
                rid = 'g-' + generation + '.' + uuid.uuid4().hex[:24]
            else:
                rid = identifier(args.request_id)
            print('Operation ' + rid, file=sys.stderr, flush=True)
            command['request_id'] = rid
            result = call(config, node, bridge, {'action': 'run', 'profile': args.profile, 'command': command})
            if result.get('error') == 'local_execution_disabled':
                result['guidance'] = 'Local execution is disabled. Check climax configure local status.'
            if result.get('error') == 'physical_owner_busy':
                result['guidance'] = ('The execution slot was occupied. No reservation was found for this request. '
                    'Check the original ID and let the active command finish before submitting new work.')
            if result.get('error') == 'capacity_refused':
                result['guidance'] = ('The broker refused completion capacity and found no reservation for this request. '
                    'Collect earlier completed operations through EOF with climax operation collect OPERATION_ID. '
                    'Check the original ID before submitting any new work.')
            if result.get('error') == 'command_limit':
                result['guidance'] = ('Use a positive timeout no greater than the configured profile timeout and the 10000 ms native wall limit; '
                    'the profile must satisfy native minimum memory and open-file limits. Query this original ID before any new request.')
        elif args.action == 'generation':
            need(args.operation_id is None and args.cursor is None and args.ack_receipt is None, 'operation_id_required')
            config, node, bridge = installed_client(_execution=_execution)
            result = call(config, node, bridge, {'action': 'execution-generation', 'profile': args.profile})
        else:
            need((args.action == 'list') == (args.operation_id is None), 'operation_id_required')
            cursor = args.cursor or 0
            need(cursor >= 0 and (args.action == 'collect' or cursor == 0), 'invalid_cursor')
            if args.operation_id is not None:
                identifier(args.operation_id)
            request = {'action': args.action, 'operation_id': args.operation_id, 'cursor': cursor}
            if args.ack_receipt is not None:
                need(args.action == 'collect' and args.cursor is not None
                     and re.fullmatch('[0-9a-f]{64}', args.ack_receipt), 'invalid_delivery_ack')
                request['delivery_ack'] = args.ack_receipt
            config, node, bridge = installed_client(_execution=_execution, preparing_cancel=args.action == 'cancel')
            if args.action == 'collect' and args.cursor is None and not args.json:
                result,args.collected = collect_available(request, partial(call,config,node,bridge))
            else:
                result = call(config, node, bridge, request)
        if _execution is not None:
            _execution.inputs()
            # The facade renders only after the enclosing code scope exits.
            return result, args
        render(result, args)
        return 2 if 'error' in result else 0
    except (ValueError, OSError, KeyError, TypeError) as exc:
        if _execution is not None:
            # The facade closes the held scope before reporting this failure.
            raise
        result = {'error': getattr(exc, 'code', str(exc)) or 'unavailable'}
        if args.area == 'access' and args.action != 'menu':
            rid = args.request_id if args.action == 'authorize-profile' else args.profile_or_id
            if isinstance(rid, str) and ID.fullmatch(rid):
                result['request_id'] = rid
        report_refusal(result, args.json)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
