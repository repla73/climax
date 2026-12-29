"""Linux-only ownership guardian for one connection generation.

The guardian is deliberately outside the disposable generation. Before launch
it becomes a child subreaper; detached sessions are still its descendants. Only
kernel-reported direct children are signalled, using pidfds before any reaping.
An empty-tree acknowledgement is emitted only after waitpid reports ECHILD.
The manager never force-kills this guardian and never infers stop from its exit.
"""
from __future__ import annotations

import argparse
import ctypes
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import time

REAP_SECONDS = 5.0
START_SECONDS = 5.0
# Private provider worker exit after losing its bound bridge. Distinct from
# the existing preflighted projection reload (75) and trust/launch refusal.
BRIDGE_UNAVAILABLE = 76


class ProcessOwnershipUnavailable(OSError):
    """Required Linux ownership primitives are unavailable before launch."""


class ProcessStopIncomplete(RuntimeError):
    """Ownership was lost or the complete tree has not been reaped."""


class ConnectionProcess:
    """One private guardian and one generation, with no automatic retries.

    The two pipe ends inherited by the guardian are close-on-exec again before
    it launches anything. A manager crash therefore produces EOF even when a
    backend/official client has spawned further descendants.
    """
    def __init__(self, command, *, drain_seconds=10.0, reap_seconds=REAP_SECONDS,
                 spawn=subprocess.Popen, deployment_fds=(), **options):
        if not 0 <= drain_seconds <= 300 or not 0 < reap_seconds <= REAP_SECONDS:
            raise ValueError('invalid_connection_stop_bound')
        # Probe a read-only kernel interface before even creating a guardian.
        # Some constrained executors omit it; never launch an unowned tree.
        try:
            _direct_children()
            if not hasattr(os, 'pidfd_open') or not hasattr(signal, 'pidfd_send_signal'):
                raise OSError('pidfds_unavailable')
            probe = os.pidfd_open(os.getpid()); os.close(probe)
        except OSError as exc:
            raise ProcessOwnershipUnavailable('connection_process_ownership_unavailable') from exc
        if not isinstance(deployment_fds, tuple) or any(type(fd) is not int or fd < 3 for fd in deployment_fds):
            raise ValueError('connection_deployment_custody')
        for fd in deployment_fds:os.fstat(fd)
        if 'pass_fds' in options or options.get('close_fds') is False:
            raise ValueError('connection_pipe_custody')
        self.drain_seconds, self.reap_seconds = drain_seconds, reap_seconds
        self.worker_pid = None
        self.returncode = None
        self.stop_requested = False
        self.stop_incomplete = False
        self.empty_acknowledged = False
        self._buffer = b''
        self._started = False
        control_read, self._control = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
        self._status, status_write = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
        try:
            self.guardian = spawn([sys.executable, '-I', '-B', str(Path(__file__).resolve()),
                '--control-fd', str(control_read), '--status-fd', str(status_write),
                '--drain-seconds', str(drain_seconds), '--reap-seconds', str(reap_seconds),
                *[item for fd in deployment_fds for item in ('--deployment-fd',str(fd))],
                '--', *command], **{**options, 'start_new_session': True,
                    'close_fds': True, 'pass_fds': (control_read, status_write, *deployment_fds)})
        except BaseException:
            os.close(self._control); os.close(self._status)
            self._control = self._status = None
            raise
        finally:
            os.close(control_read); os.close(status_write)

    @property
    def pid(self):
        return self.guardian.pid

    def _read(self):
        if self._status is None:
            return
        while True:
            try:
                chunk = os.read(self._status, 4096)
            except BlockingIOError:
                break
            if not chunk:
                break
            self._buffer += chunk
            if len(self._buffer) > 16384:
                self.stop_incomplete = True
                raise ProcessStopIncomplete('connection_stop_incomplete')
            while b'\n' in self._buffer:
                raw, self._buffer = self._buffer.split(b'\n', 1)
                try:
                    value = json.loads(raw)
                    state = value['state']
                    if state == 'started' and type(value['pid']) is int:
                        self.worker_pid, self._started = value['pid'], True
                    elif state == 'stopping':
                        self.stop_requested = True
                    elif state == 'stop_incomplete':
                        self.stop_incomplete = True
                    elif (state == 'stopped' and value.get('empty') is True
                          and type(value.get('returncode')) is int):
                        self.empty_acknowledged = True
                        self.returncode = value['returncode']
                    else:
                        raise ValueError('invalid_status')
                except (ValueError, KeyError, TypeError):
                    self.stop_incomplete = True
                    raise ProcessStopIncomplete('connection_stop_incomplete') from None

    def poll(self):
        self._read()
        result = self.guardian.poll()
        if result is None:
            return None
        self._read()  # The final write precedes exit; consume it before judging.
        if not self.empty_acknowledged or result != 0:
            self.stop_incomplete = True
            raise ProcessStopIncomplete('connection_guardian_lost')
        self.stop_incomplete = False
        self._close_pipes()
        return self.returncode

    def wait_started(self, timeout=START_SECONDS):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            result = self.poll()
            if self._started:
                return
            if result is not None:
                raise RuntimeError('connection_launch_failed')
            time.sleep(.02)
        self.request_stop()
        raise ProcessStopIncomplete('connection_start_incomplete')

    def request_stop(self):
        self.stop_requested = True
        if self._control is not None:
            try:
                os.write(self._control, b'stop\n')
            except (BrokenPipeError, BlockingIOError):
                pass

    def stop(self):
        self.request_stop()
        deadline = time.monotonic() + self.drain_seconds + self.reap_seconds + START_SECONDS
        while time.monotonic() < deadline:
            if self.poll() is not None:
                return
            if self.stop_incomplete:
                break
            time.sleep(.02)
        self.stop_incomplete = True
        # Retain the guardian/ownership record. Killing it would orphan a tree.
        raise ProcessStopIncomplete('connection_stop_incomplete')

    def _close_pipes(self):
        for name in ('_control', '_status'):
            fd = getattr(self, name)
            if fd is not None:
                os.close(fd); setattr(self, name, None)


def _subreaper():
    if sys.platform != 'linux' or not hasattr(os, 'pidfd_open') or not hasattr(signal, 'pidfd_send_signal'):
        raise OSError('connection_process_ownership_unavailable')
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(36, 1, 0, 0, 0) != 0:  # PR_SET_CHILD_SUBREAPER
        raise OSError(ctypes.get_errno(), 'connection_subreaper_unavailable')
    # Fail before any child exists if the kernel lacks pidfds.
    probe = os.pidfd_open(os.getpid()); os.close(probe)
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    if _direct_children():
        raise RuntimeError('connection_guardian_not_empty')


def _direct_children():
    # The guardian is single-threaded, and never uses a global PID/UID scan.
    return [int(pid) for pid in Path(f'/proc/self/task/{os.getpid()}/children').read_text().split()]


def _signal_children(signum, signalled=None):
    for pid in _direct_children():
        if signalled is not None and pid in signalled:
            continue
        try:
            fd = os.pidfd_open(pid)
        except ProcessLookupError:
            continue
        try:
            # Our direct child cannot recycle until this sole reaper waits it.
            # Check parentage as well, so no stale or injected PID is signalled.
            info = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
            if int(info[1]) != os.getpid():
                raise RuntimeError('connection_child_ownership_changed')
            signal.pidfd_send_signal(fd, signum)
            if signalled is not None:signalled.add(pid)
        except ProcessLookupError:
            pass
        finally:
            os.close(fd)


def _guard(command, control, status, drain_seconds, reap_seconds, deployment_fds=()):
    os.set_inheritable(control, False); os.set_inheritable(status, False)
    for fd in deployment_fds:os.set_inheritable(fd, False)
    _subreaper()
    worker = None
    worker_result = 1
    stop_at = None
    incomplete_sent = False
    signalled = set()
    def report(**value):
        try:
            os.write(status, json.dumps(value, separators=(',', ':')).encode() + b'\n')
        except (BrokenPipeError, BlockingIOError):
            pass  # Parent may be dead; ownership/reaping must still finish.
    def stop(*_):
        nonlocal stop_at
        if stop_at is None:
            stop_at = time.monotonic()
            report(state='stopping')
    for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(signum, stop)
    def control_ready():
        if select.select([control], [], [], 0)[0]:
            # Any message, including EOF/invalid data, means close this scope.
            os.read(control, 4096)
            stop()
    try:
        control_ready()
        if stop_at is None:
            worker = subprocess.Popen(command, close_fds=True, pass_fds=deployment_fds, start_new_session=True)
            report(state='started', pid=worker.pid)
        else:
            worker_result = 0
    except BaseException:
        stop()
    while True:
        control_ready()
        # Reap only our actual children. ECHILD is the terminal ownership proof:
        # with a living subreaper and no direct children, no descendant can exist
        # or fork. No Popen.poll competes with this sole waitpid owner.
        empty = False
        while True:
            try:
                pid, wait_status = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                empty = True
                break
            if pid == 0:
                break
            signalled.discard(pid)
            if worker is not None and pid == worker.pid:
                worker_result = os.waitstatus_to_exitcode(wait_status)
                worker.returncode = worker_result
                stop()
        if empty:
            report(state='stopped', empty=True, returncode=worker_result)
            return 0
        if stop_at is not None:
            elapsed = time.monotonic() - stop_at
            try:
                _signal_children(signal.SIGKILL) if elapsed >= drain_seconds else _signal_children(signal.SIGTERM, signalled)
            except (OSError, RuntimeError):
                # Never abandon an owned tree or declare successful cleanup.
                if not incomplete_sent:
                    report(state='stop_incomplete'); incomplete_sent = True
            if elapsed >= drain_seconds + reap_seconds and not incomplete_sent:
                report(state='stop_incomplete'); incomplete_sent = True
        # Idle work is one bounded wake per 250 ms; draining uses 20 ms to reap
        # freshly adopted descendants, then backs off if a task is unkillable.
        time.sleep(1.0 if incomplete_sent else .02 if stop_at is not None else .25)


def main():
    if sys.argv[1:] == ['worker']:
        # Internal generation entry. The public runner/collection creates the
        # ownership guardian; this entry never creates an additional service.
        from arch_gpt.production_runner import run
        return run()
    parser = argparse.ArgumentParser()
    parser.add_argument('--control-fd', type=int, required=True)
    parser.add_argument('--status-fd', type=int, required=True)
    parser.add_argument('--drain-seconds', type=float, required=True)
    parser.add_argument('--reap-seconds', type=float, required=True)
    parser.add_argument('--deployment-fd', type=int, action='append', default=[])
    parser.add_argument('command', nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if not args.command or args.command[0] != '--':
        raise ValueError('connection_worker_required')
    return _guard(args.command[1:], args.control_fd, args.status_fd,
                  args.drain_seconds, args.reap_seconds, tuple(args.deployment_fd))


if __name__ == '__main__':
    raise SystemExit(main())
