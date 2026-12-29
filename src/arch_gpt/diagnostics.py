"""Bounded protected diagnostics, separate from immutable security/replay history.

Only fixed codes and safe references are retained; raw stderr, command input,
provider payloads, identities and credentials never enter this log.
"""
from __future__ import annotations
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import time

CODES = frozenset('runtime_projection_differs runtime_reload_failed runtime_boundary_failed runtime_adoption_pending authentication tunnel_trust_invalidated tunnel_verification_unavailable unexpected_identity_evidence rate_limited expired not_admitted permission_denied entitlement_required entitlement_expired entitlement_ceiling config_profile_ceiling config_profile_target config_profile_workspace ambiguous_entitlement authority_denied host_ceiling denied unready unavailable config_missing config_apply_pending config_connection_denied config_conflict invalid_command invalid_request invalid_environment invalid_executable executable_changed command_limit delivery_unconfirmed request_conflict stale_policy binding_mismatch revision_conflict local_operator_required connection_unavailable native_response_unavailable native_outcome_unavailable ingress'.split())
# Exact native source literals only; no exception text, OS/SQL payload or open
# string pattern is admitted. This changes protected diagnostics, not decisions.
NATIVE_DIAGNOSTIC_CODES = frozenset('schema_invalid unsupported_version canonical_mismatch unicode_invalid bounds_exceeded json_invalid number_forbidden duplicate_key untrusted_time unknown_host native_publication_required recovery_required writer_fenced counter_exhausted snapshot_resource_exhausted snapshot_inconclusive recovery_metadata_expansion restore_intent_invalid recovery_only activation_capability activation_read_capability activation_recovery activation_owner activation_floor activation_changed incompatible_reader activation_invalid activation_required config_profile config_component config_authentication_profile'.split())
NATIVE_DIAGNOSTIC_CODES |= frozenset('unauthenticated entitlement_required entitlement_expired entitlement_ceiling ambiguous_entitlement unaffected_authentication_required delivery_unconfirmed authentication expired not_admitted permission_denied authority_denied unready unavailable stale_policy timeout scope_changed binding_mismatch backpressure stale_generation stale_identity revision_conflict config_missing config_apply_pending config_connection_denied config_conflict retry_unverifiable retry_conflict request_conflict maintenance'.split())
CODES = CODES | NATIVE_DIAGNOSTIC_CODES | {
    'capacity_refused', 'physical_owner_busy', 'foreign_owner', 'request_succeeded',
    'backpressure', 'retry_conflict', 'retry_unverifiable', 'scope_changed',
    'file_conflict', 'file_unconfirmed', 'file_missing', 'file_scope',
    'file_capacity', 'file_identity', 'file_custody', 'file_storage',
}
RETRY_STAGES = ('retry_query_authority', 'retry_query_response', 'retry_subject_validation',
                'retry_owner_broker', 'retry_owner_response', 'retry_owner_authority',
                'retry_owner_authority_response', 'retry_owner_status', 'retry_owner_status_response')
GUIDANCE = {
    'request_succeeded': 'Request completed. Use native operation observations and command_result for execution outcome; acknowledgement alone does not prove completion.',
    'file_unconfirmed': 'Use climax_files with op status and original set to the original write ID. Do not resubmit.',
    'file_conflict': 'Read the current file and compare it with the version you intended to change.',
    'file_missing': 'Check the relative path in the selected directory.',
    'file_scope': 'Check the directory grant and the requested operation.',
    'file_capacity': 'Check file size and available capacity for this directory.',
    'file_identity': 'Verify the selected directory and file identity before continuing.',
    'file_custody': 'Ask the operator to verify directory ownership and access.',
    'file_storage': 'Ask the operator to check storage health. Check the original write status before continuing.',
    'tunnel_verification_unavailable':'Current tunnel associations could not be verified. Retry only a fresh verification; never replay an uncertain command.',
    'tunnel_trust_invalidated':'This approval is fenced. Ask the native operator to review the connection and explicitly authorize a new application generation.',
    'runtime_projection_differs':'Stage the exact desired settings for this connection, then apply again.',
    'runtime_reload_failed':'Inspect the affected carrier and protected native socket; apply again after correcting the failure. Do not replay commands.',
    'runtime_boundary_failed':'Verify this connection\'s protected transport and current association approval before applying again.',
    'runtime_adoption_pending':'The carrier has not acknowledged adoption; inspect its process and current pending revision.',

    'entitlement_expired':'Ask the native grant owner to choose a new explicit validity; expired grants are never renewed automatically.',
    'entitlement_required':'Ask the native grant owner to assign an execution entitlement for this exact host and resource.',
    'permission_denied':'Inspect the native action binding for the admitted principal and resource.',
    'entitlement_ceiling':'Reduce the request bounds or ask the native grant owner to change the ceiling.',
    'config_profile_ceiling':'Reduce the request bounds to the configured execution profile.',
    'config_profile_target':'Use the exact configured host, workspace, run-as and profile identity.',
    'config_profile_workspace':'Use the configured working directory.',
    'config_apply_pending':'Stage and apply the affected connection configuration before reconnecting.',
    'delivery_unconfirmed':'Query the original operation owner; do not resubmit.',
}
REFERENCE = re.compile(r'^[A-Za-z0-9._:-]{1,128}$')


def event(code, correlation, *, stage='native', revision=None, operation=None, request_debug=None, submit_context=None, submit_timings=None, session_context=None, submit_selection=None, control_context=None, submit_request_sha256=None, provider_submit_result=None, preparation=None, queue_ms=None):
    if not isinstance(code, str) or code not in CODES:
        code = 'unavailable'
    if not isinstance(correlation, str) or not REFERENCE.fullmatch(correlation):
        raise ValueError('invalid diagnostic correlation')
    if stage not in (*PREPARATION_STAGES, 'ingress', 'native', 'transport', 'configuration', 'owner_route', 'control_history', 'control_authorization', 'control_broker', 'configuration_preflight', 'configuration_inspect', 'configuration_projection', 'host_preflight', 'host_target', 'host_binding', 'provider_session', 'provider_post_submit_session', 'authorize_execution', 'broker_submit', 'broker_acknowledged', 'host_capabilities', 'host_inventory', *RETRY_STAGES):
        stage = 'native'
    result = {'schema': 'climax.diagnostic/1', 'timestamp_ms': int(time.time()*1000),
            'severity': 'info' if code in ('ingress', 'request_succeeded') else 'error', 'component': 'personal',
            'stage': stage, 'code': code, 'correlation_id': correlation,
            'configuration_revision': revision if type(revision) is int and revision >= 0 else None,
            'operation_ref': operation if isinstance(operation, str) and REFERENCE.fullmatch(operation) else None,
            'guidance': GUIDANCE.get(code,'Inspect native admission and current grants.')}
    if isinstance(submit_request_sha256,str) and re.fullmatch('[0-9a-f]{64}',submit_request_sha256):
        result['submit_request_sha256']=submit_request_sha256
        if provider_submit_result in ('capacity_refused_before_claim','native_rejection','invalid_reply',
                                      'unconfirmed_transport','ipc_not_sent','unconfirmed','acknowledged'):
            result['provider_submit_result']=provider_submit_result
    if type(queue_ms) is int and 0 <= queue_ms <= 120000:
        result['queue_ms'] = queue_ms
    prepared = protected_preparation(preparation)
    if prepared is not None:
        result['preparation'] = prepared
    safe = public_request_debug(request_debug, correlation)
    if safe is not None: result['request_debug'] = safe
    protected = protected_submit_context(submit_context)
    if protected is not None: result['submit_context'] = protected
    timings = protected_submit_timings(submit_timings)
    if timings is not None: result['submit_timings'] = timings
    selection = protected_submit_selection(submit_selection)
    if selection is not None: result['submit_selection'] = selection
    session = protected_session_context(session_context)
    if session is not None and session['code'] == code: result['session_context'] = session
    control = protected_control_context(control_context)
    if control is not None: result['control_context'] = control
    return result


# Public context is deliberately separate from the protected diagnostic record.
# These pairs disclose neither native history nor authorization progress. Do not
# promote native codes, configuration revisions, operation refs or raw messages.

READINESS_GUIDANCE = ('Ask the native operator to review and refresh the selected host runtime through the maintained procedure. '
                      'Preserve the original request and owner; do not resubmit execution.')


def public_readiness_diagnostic(value, correlation):
    """Public projection only; the protected native chain validates the evidence."""
    if (not isinstance(value, dict) or set(value) != {'schema', 'authority', 'reason', 'correlation_id'}
            or value.get('schema') != 'climax.readiness-diagnostic/1' or value.get('authority') != 'none'
            or value.get('reason') != 'runtime_host_refresh_required'
            or not isinstance(correlation, str) or value.get('correlation_id') != correlation
            or not re.fullmatch(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', correlation)):
        return None
    return {'schema': 'climax.readiness-diagnostic/1', 'authority': 'none',
            'reason': 'runtime_host_refresh_required', 'correlation_id': correlation}


CONTROL_FAILURES = {
    ('route_selection', 'owner_route_unavailable'):
        'The supplied owner cannot use this connection route. Preserve the original owner; ask the native operator to check the configured route. No operation lookup was attempted.',
    ('native_control', 'native_control_rejected'):
        'Native control did not complete. Preserve the original owner and do not resubmit execution. Ask the native operator to inspect the protected diagnostic for this correlation.',
}


def public_control_failure(value, correlation):
    if (not isinstance(value, dict) or set(value) != {'stage', 'code'}
            or not all(isinstance(value[key], str) for key in ('stage', 'code'))
            or not isinstance(correlation, str)
            or not re.fullmatch(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', correlation)):
        return None
    pair = (value['stage'], value['code'])
    if pair not in CONTROL_FAILURES:
        return None
    return {'stage': pair[0], 'code': pair[1], 'correlation_id': correlation,
            'guidance': CONTROL_FAILURES[pair]}


def public_request_debug(value, correlation):
    """Closed caller-safe metadata; never accept raw error text or native progress."""
    if (not isinstance(value, dict) or set(value) != {
            'schema', 'correlation_id', 'phase', 'request_outcome', 'execution_state'}
            or value.get('schema') != 'climax.request-debug/1'
            or not isinstance(correlation, str)
            or not re.fullmatch(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', correlation)
            or value.get('correlation_id') != correlation
            or not all(isinstance(v, str) for v in value.values())):
        return None
    phase, outcome, state = (value[k] for k in ('phase', 'request_outcome', 'execution_state'))
    if ((phase, outcome) not in {('acknowledged', 'success'), ('observed', 'success'),
            ('before_dispatch', 'failure'), ('rejected', 'failure'), ('dispatch_unknown', 'unknown')}
            or state not in {'active', 'terminal', 'unknown'}
            or (phase != 'observed' and state != 'unknown')):
        return None
    return dict(value)


ENDPOINT_REJECTION_CODES = frozenset(('verity_plan_binding', 'binding_mismatch', 'authority_denied',
    'expired', 'unready', 'stale_identity', 'current_policy_required', 'linux_admissions_disabled', 'invalid_transition'))


def protected_endpoint_rejection(value):
    if (not isinstance(value, dict) or set(value) != {'endpoint', 'code'}
            or value.get('endpoint') != 'supervisor' or not isinstance(value.get('code'), str)
            or value['code'] not in ENDPOINT_REJECTION_CODES):
        return None
    return dict(value)


def protected_submit_selection(value):
    if (not isinstance(value, dict) or set(value) != {'credential_source', 'continuity'}
            or not isinstance(value.get('credential_source'), str)
            or value['credential_source'] not in {'unselected', 'cached', 'issued', 'coalesced'}
            or not isinstance(value.get('continuity'), str)
            or value['continuity'] not in {'not_checked', 'all_v3', 'authority_missing',
                'authority_non_v3', 'broker_missing', 'broker_non_v3', 'error'}):
        return None
    return dict(value)


# Both protected contexts record usable RPC time after ingress. The
# configured transport minimum does not apply to a partially spent frame.
def protected_submit_budget_context(value):
    """Relative submit-entry snapshot and observed first abort branch, not cause inference."""
    if (not isinstance(value, dict) or set(value) != {
            'abort_source', 'rpc_budget_ms', 'effective_remaining_ms_at_submit',
            'credential_remaining_ms_at_submit', 'workload_remaining_ms_at_submit'}
            or not isinstance(value.get('abort_source'), str)
            or value['abort_source'] not in {'none', 'rpc_budget', 'credential_expiry_cap', 'unknown'}
            or type(value.get('rpc_budget_ms')) is not int or not 1 <= value['rpc_budget_ms'] <= 120000):
        return None
    for key, low, high in [('effective_remaining_ms_at_submit', 0, value['rpc_budget_ms']),
                           ('credential_remaining_ms_at_submit', -86400000, 86400000),
                           ('workload_remaining_ms_at_submit', -86400000, 86400000)]:
        if value[key] is not None and (type(value[key]) is not int or not low <= value[key] <= high):
            return None
    return dict(value)



def protected_control_context(value):
    """Closed failure-observation facts; never execution outcome or public context."""
    if (not isinstance(value, dict) or set(value) - {'rejected_response_code'} != {
            'schema', 'failure_kind', 'native_code', 'elapsed_ms', 'signal_aborted',
            'abort_source', 'rpc_budget_ms', 'effective_remaining_ms_at_failure',
            'credential_remaining_ms_at_failure', 'socket_cause', 'request_dispatched', 'selection'}
            or value.get('schema') != 'climax.control-diagnostic/1'
            or not isinstance(value.get('failure_kind'), str)
            or value['failure_kind'] not in {'native_rejection', 'transport', 'response_validation', 'unknown'}
            or type(value.get('elapsed_ms')) is not int or not 0 <= value['elapsed_ms'] <= 120000
            or type(value.get('signal_aborted')) is not bool
            or not isinstance(value.get('abort_source'), str)
            or value['abort_source'] not in {'none', 'rpc_budget', 'credential_expiry_cap', 'unknown'}
            or (value['abort_source'] == 'none') != (not value['signal_aborted'])
            or type(value.get('rpc_budget_ms')) is not int or not 1 <= value['rpc_budget_ms'] <= 120000
            or type(value.get('effective_remaining_ms_at_failure')) is not int
            or not 0 <= value['effective_remaining_ms_at_failure'] <= value['rpc_budget_ms']
            or (value.get('credential_remaining_ms_at_failure') is not None and (
                type(value['credential_remaining_ms_at_failure']) is not int
                or not -86400000 <= value['credential_remaining_ms_at_failure'] <= 86400000))
            or (value.get('request_dispatched') is not None and type(value['request_dispatched']) is not bool)
            or (value.get('socket_cause') is not None and (not isinstance(value['socket_cause'], str)
                or value['socket_cause'] not in {'signal_aborted', 'socket_idle_timeout', 'socket_error', 'socket_eof', 'invalid_response'}))):
        return None
    native = value['native_code']
    if value['failure_kind'] == 'native_rejection':
        if not isinstance(native, str) or native not in CODES | {
                'unrecognized', 'unaffected_authentication_required', 'busy', 'ipc_timeout', 'history_unavailable',
                'not_initialized', 'outcome_unknown', 'supervisor_output_pending', 'supervisor_rejected'}:
            return None
    elif native is not None:
        return None
    if 'rejected_response_code' in value:
        # A code seen in a rejected/miscorrelated response is not an accepted
        # native rejection. Keep that distinction and retain only fixed codes.
        response = value['rejected_response_code']
        if (value['failure_kind'] != 'response_validation' or not isinstance(response, str)
                or response not in NATIVE_DIAGNOSTIC_CODES):
            return None
    selection = protected_submit_selection(value['selection'])
    if selection is None:
        return None
    return {**value, 'selection': selection}


def protected_submit_context(value):
    """Closed local IPC facts, never public debug or evidence of command outcome."""
    if (not isinstance(value, dict) or set(value) - {'endpoint_rejection', 'budget_context'} != {
            'schema', 'hop', 'elapsed_ms', 'signal_aborted', 'socket_cause', 'request_dispatched'}
            or value.get('schema') != 'climax.submit-diagnostic/1'
            or not isinstance(value.get('hop'), str)
            or value['hop'] not in {'authorize_execution', 'broker_submit'}
            or type(value.get('elapsed_ms')) is not int or not 0 <= value['elapsed_ms'] <= 120000
            or type(value.get('signal_aborted')) is not bool
            or (value.get('request_dispatched') is not None and type(value['request_dispatched']) is not bool)
            or (value.get('socket_cause') is not None and (not isinstance(value['socket_cause'], str)
                or value['socket_cause'] not in {'signal_aborted', 'socket_idle_timeout', 'socket_error',
                                                'socket_eof', 'invalid_response'}))):
        return None
    result = dict(value)
    if 'endpoint_rejection' in value:
        endpoint = protected_endpoint_rejection(value['endpoint_rejection'])
        if value['hop'] != 'broker_submit' or endpoint is None:
            return None
        result['endpoint_rejection'] = endpoint
    if 'budget_context' in value:
        budget = protected_submit_budget_context(value['budget_context'])
        if budget is None or (budget['abort_source'] == 'none') != (not value['signal_aborted']):
            return None
        result['budget_context'] = budget
    return result


SUBMIT_TIMING_STAGES = frozenset(('''
    session_renewal session_check configuration_read retry_owner_authority
    retry_owner_broker host_check inventory_authority inventory_broker
    command_construction authorize_execution broker_submit
''').split())


PREPARATION_STAGES = frozenset(('''
    configuration provider_status provider_issuance provider_session configuration_inspect
    host_binding inventory_authority inventory_broker command_construction retry_query_authority disclosure
''').split())


def protected_preparation(value):
    """Private aggregate only. Neither a session nor a policy refresh proves execution."""
    if (not isinstance(value, dict) or set(value) != {
            'schema', 'elapsed_ms', 'remaining_ms', 'exchanges', 'stages', 'session_issuance', 'policy_refresh'}
            or value['schema'] != 'climax.preparation-timings/1'
            or type(value['remaining_ms']) is not int or not 0 <= value['remaining_ms'] <= 120000
            or type(value['exchanges']) is not int or not 0 <= value['exchanges'] <= 128
            or value['session_issuance'] not in ('none', 'possible', 'confirmed', 'refused')
            or value['policy_refresh'] not in ('none', 'possible', 'confirmed')):
        return None
    return _timings(value, PREPARATION_STAGES)


def protected_submit_timings(value):
    """Closed bounded aggregate; absent stages were not reached, not zero-time."""
    if (not isinstance(value, dict) or set(value) != {'schema', 'elapsed_ms', 'stages'}
            or value.get('schema') != 'climax.submit-timings/1'):
        return None
    return _timings(value, SUBMIT_TIMING_STAGES)


def _timings(value, allowed):
    if (type(value.get('elapsed_ms')) is not int or not 0 <= value['elapsed_ms'] <= 120000
            or not isinstance(value.get('stages'), dict)
            or not set(value['stages']) <= allowed):
        return None
    for row in value['stages'].values():
        if (not isinstance(row, dict) or set(row) != {'elapsed_ms', 'count'}
                or type(row.get('elapsed_ms')) is not int or not 0 <= row['elapsed_ms'] <= 120000
                or type(row.get('count')) is not int or not 1 <= row['count'] <= 128):
            return None
    return {**value, 'stages': {key: dict(row) for key, row in value['stages'].items()}}


def protected_session_context(value):
    """Observed credential lifetime, not authority time or an expiry diagnosis."""
    if (not isinstance(value, dict) or set(value) != {
            'schema', 'command', 'code', 'remaining_before_ms', 'remaining_after_ms'}
            or value.get('schema') != 'climax.session-diagnostic/1'
            or not isinstance(value.get('command'), str) or value['command'] not in {
                'connection_configuration', 'authorize_retry_query', 'authorize_retry_owner',
                'authorize_inventory', 'authorize_execution'}
            or not isinstance(value.get('code'), str) or value['code'] not in {
                'authentication', 'expired', 'not_admitted'}
            or any(type(value.get(key)) is not int or not -86400000 <= value[key] <= 86400000
                   for key in ('remaining_before_ms', 'remaining_after_ms'))
            or value['remaining_after_ms'] > value['remaining_before_ms']):
        return None
    return dict(value)


def project_event(row):
    """Revalidate optional fields on append, rotation and every read."""
    return event(row.get('code'), row.get('correlation_id'), stage=row.get('stage'),
                 revision=row.get('configuration_revision'), operation=row.get('operation_ref'),
                 request_debug=row.get('request_debug'), submit_context=row.get('submit_context'),
                 submit_timings=row.get('submit_timings'), session_context=row.get('session_context'),
                 submit_selection=row.get('submit_selection'), control_context=row.get('control_context'),
                 submit_request_sha256=row.get('submit_request_sha256'),
                 provider_submit_result=row.get('provider_submit_result'),
                 preparation=row.get('preparation'), queue_ms=row.get('queue_ms'))


class DiagnosticLog:
    def __init__(self, path: Path, *, max_events=1024, retention_ms=604800000):
        if not 1 <= max_events <= 10000 or not 1000 <= retention_ms <= 31536000000:
            raise ValueError('diagnostic bounds')
        if not path.is_absolute() or path.parent.resolve() != path.parent:
            raise ValueError('protected diagnostic path')
        parent = path.parent.stat()
        if parent.st_uid != os.getuid() or parent.st_mode & 0o022:
            raise ValueError('protected diagnostic parent')
        self.path, self.max_events, self.retention_ms = path, max_events, retention_ms

    @contextmanager
    def _directory(self):
        fd = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            parent = os.fstat(fd)
            if parent.st_uid != os.getuid() or parent.st_mode & 0o022:
                raise ValueError('protected diagnostic parent')
            # All file operations stay in this protected directory, even if its
            # pathname is renamed while the transaction is in progress.
            yield fd
        finally:
            os.close(fd)

    @staticmethod
    @contextmanager
    def _file(directory, name, flags, *, links=(1,)):
        fd = os.open(name, flags | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, 0o600, dir_fd=directory)
        try:
            m = os.fstat(fd)
            if not stat.S_ISREG(m.st_mode) or m.st_uid != os.getuid() or m.st_mode & 0o077 or m.st_nlink not in links:
                raise ValueError('protected diagnostic file')
            yield fd
        finally:
            os.close(fd)

    @staticmethod
    def _read(fd):
        size = os.fstat(fd).st_size
        if size > 16_777_216:
            raise ValueError('diagnostic file exceeds bound')
        parts = []
        while size:
            part = os.read(fd, size)
            if not part:
                raise OSError('incomplete diagnostic read')
            parts.append(part)
            size -= len(part)
        return b''.join(parts)

    @staticmethod
    def _rows(raw):
        rows, corrupt = [], False
        for line in raw.splitlines():
            try:
                row = json.loads(line)
                if not isinstance(row, dict) or type(row.get('timestamp_ms')) is not int or row['timestamp_ms'] < 0:
                    raise ValueError('invalid diagnostic record')
                clean = project_event(row)
                clean['timestamp_ms'] = row['timestamp_ms']
                rows.append(clean)
            except (ValueError, TypeError, RecursionError):
                corrupt = True
        return rows, corrupt

    @staticmethod
    def _check_identity(directory, name, fd, *, links=(1,)):
        held = os.fstat(fd)
        current = os.stat(name, dir_fd=directory, follow_symlinks=False)
        if (held.st_dev, held.st_ino) != (current.st_dev, current.st_ino):
            raise ValueError('diagnostic staging identity changed')
        if (not stat.S_ISREG(held.st_mode) or held.st_uid != os.getuid()
                or held.st_mode & 0o077 or held.st_nlink not in links):
            raise ValueError('protected diagnostic staging file')

    @classmethod
    def _unlink_owned(cls, directory, name, fd):
        cls._check_identity(directory, name, fd, links=(1, 2))
        os.unlink(name, dir_fd=directory)

    @contextmanager
    def _staging(self, directory):
        name = self.path.name + '.staging'
        marker = (json.dumps({'schema': 'climax.diagnostic-staging/1', 'file': self.path.name},
                             sort_keys=True, separators=(',', ':')) + '\n').encode()
        try:
            os.mkdir(name, 0o700, dir_fd=directory)
            created = True
        except FileExistsError:
            created = False
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
        try:
            m = os.fstat(fd)
            if m.st_uid != os.getuid() or m.st_mode & 0o077:
                raise ValueError('protected diagnostic staging directory')
            if created:
                # No pending data is created until ownership is durable. An
                # interrupted bootstrap remains unverified and operator-only.
                with self._file(fd, 'owner', os.O_WRONLY | os.O_CREAT | os.O_EXCL) as owner:
                    self._write(owner, marker)
                    os.fsync(owner)
                os.fsync(fd)
                os.fsync(directory)
            try:
                with self._file(fd, 'owner', os.O_RDONLY) as owner:
                    if self._read(owner) != marker:
                        raise ValueError('unverified diagnostic staging directory')
                    # A prior initializer may have died after its complete
                    # marker write but before its fsync. Finish that durability
                    # boundary before allowing a recoverable pending file.
                    os.fsync(owner)
            except FileNotFoundError as exc:
                raise ValueError('unverified diagnostic staging directory') from exc
            os.fsync(fd)
            os.fsync(directory)
            if set(os.listdir(fd)) - {'owner', 'pending'}:
                raise ValueError('unexpected diagnostic staging contents')
            try:
                with self._file(fd, 'pending', os.O_RDONLY, links=(1, 2)) as pending:
                    m = os.fstat(pending)
                    if m.st_size > 16_777_216:
                        raise ValueError('diagnostic staging file exceeds bound')
                    if m.st_nlink == 2:
                        # A crash between quarantine linking and unlinking its
                        # staging name is recognizable by the exact two inodes.
                        archived = os.stat(self.path.name + '.corrupt', dir_fd=directory, follow_symlinks=False)
                        if (m.st_dev, m.st_ino) != (archived.st_dev, archived.st_ino):
                            raise ValueError('protected diagnostic staging file')
                    self._unlink_owned(fd, 'pending', pending)
                os.fsync(fd)
            except FileNotFoundError:
                pass
            yield fd
        finally:
            os.close(fd)

    @staticmethod
    def _write(fd, data):
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError('incomplete diagnostic write')
            view = view[written:]

    def _publish(self, directory, staging, name, data, *, mode=0o600, replace=True):
        if len(data) > 16_777_216:
            raise ValueError('diagnostic file exceeds bound')
        # The verified private namespace owns exactly one recoverable pending
        # file. Publication never writes into the currently committed inode.
        with self._file(staging, 'pending', os.O_WRONLY | os.O_CREAT | os.O_EXCL) as fd:
            pending = True
            try:
                self._write(fd, data)
                os.fchmod(fd, mode)
                os.fsync(fd)
                self._check_identity(staging, 'pending', fd)
                if replace:
                    with self._file(directory, name, os.O_RDONLY):
                        pass
                    os.replace('pending', name, src_dir_fd=staging, dst_dir_fd=directory)
                else:
                    # Quarantine publication must not overwrite even a file
                    # created after our earlier absence check.
                    os.link('pending', name, src_dir_fd=staging, dst_dir_fd=directory, follow_symlinks=False)
                    self._unlink_owned(staging, 'pending', fd)
                pending = False
                os.fsync(staging)
                os.fsync(directory)
            finally:
                if pending:
                    self._unlink_owned(staging, 'pending', fd)

    def _preserve_corrupt(self, directory, staging, raw):
        name = self.path.name + '.corrupt'
        try:
            with self._file(directory, name, os.O_RDONLY) as fd:
                if self._read(fd) != raw:
                    raise ValueError('diagnostic quarantine occupied')
                os.fsync(fd)
                os.fsync(directory)
        except FileNotFoundError:
            self._publish(directory, staging, name, raw, replace=False)

    def append(self, value):
        clean = project_event(value)
        with self._directory() as directory, self._file(directory, self.path.name + '.lock', os.O_RDWR | os.O_CREAT) as lock:
            # Optional telemetry must never wait for another writer. The caller
            # already treats storage exceptions as non-fatal; do not retry work.
            # This lock is never replaced or unlinked when publishing the data.
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self._file(directory, self.path.name, os.O_RDWR | os.O_CREAT) as fd:
                # Also honor an existing reader/legacy writer's data-inode lock.
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                raw = self._read(fd)
                rows, corrupt = self._rows(raw)
                rows = [old for old in rows if clean['timestamp_ms']-old['timestamp_ms'] < self.retention_ms]
                rows = rows[-(self.max_events-1):] if self.max_events > 1 else []
                data = b''.join((json.dumps(row, sort_keys=True, separators=(',', ':'))+'\n').encode() for row in [*rows, clean])
                with self._staging(directory) as staging:
                    if corrupt:
                        # Preserve the first exact corrupt input before recovery.
                        # Reuse only identical evidence; never overwrite an occupied
                        # quarantine. No security/replay history is touched.
                        self._preserve_corrupt(directory, staging, raw)
                    self._publish(directory, staging, self.path.name, data, mode=stat.S_IMODE(os.fstat(fd).st_mode))


    def read(self, *, correlation=None, limit=20):
        """Bounded protected read for the owning OS user, never a bearer-ID lookup."""
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError('diagnostic bounds')
        if correlation is not None and (not isinstance(correlation, str) or not REFERENCE.fullmatch(correlation)):
            raise ValueError('invalid diagnostic correlation')
        with self._directory() as directory, self._file(directory, self.path.name, os.O_RDONLY) as fd:
            # Published inodes are immutable: an open reader sees either complete
            # snapshot, never the staging file. Reads create no sidecar or repair.
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            raw = self._read(fd)
            now = int(time.time() * 1000)
            events = []
            for line in raw.splitlines():
                row = json.loads(line)
                if not isinstance(row, dict):
                    raise ValueError('invalid diagnostic record')
                timestamp = row.get('timestamp_ms')
                if type(timestamp) is not int or timestamp < 0:
                    raise ValueError('invalid diagnostic record')
                if correlation is not None and not 0 <= now - timestamp < self.retention_ms:
                    continue
                if correlation is not None and row.get('correlation_id') != correlation:
                    continue
                clean = project_event(row)
                clean['timestamp_ms'] = timestamp
                events.append(clean)
            return events[-limit:]
