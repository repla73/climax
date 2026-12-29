"""Protected personal whole-tunnel stdio connection; no HTTP listener or OAuth credentials.

The existing M08 configuration owns the selection. Admission describes the entire
OpenAI connection, not an invented per-request app/human identity. The native
Application lane independently binds the isolated backend UID to its owner.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import selectors
import socket
import stat
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from datetime import datetime, timezone
from uuid import uuid4
from arch_gpt.diagnostics import event as diagnostic_event, public_control_failure, public_request_debug, public_readiness_diagnostic, READINESS_GUIDANCE
from arch_gpt.session_logs import SessionLog as DiagnosticLog
from arch_gpt.tunnel_associations import (TunnelAssociations, TunnelIdentity, association_context, tunnel_identity_context,
    TunnelVerificationUnavailable, TunnelAssociationChanged,
    TunnelIdentityChanged, TunnelTrustInvalidated)
from typing import Callable, Mapping

from jsonschema import Draft202012Validator
from arch_gpt.chatgpt_carrier import CONFIG_ENV, _carrier_object, _json_file
from arch_gpt.mcp import McpHttpApplication
from arch_gpt.mcp.http import HttpMessageError
from arch_gpt.openai_mcp import OpenAiMcpProtocol, OpenAiMcpHttpApplication, modern_request
from arch_gpt.mcp.protocol import SemanticMcpProtocol, ProtocolError, AVAILABLE_PROTOCOL_VERSIONS
from arch_gpt.security import (AuthorizationDecision, ExpiringSessionStore, FixedWindowRateLimiter,
    HashChainAuditLog, InternalAuthorizationBridge, ProtectedMcpHttpApplication, SecurityProfile)
from arch_gpt.security.audit import AuditEvent

# Private bridge limits count JSON payload bytes separately from its one LF.
# Native IPC/schema caps and the distinct request limits are unchanged.
_BRIDGE_RESPONSE_PAYLOAD_BYTES = 1_048_576
_BRIDGE_RESPONSE_FRAME_BYTES = _BRIDGE_RESPONSE_PAYLOAD_BYTES + 1


def selection(root: Path | Callable[[], Path], source: Mapping[str, str]):
    """Omission is legacy. A malformed/unsupported selection never falls back."""
    if CONFIG_ENV not in source:
        return None
    config = _json_file(Path(source[CONFIG_ENV]))
    if config.get('schema')=='climax.connection-projection/3':
        if set(config)!={'schema','settings','instance'}:raise ValueError('invalid_projection')
        config=config['settings']
        if config.get('schema')=='climax.connection-settings/3':return None
    if 'authentication' not in config:
        return None
    # Production callers resolve only when this selection actually consumes an
    # authentication schema; legacy configs without authentication need none.
    if callable(root):root = root()
    schema = json.loads((root/'schemas/climax-authentication-config.schema.json').read_text())
    Draft202012Validator(schema).validate(config['authentication'])
    auth = config['authentication']
    chat = auth['carriers'].get('chatgpt')
    if not chat:
        raise ValueError('ChatGPT identity is not selected')
    if chat['identity'] == 'descope':
        # Resolve only existing protected fields; no second provider registry.
        if chat['mapping_ref'] != 'profile' or auth['descope']['configuration_ref'] != 'profile':
            raise ValueError('unresolved selected OAuth profile')
        return None
    required = {'authentication', 'boundary', 'native'}
    selected = 'connection' if 'connection' in config else 'trial'
    required.add(selected)
    if not required <= set(config) or set(config) - required - {'brokers'}:
        raise ValueError('personal configuration fields differ')
    boundary, native = config['boundary'], config['native']
    if set(boundary) != {'transport', 'uid', 'context_digest', 'audit_path'}:
        raise ValueError('personal process boundary fields differ')
    if boundary['transport'] != 'tunnel_stdio' or type(boundary['uid']) is not int or boundary['uid'] != os.getuid():
        raise ValueError('personal boundary UID or transport differs')
    if set(native)-{'request_timeout_ms','gid'} != {'socket','uid','application','application_generation','session_ms'}:
        raise ValueError('native application fields differ')
    if 'gid' in native and (type(native['gid']) is not int or not 0<=native['gid']<=0xffffffff):raise ValueError('native operator group is invalid')
    timeout=native.get('request_timeout_ms',5000)
    if type(timeout) is not int or not 1000<=timeout<=120000:raise ValueError('native request timeout is invalid')
    if (native['uid'] == boundary['uid'] or type(native['uid']) is not int or native['uid'] < 0
            or native['application'] != chat['app_id'] or type(native['application_generation']) is not int
            or native['application_generation'] < 1 or type(native['session_ms']) is not int
            or not 1000 <= native['session_ms'] <= 86400000):
        raise ValueError('isolated native Application lane is required')
    for key in ('context_digest',):
        value = boundary[key]
        if not isinstance(value,str) or len(value)!=64 or any(c not in '0123456789abcdef' for c in value):
            raise ValueError('boundary digest is invalid')
    # Retain old protected route fields when present; an identity-only trial
    # requires no host enrollment, broker route or invented target.
    if 'brokers' in config:
        if not isinstance(config['brokers'],dict) or not 1 <= len(config['brokers']) <= 128:
            raise ValueError('native routes are invalid')
        for row in config['brokers'].values():
            if set(row) != {'socket','uid','project_id','host_generation','owner'}:
                raise ValueError('native route fields differ')
    trial = config[selected]
    full = selected == 'connection'
    if full and 'brokers' not in config:
        raise ValueError('full connection requires explicit native routes')
    identity_mode = isinstance(trial, dict) and trial.get('schema') == 'climax.dedicated-tunnel/2'
    if identity_mode:
        if (not full or set(trial) != {'schema','scope','trust_mode','tunnel','metadata_credential'}
                or trial['scope'] != 'provider_permitted_callers' or trial['trust_mode'] != 'provider_tunnel_id'):
            raise ValueError('explicit whole-tunnel selection required')
        actual = tunnel_identity_context(trial['tunnel'])
        expected = trial['tunnel']
    else:
        if (not isinstance(trial, dict) or set(trial) != {'schema','scope','associations','metadata_credential'}
                or trial['schema'] != ('climax.dedicated-tunnel/1' if full else 'climax.tunnel-association-trial/1')
                or trial['scope'] != ('provider_permitted_callers' if full else 'whole_tunnel_read_only')):
            raise ValueError('explicit whole-tunnel selection required')
        actual = association_context(trial['associations'])
        expected = trial['associations']
    if (actual != expected or actual['id'] != chat['tunnel_id']
            or boundary['context_digest'] != connection_digest(config)):
        raise ValueError('trial association binding differs')
    credential = Path(trial['metadata_credential'])
    if not credential.is_absolute():raise ValueError('protected metadata credential path required')
    return config


def trial_digest(config):
    return hashlib.sha256(json.dumps({'schema':'climax.tunnel-trial-context/2',
        'scope':'whole_tunnel_read_only','audit_path':config['boundary']['audit_path'],
        'associations':association_context(config['trial']['associations']),
        'application':config['native']['application'],
        'generation':config['native']['application_generation']},sort_keys=True,separators=(',',':')).encode()).hexdigest()


def connection_digest(config):
    if 'connection' not in config:
        return trial_digest(config)
    # Full admission binds protected installation facts, never caller assertions.
    chat = config['authentication']['carriers']['chatgpt']
    boundary = config['boundary']
    payload = {
        'schema':'climax.openai-connection-context/3',
        'audit_path':boundary['audit_path'],
        'scope':'provider_permitted_callers',
        'principal':config['authentication']['owner_principal'],
        'connection':chat, 'native':config['native'], 'brokers':config['brokers'],
        'transport':{k:boundary[k] for k in ('transport','uid')},
    }
    selected = config['connection']
    if selected.get('schema') == 'climax.dedicated-tunnel/2':
        if selected.get('trust_mode') != 'provider_tunnel_id' or selected.get('scope') != 'provider_permitted_callers':
            raise ValueError('explicit whole-tunnel selection required')
        payload.update(schema='climax.openai-connection-context/4',
            connection_schema='climax.dedicated-tunnel/2', trust_mode='provider_tunnel_id',
            tunnel=tunnel_identity_context(selected['tunnel']))
    else:
        payload['associations'] = association_context(selected['associations'])
    return hashlib.sha256(json.dumps(payload,sort_keys=True,separators=(',',':')).encode()).hexdigest()


def approval_generation_key(config):
    """Fence one native approval generation, not mutable runtime settings.

    The protected journal belongs to this installation/connection. Native
    configuration must not move that journal within an application generation.
    The key grants nothing; native admission independently checks the generation.
    """
    return 'id:' + hashlib.sha256(json.dumps({
        'schema':'climax.tunnel-approval-generation/1',
        'application':config['native']['application'],
        'application_generation':config['native']['application_generation'],
    },sort_keys=True,separators=(',',':')).encode()).hexdigest()


GENERATION_FENCE = 'tunnel_association_generation_invalidated'
VERIFICATION_UNRESOLVED = 'tunnel_verification_unresolved'


def _withdraw_generation(config):
    from arch_gpt.configuration import ControlClient, ConfigurationError
    native = config['native']
    try:
        client = ControlClient(Path(native['socket']), min(60, native.get('request_timeout_ms', 5000)/1000))
        client.invalidate_tunnel(native['uid'], native['application_generation'],
                                 config['boundary']['context_digest'])
    except (OSError, ConfigurationError):
        # A lost reply cannot establish native revocation. The
        # durable intent/denial remains, retry only this surrender.
        return False
    else:
        return True

def open_personal_audit(config, maximum_event_bytes):
    def withdraw_pending(key):
        if key == approval_generation_key(config):
            _withdraw_generation(config)
    return HashChainAuditLog.from_jsonl(Path(config['boundary']['audit_path']),
        maximum_event_bytes=maximum_event_bytes, on_failed_intent=withdraw_pending)


class AssociationApproval:
    """Current HTTPS observation and durable fence, including runner preflight.

    Legacy contexts monitor associations, with the documented inability to detect
    a transient change-and-restore. Explicit /2 contexts trust OpenAI's present
    and future permitted callers and check only the exact tunnel identity.
    Neither mode infers per-request humans/apps or treats metadata as Use proof.
    """
    def __init__(self, config, audit):
        self.config, self.audit = config, audit
        selected = config.get('connection', config.get('trial'))
        self.observer = (TunnelIdentity(selected['tunnel'], Path(selected['metadata_credential']))
            if selected.get('schema') == 'climax.dedicated-tunnel/2'
            else TunnelAssociations(selected['associations'], Path(selected['metadata_credential'])))
        self.digest = connection_digest(config)
        self.approval_key = approval_generation_key(config)
        self._fence_recorded = False
        self._native_retired = False
        self._confirmed_loss = False
        self._verification_unavailable = False
        self._verification_lock = threading.Lock()
        self._unresolved = False
        interrupted = audit.interrupted_verification
        recorded = False
        # The existing audit owner verifies this chain and holds its writer lease.
        # Reopening never clears a fence for the same approved generation.
        path = Path(config['boundary']['audit_path'])
        if path.exists():
            with path.open() as stream:
                for line in stream:
                    event = json.loads(line)['event']
                    code = event.get('error_code')
                    # Legacy records erased both cause and approval generation.
                    # An unknown digest is not proof of an unrelated/older grant.
                    # Explicit native re-enrollment is required; never guess a
                    # generation, rewrite history or auto-clear this journal.
                    legacy = code == 'tunnel_trust_invalidated'
                    key = event.get('correlation_id')
                    if code in (GENERATION_FENCE, VERIFICATION_UNRESOLVED) and (not isinstance(key,str)
                            or len(key)!=67 or not key.startswith('id:')
                            or any(c not in '0123456789abcdef' for c in key[3:])):
                        raise ValueError('invalid_tunnel_approval_fence')
                    if legacy or (code == GENERATION_FENCE and key == self.approval_key):
                        self.observer.invalidated = True
                        self._fence_recorded = True
                        self._confirmed_loss |= not legacy
                    if code == VERIFICATION_UNRESOLVED and key == self.approval_key:
                        self._unresolved = True
                    if key == interrupted and code in (GENERATION_FENCE, VERIFICATION_UNRESOLVED):
                        recorded = True
        if interrupted is not None:
            # A crash after the remote observation can erase knowledge of a
            # mismatch. Record uncertainty under the *original* generation,
            # even when the next opener is a different generation.
            self._unresolved |= interrupted == self.approval_key and not self._confirmed_loss
            try:
                if not recorded:
                    audit.append(AuditEvent(str(uuid4()),datetime.now(timezone.utc).isoformat(),
                        'authentication','denied',None,'POST','/mcp',503,
                        correlation_id=interrupted,error_code=VERIFICATION_UNRESOLVED))
                audit.verification_intent(interrupted, None)
            finally:
                # The interruption cannot establish a mismatch. It does mean
                # prior sessions of this exact approval must stop authorizing work.
                if self._unresolved:
                    self._retire_generation()
        elif self._unresolved:
            self._retire_generation()

    def _record_fence(self):
        # An ambiguous legacy denial blocks the route, but cannot select a
        # generation to retire. A confirmed loss withdraws even existing
        # sessions independently of a failed local append.
        try:
            if not self._fence_recorded:
                self.audit.append(AuditEvent(str(uuid4()),datetime.now(timezone.utc).isoformat(),
                    'authentication','denied',None,'POST','/mcp',503,
                    correlation_id=self.approval_key,error_code=GENERATION_FENCE))
                self._fence_recorded = True
        finally:
            if self._confirmed_loss:
                self._retire_generation()

    def _retire_generation(self):
        if self._native_retired:
            return
        self._native_retired = _withdraw_generation(self.config)

    def check(self):
        with self._verification_lock:
            return self._verify()

    def _verify(self):
        if self.observer.invalidated:
            # A failed append still fences this process. A later call may only
            # finish recording the denial, never retry an operation or approval.
            self._record_fence()
            raise TunnelTrustInvalidated()
        if self._unresolved:
            self._retire_generation()
            raise TunnelVerificationUnavailable()
        self.audit.verification_intent(None, self.approval_key)
        try:
            observed = self.observer.check()
        except (TunnelAssociationChanged, TunnelIdentityChanged):
            self.observer.invalidated = True
            self._confirmed_loss = True
            self._record_fence()
            if self._native_retired:
                self.audit.verification_intent(self.approval_key, None)
            raise TunnelTrustInvalidated() from None
        except TunnelVerificationUnavailable as exc:
            self._verification_unavailable = True
            self.audit.append(AuditEvent(str(uuid4()),datetime.now(timezone.utc).isoformat(),
                'authentication','denied',None,'POST','/mcp',503,
                correlation_id=self.approval_key,error_code=exc.reason))
            self.audit.verification_intent(self.approval_key, None)
            raise
        if self._verification_unavailable:
            self.audit.append(AuditEvent(str(uuid4()),datetime.now(timezone.utc).isoformat(),
                'authentication','allowed',None,'POST','/mcp',200,
                correlation_id=self.approval_key,error_code='tunnel_verification_recovered'))
            self._verification_unavailable = False
        self.audit.verification_intent(self.approval_key, None)
        return observed


class TunnelBoundaryError(PermissionError):
    """Local process/deployment evidence failed, independently of associations."""


class TrialBoundary(AssociationApproval):
    """Actual MCP requests additionally require the protected stdio boundary."""
    def __init__(self, config, audit):
        self.transport = StdioBoundary(config)
        try:
            super().__init__(config, audit)
            self.check()
        except BaseException:
            self.transport.close()
            raise

    def check(self):
        try:
            self.transport.check()
        except Exception:
            raise TunnelBoundaryError('runtime_boundary_failed') from None
        return super().check()


class StdioBoundary:
    """Kernel-observed pipes and parent executable, never request declarations.

    Same-UID processes belong to the admitted application trust domain. Installation
    must allocate that UID exclusively to this supervisor/client/backend cohort.
    Native authority requires it to differ from the local operator UID.
    """
    def __init__(self, config):
        self.config = config
        from arch_gpt.connection_launch_policy import ProviderDeployment
        from arch_gpt.runtime_root import resolve_runtime_root
        try:self.deployment = ProviderDeployment(resolve_runtime_root(None,mode="personal"),config,require_lease=False)
        except (ValueError,OSError) as exc:raise PermissionError('unadmitted_deployment') from exc
        self.parent = os.getppid()
        try:
            self.started = self._start()
            self.check()
        except BaseException:
            self.deployment.close()
            raise

    def close(self):
        self.deployment.close()

    def _start(self):
        return Path(f'/proc/{self.parent}/stat').read_text().rsplit(')',1)[1].split()[19]

    def check(self):
        self.deployment.check()
        b = self.config['boundary']
        if os.getppid()!=self.parent or self._start()!=self.started or os.getuid()!=b['uid']:
            raise PermissionError('unadmitted_process')
        expected = Path(self.deployment.client['path'])
        if not expected.is_absolute() or expected.resolve(strict=True)!=expected:
            raise PermissionError('unadmitted_executable')
        info = expected.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid not in {0,os.getuid()} or info.st_mode & 0o022:
            raise PermissionError('unsafe_executable')
        actual = Path(f'/proc/{self.parent}/exe')
        if not os.path.samefile(actual,expected) or hashlib.sha256(actual.read_bytes()).hexdigest()!=self.deployment.client['sha256']:
            raise PermissionError('unadmitted_parent')
        # A parent holding both pipe endpoints is the actual stdio transport.
        fds = set()
        for path in Path(f'/proc/{self.parent}/fd').iterdir():
            try:
                fds.add(os.readlink(path))
            except FileNotFoundError:
                # Closed unrelated descriptors are transient. Both transport
                # pipes and the unchanged parent identity remain mandatory.
                continue
        if os.getppid()!=self.parent or self._start()!=self.started:
            raise PermissionError('unadmitted_process')
        for fd in (0,1):
            if not stat.S_ISFIFO(os.fstat(fd).st_mode) or os.readlink(f'/proc/self/fd/{fd}') not in fds:
                raise PermissionError('unprotected_stdio')
        raw = Path(f'/proc/{self.parent}/environ').read_bytes()
        env = dict(x.split(b'=',1) for x in raw.split(b'\0') if b'=' in x)
        if not _tunnel_environment_matches(self.config, env):
            raise PermissionError('wrong_tunnel_boundary')
        # The dedicated launcher uses no profile/alternate control-plane target.
        args=Path(f'/proc/{self.parent}/cmdline').read_bytes().split(b'\0')[1:]
        if [x for x in args if x] not in ([b'run'], [b'run',b'--log.level=error']):
            raise PermissionError('unadmitted_tunnel_configuration')


def _tunnel_environment_matches(config, env):
    """Check actual parent bytes against the reviewed control-plane context."""
    tunnel = config['authentication']['carriers']['chatgpt']['tunnel_id'].encode()
    allowed = {b'CONTROL_PLANE_TUNNEL_ID', b'CONTROL_PLANE_API_KEY'}
    selected = config.get('connection', {})
    organization = None
    if selected.get('schema') == 'climax.dedicated-tunnel/2':
        organization = tunnel_identity_context(selected['tunnel'])['organization_id']
    if organization is not None:
        allowed.add(b'CONTROL_PLANE_ORGANIZATION_ID')
        if env.get(b'CONTROL_PLANE_ORGANIZATION_ID') != organization.encode():
            return False
    return (env.get(b'CONTROL_PLANE_TUNNEL_ID') == tunnel and b'MCP_SERVER_URL' not in env
        and not any(k.startswith(b'TUNNEL_CLIENT_') for k in env)
        and not any(k.startswith(b'CONTROL_PLANE_') and k not in allowed for k in env))


class ConfigurationObservation:
    """Conditional diagnostic row, never session or execution admission.

    Every read still reaches the authenticated canonical owner. The retained
    row is usable only after that owner confirms its exact opaque watermark.
    """
    def __init__(self):
        self.identity=(os.getpid(),os.getuid(),os.geteuid())
        self.tag=None;self.row=None;self.closed=False

    def clear(self):self.tag=None;self.row=None

    def read(self,exchange):
        try:
            if self.closed or self.identity!=(os.getpid(),os.getuid(),os.geteuid()):
                raise ValueError('configuration_observation_scope')
            value=exchange('configuration/observe',{'if_observation':self.tag})
            if isinstance(value,dict) and set(value)=={'configuration_error'}:
                self.clear();return value
            if (not isinstance(value,dict) or type(value.get('unchanged')) is not bool
                    or not isinstance(value.get('observation'),str)
                    or not re.fullmatch('[0-9a-f]{64}',value['observation'])):
                raise ValueError('invalid_response')
            if value['unchanged']:
                if set(value)!={'observation','unchanged'} or self.row is None or value['observation']!=self.tag:
                    raise ValueError('invalid_response')
            else:
                if set(value)!={'observation','unchanged','configuration'} or not isinstance(value['configuration'],dict):
                    raise ValueError('invalid_response')
                self.row=value['configuration'];self.tag=value['observation']
            return self.row
        except BaseException:
            self.clear();raise

    def close(self):self.clear();self.closed=True


class BeforeBridgeSend(TimeoutError):
    """The local frame deadline elapsed before we forwarded any bytes."""
    code='not_sent'


class NativeCarrier:
    def __init__(self, root:Path, config, boundary:TrialBoundary, *, deployment, bridge_name='personal-bridge.mjs', initial=None):
        if bridge_name not in {'personal-bridge.mjs','provider-bridge.mjs'}:raise ValueError('invalid_bridge')
        self.initial={'config':config} if initial is None else initial
        self.root, self.boundary, self.config = root, boundary, config
        self.runtime_revision=None
        self.observation=ConfigurationObservation()
        self.audit_changed=None
        self.diagnostics = DiagnosticLog(Path(config['boundary']['audit_path']+'.diagnostics'))
        from arch_gpt.connection_launch_policy import inherited_deployment_fds
        deployment.admission_check()
        # OpenAI may close inherited FDs. This admitted backend independently
        # watches the fixed public hint before its initial native configuration.
        self.background = None
        if bridge_name == 'personal-bridge.mjs':
            from arch_gpt.connection_observation import BackgroundObservation, observation_paths
            self.background = BackgroundObservation(observation_paths(config,
                os.environ.get(CONFIG_ENV), deployment=deployment))
        self.personal_bridge = bridge_name == 'personal-bridge.mjs'
        self.request_deadline = None
        self.request_correlation = None
        self.control_socket = None
        self._close_lock = threading.Lock()
        child = None
        try:
            command=[str(root/'packages/ingress/bundle/node'),
                '--max-old-space-size=128',str(root/'packages/ingress/bundle'/bridge_name)]
            fds=inherited_deployment_fds()
            if bridge_name=='provider-bridge.mjs':
                # A blocked primary pipe cannot own the only route for an
                # authorized cancel. Both lanes terminate at the same bridge.
                self.control_socket,child=socket.socketpair()
                self.control_socket.setblocking(False)
                fds+= (child.fileno(),)
                command.append(str(child.fileno()))
            self.process = subprocess.Popen(command,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'},bufsize=0,pass_fds=fds)
        except BaseException:
            if self.background is not None:self.background.close()
            if self.control_socket is not None:self.control_socket.close()
            raise
        finally:
            if child is not None:child.close()
        os.set_blocking(self.process.stdin.fileno(), False)
        os.set_blocking(self.process.stdout.fileno(), False)
        os.set_blocking(self.process.stderr.fileno(), False)
        self.current_correlation=None
        self.rejection_code=None
        self.diagnostics_enabled=True
        self.configuration_revision=None
        self.first=True

    def _record_diagnostic(self, value):
        # Debug storage is optional, not execution admission or outcome evidence.
        # Disk, rotation and formatting failures must never poison a valid reply.
        try:
            if self.diagnostics_enabled:
                self.diagnostics.append(value)
        except Exception:
            pass

    def exchange(self, method, params, *, config=None, provider_submit=None, deadline=None,
                 control=False, queue_ms=None):
        started=time.monotonic()
        correlation,request_digest=provider_submit or (getattr(self,'request_correlation',None) or str(uuid4()),None)
        if not control:self.current_correlation=correlation
        if deadline is None:deadline=getattr(self,'request_deadline',None)
        timeout=self.config['native'].get('request_timeout_ms',5000)
        # Legacy standalone exchanges have no caller duration. All admitted
        # foreground frames share one deadline, including Python-side work.
        if deadline is None:deadline=started+timeout/1000
        deadline=min(deadline,started+timeout/1000)
        if control:
            if self.first or self.control_socket is None or config is not None or method not in {'dispatch','backend/call'}:
                raise ValueError('control_unavailable')
            writer=reader=self.control_socket
        else:
            writer,reader=self.process.stdin,self.process.stdout
        if self.diagnostics_enabled and not method.startswith('configuration/'):
            self._record_diagnostic(diagnostic_event('ingress',correlation,stage='ingress',revision=self.configuration_revision,
                    submit_request_sha256=request_digest,queue_ms=queue_ms))
        value={'method':method,'params':params,'correlation_id':correlation}
        if self.first:
            value.update(getattr(self,'initial',{'config':self.config}))
        if config is not None:value['config']=config
        data=json.dumps(value,separators=(',',':'),allow_nan=False).encode()
        # A diagnostic correlation can span several exchanges. Bind the
        # response to a fresh frame nonce, outside signed command bytes.
        frame=str(uuid4())
        remaining=int((deadline-time.monotonic())*1000)
        if remaining<1:raise BeforeBridgeSend('deadline_before_send')
        timing={'frame_id':frame,'remaining_ms':remaining}
        # The Linux parent and private child share CLOCK_MONOTONIC. Include
        # cold process startup and pipe wait without changing signed payloads.
        if getattr(self,'personal_bridge',False):
            timing['deadline_monotonic_ms']=int(deadline*1000)
        metadata=json.dumps(timing,separators=(',',':')).encode()
        data=data[:-1]+b','+metadata[1:]+b'\n'
        prefix=frame.encode('ascii')+b' '
        if len(data)>2097152:
            raise ValueError('request_limit')
        pending=bytearray()
        try:
            with selectors.DefaultSelector() as poll:
                poll.register(writer,selectors.EVENT_WRITE)
                sent=0
                while sent<len(data):
                    if not poll.select(max(0,deadline-time.monotonic())) or time.monotonic()>=deadline:
                        raise TimeoutError('native_outcome_unavailable')
                    # A failure on the other lane may retire both descriptors.
                    # Keep lookup and nonblocking I/O atomic with respect to close.
                    with self._close_lock:
                        count=os.write(writer.fileno(),data[sent:])
                    if not count:raise BrokenPipeError('native_outcome_unavailable')
                    sent+=count
                poll.unregister(writer)
                poll.register(reader,selectors.EVENT_READ)
                if not control:poll.register(self.process.stderr,selectors.EVENT_READ)
                while b'\n' not in pending:
                    ready=poll.select(max(0,deadline-time.monotonic()))
                    if not ready or time.monotonic()>=deadline:
                        raise TimeoutError('native_outcome_unavailable')
                    for key,_ in ready:
                        with self._close_lock:
                            part=os.read(key.fileobj.fileno(),65536)
                        if key.fileobj is self.process.stderr:
                            # Fixed diagnostic codes only; never copy library
                            # exception text, credentials or command arguments.
                            if not part:poll.unregister(self.process.stderr)
                            elif self.diagnostics_enabled:self._record_diagnostic(diagnostic_event('unavailable',correlation,stage='transport',revision=self.configuration_revision))
                            continue
                        if not part or len(pending)+len(part)>_BRIDGE_RESPONSE_FRAME_BYTES+len(prefix):
                            raise ValueError('native_response_unavailable')
                        pending.extend(part)
            line,extra=pending.split(b'\n',1)
            # This pipe has exactly one outstanding request. Coalesced extra
            # response bytes must not become another request's pending reply.
            if not line.startswith(prefix) or len(line)>_BRIDGE_RESPONSE_PAYLOAD_BYTES+len(prefix) or extra:
                raise ValueError('native_response_unavailable')
            result=_carrier_object(bytes(line[len(prefix):]))
            if 'correlation_id' in result and result['correlation_id']!=correlation:
                raise ValueError('native_response_unavailable')
            if not control:self.first=False
            settings=result.pop('diagnostic_settings',None)
            if settings is not None:
                try:
                    if (not isinstance(settings,dict) or set(settings)!={'enabled','max_events','retention_ms','revision'}
                            or type(settings['enabled']) is not bool or type(settings['revision']) is not int):
                        raise ValueError('invalid_diagnostic_settings')
                    log=DiagnosticLog(self.diagnostics.path,max_events=settings['max_events'],retention_ms=settings['retention_ms'])
                    self.diagnostics=log
                    self.diagnostics_enabled=settings['enabled'];self.configuration_revision=settings['revision']
                except Exception:
                    # Invalid optional settings disable logging, never turn an
                    # acknowledged execution into a retry-provoking failure.
                    self.diagnostics_enabled=False
            # Reconstruct the public projection from closed pairs, never from the
            # protected record or native exception text. Logging can be disabled.
            context=result.pop('failure_context',None)
            if ('failure' in result and result.get('correlation_id')==correlation
                    and method=='tools/call' and params.get('name') in {
                        'climax_execution_status','climax_execution_collect','climax_execution_cancel'}):
                safe=public_control_failure(context,correlation)
                if safe is not None:result['failure_context']=safe
            readiness=result.pop('readiness_diagnostic',None)
            if ('failure' in result and result.get('correlation_id')==correlation
                    and method=='tools/call' and params.get('name') in {
                        'climax_host_control','climax_execution_status','climax_execution_collect','climax_execution_cancel'}):
                safe_readiness=public_readiness_diagnostic(readiness,correlation)
                if safe_readiness is not None:result['readiness_diagnostic']=safe_readiness
            debug=result.pop('debug',None)
            safe_debug=public_request_debug(debug,correlation)
            if safe_debug is not None:result['debug']=safe_debug
            diagnostic=result.pop('diagnostic',None)
            if isinstance(diagnostic,dict) and self.diagnostics_enabled:
                self._record_diagnostic(diagnostic_event(diagnostic.get('code'),correlation,
                    stage=diagnostic.get('stage'),revision=diagnostic.get('configuration_revision'),
                    preparation=diagnostic.get('preparation'),
                    submit_request_sha256=request_digest or diagnostic.get('submit_request_sha256'),
                    provider_submit_result=diagnostic.get('provider_submit_result'),
                    request_debug=diagnostic.get('request_debug'),submit_context=diagnostic.get('submit_context'),submit_timings=diagnostic.get('submit_timings'),session_context=diagnostic.get('session_context'),submit_selection=diagnostic.get('submit_selection'),control_context=diagnostic.get('control_context')))
            return result
        except BaseException:
            try:
                if self.diagnostics_enabled:self._record_diagnostic(diagnostic_event('native_outcome_unavailable',correlation,
                    stage='transport',revision=self.configuration_revision,submit_request_sha256=request_digest,request_debug={
                        'schema':'climax.request-debug/1','correlation_id':correlation,'phase':'dispatch_unknown',
                        'request_outcome':'unknown','execution_state':'unknown'}))
            finally:self.close()  # Poison uncertain forwarding; never reopen/retry.
            raise

    def refresh(self):
        """Managed lifecycle on the stdio request loop, including idle time.
        Never overlaps a forwarded request or retries an execution. Only this
        carrier's private bridge and protected projection are changed.
        """
        return self._scheduled_refresh(background=False)

    def refresh_background(self):
        return self._scheduled_refresh(background=True)

    def _scheduled_refresh(self, *, background):
        schedule = getattr(self, 'background', None)
        desired = None
        failed = True
        if schedule is not None:schedule.begin()
        try:
            desired = self.observation.read(self.exchange) if background or schedule is not None else self.exchange('configuration/read', {})
            result = self._refresh_configuration(desired)
            failed = 'configuration_error' in desired
            return result
        finally:
            if schedule is not None and not schedule.closed:
                schedule.complete(desired, failed=failed)

    def _refresh_configuration(self,desired):
        if desired.get('configuration_error')=='config_missing':return False
        if desired.get('enabled') is False or desired.get('configuration_error')=='config_connection_denied':
            self.close()
            raise PermissionError('connection_disabled')
        if 'configuration_error' in desired:return True
        if not desired['apply_requested'] or desired['error'] is not None:return True
        revision=desired['revision']
        if self.runtime_revision==revision and desired['applied']:return True
        proof={'revision':revision,'settings_digest':desired['settings_digest'],'error':None}
        audit=self.boundary.audit
        replacement_audit=None
        boundary=None
        code='runtime_projection_differs'
        try:
            config=selection(self.root,{CONFIG_ENV:desired['configuration_ref']})
            if config!=desired['settings']:raise ValueError('runtime_projection_differs')
            if 'projection' in desired and _json_file(Path(desired['configuration_ref']))!=desired['projection']:
                raise ValueError('runtime_projection_differs')
            code='runtime_boundary_failed'
            if config['boundary']['audit_path']!=self.config['boundary']['audit_path']:
                if (config['native']['application']==self.config['native']['application']
                        and config['native']['application_generation']==self.config['native']['application_generation']):
                    raise ValueError('runtime_boundary_failed')
                replacement_audit=open_personal_audit(config,audit.maximum_event_bytes)
            boundary=TrialBoundary(config,replacement_audit or audit)
            code='runtime_reload_failed'
            reply=self.exchange('configuration/configure',proof,config=config)
            expected={'revision':revision,'settings_digest':desired['settings_digest'],
                'context_digest':config['boundary']['context_digest'],
                'request_timeout_ms':config['native'].get('request_timeout_ms',5000)}
            if reply!=expected:raise ValueError('runtime_reload_failed')
            diagnostics=desired['diagnostics']
            log=DiagnosticLog(Path(config['boundary']['audit_path']+'.diagnostics'),
                max_events=diagnostics['max_events'],retention_ms=diagnostics['retention_ms'])
            previous_transport=getattr(self.boundary,'transport',None)
            self.config,self.boundary=config,boundary
            if previous_transport is not None:previous_transport.close()
            self.diagnostics,self.diagnostics_enabled=log,diagnostics['enabled']
            self.configuration_revision=revision
            if replacement_audit is not None:
                self.audit_changed(replacement_audit)
                audit.close();replacement_audit=None
            # Python boundary/configuration and Node ports are now effective.
            # Native acknowledgment is revision/digest-bound and idempotent.
            adopted=self.exchange('configuration/adopted',proof)
            if adopted.get('applied') is True and adopted.get('revision')==revision:
                self.runtime_revision=revision
        except Exception:
            if boundary is not None and boundary is not self.boundary:
                transport=getattr(boundary,'transport',None)
                if transport is not None:transport.close()
            if replacement_audit is not None:replacement_audit.close()
            if self.process.poll() is None:
                self.exchange('configuration/adopted',{**proof,'error':code})
            if self.diagnostics_enabled:
                self._record_diagnostic(diagnostic_event(code,str(uuid4()),stage='configuration',revision=revision))
        return True

    def begin_request(self):
        self.current_correlation=None
        self.request_correlation=str(uuid4())
        self.request_deadline=time.monotonic()+self.config['native'].get('request_timeout_ms',5000)/1000
        self.rejection_code=None

    def end_request(self):
        self.request_deadline=None
        self.request_correlation=None

    def protected_rejection(self,status):
        correlation=self.current_correlation or self.request_correlation or str(uuid4())
        if (self.current_correlation is None or self.rejection_code) and self.diagnostics_enabled:
            code=self.rejection_code or {401:'authentication',403:'permission_denied',429:'rate_limited'}.get(status,'connection_unavailable')
            self._record_diagnostic(diagnostic_event(code,correlation,stage='ingress',revision=self.configuration_revision))
        return {'http_status':status,'correlation_id':correlation,
                'guidance':'Inspect the protected diagnostic using the correlation ID.'}

    def close(self):
        with self._close_lock:
            self._close_bridge()

    def _close_bridge(self):
        if getattr(self, 'background', None) is not None:self.background.close()
        self.observation.close()
        if self.process.poll() is None:
            self.process.terminate()
            try:self.process.wait(timeout=3)
            except subprocess.TimeoutExpired:self.process.kill();self.process.wait(timeout=3)
        if self.control_socket is not None:self.control_socket.close()
        for stream in (self.process.stdin,self.process.stdout,self.process.stderr):
            if stream:stream.close()
        transport=getattr(getattr(self,'boundary',None),'transport',None)
        if transport is not None:transport.close()


def _public_tool_label(method,params):
    """Only fixed public operation/view names; never reflect IDs or values."""
    if method!='tools/call' or not isinstance(params,dict):return None
    name=params.get('name')
    names={'climax_execution_submit','climax_execution_status','climax_execution_collect',
        'climax_execution_cancel','climax_execution_recover','climax_authority_control',
        'climax_host_control','climax_identity_whoami'}
    if not isinstance(name,str) or name not in names:return None
    args=params.get('arguments')
    if not isinstance(args,dict):return name
    if name=='climax_host_control':
        action=args.get('action')
        return name+' '+action if isinstance(action,str) and action in {'capabilities','inventory'} else name
    request=args.get('request')
    if name!='climax_authority_control' or not isinstance(request,dict):return name
    command=request.get('command')
    if not isinstance(command,str) or command not in {'status','inspect','manage'}:return name
    label=name+' '+command
    view=request.get('view')
    if command=='inspect' and isinstance(view,str) and view in {
        'connection_configuration','self','current_principal','groups','configuration','local_admissions',
        'installation','enrollment','principals','access','providers','links','entitlements','sessions','hosts','application'}:
        label+='/'+view
    return label


def _public_input_validation(value):
    """Mirror only bounded schema-owned corrections, never submitted values."""
    if not isinstance(value,dict) or set(value)!={'field','message'}:return None
    field,message=value['field'],value['message']
    fields=set(('request command request_id commands kind executable argv args content sequence '
        'environment name value timeout_ms request_hex owner runtime broker_ref broker_generation '
        'store_uuid store_generation operation_id cursor include_details target project_id host_ref '
        'host_generation action principal').split())
    if not isinstance(field,str) or not 1<=len(field)<=192 or not field.startswith('/'):return None
    if field!='/' and not all(part in fields or re.fullmatch(r'[0-9]{1,4}',part)
                              for part in field[1:].split('/')):return None
    # Exact public strings from carriers/personal.ts; new corrections stay in
    # structured data until explicitly admitted here for text-only clients.
    messages={
        'Use a tool name from tools/list.',
        'Supply exactly one top-level form: {query: recovery.query} or {request_id: "original-command-id"}. Do not wrap request_id in command.',
        'For access, supply the native principal ID. For application, supply the application ID in principal. This selector must not be omitted or null.',
        'Supply exactly one of command or request_hex.',
        'Use the matching input shape in this tool’s schema.',
        'Required field is missing.',
        'Remove fields not defined by this tool’s schema.',
        'Value must match this field’s type, format and limits in the tool schema.',
        'Use an exact executable path from climax_host_control inventory; shell/script may omit executable to use the configured shell.',
        'Use a positive timeout at most profile.timeout_ms from connection_configuration.',
        'Use unique environment names with literal values and no NUL.',
        'Follow the command schema and its UTF-8 byte limits.',
        'Use canonical unsigned native request JSON encoded as lowercase hex, or use command to avoid manual encoding.',
    }
    if not isinstance(message,str) or message not in messages:return None
    return f'Invalid input at {field}: {message}'


class PersonalProtocol(OpenAiMcpProtocol):
    def __init__(self,carrier):
        super().__init__(None,None,supported_protocol_versions=AVAILABLE_PROTOCOL_VERSIONS)
        self.carrier=carrier

    def _initialize(self,session,params):
        result=super()._initialize(session,params)
        result['serverInfo']=self.server_info()
        result['instructions']=self.instructions()
        return result

    @staticmethod
    def server_info():
        return {'name':'climax','version':'1.0.0','description':'Private CLImax connection bound to the original owner'}

    def instructions(self):
        instructions='Explicit whole-tunnel read-only association trial. All apps in the admitted context map to its configured native principal. Only non-sensitive native identity confirmation is available; execution, operation data and writes are denied.'
        if 'connection' in self.carrier.config:
            instructions=(
                'Every provider-permitted caller of this dedicated tunnel shares its explicitly admitted native principal. '
                'No individual caller attribution. Use existing native grants for execution and administration. '
                'Keep command.request_id and the original owner. On uncertain submission use climax_execution_recover '
                'with the retained query, or the original request_id for the current configured slot only. '
                'A correlation ID cannot identify the command. Never automatically resubmit. '
                'Cancel records intent. Check status and collect by original owner to verify actual termination. '
                'Retain output hex from cursor 0 through EOF, advancing by output.next_cursor. '
                'Check truncation separately. Use include_details on collect for full receipt and settlement.')
        return instructions

    def _exchange(self,method,params):
        request_label=_public_tool_label(method,params)
        try:result=self.carrier.exchange(method,params)
        except Exception as exc:
            correlation=getattr(self.carrier,'current_correlation',None)
            before=isinstance(exc,BeforeBridgeSend)
            phase='before_dispatch' if before else 'dispatch_unknown'
            debug=public_request_debug({'schema':'climax.request-debug/1','correlation_id':correlation,
                'phase':phase,'request_outcome':'failure' if before else 'unknown','execution_state':'unknown'},correlation)
            message=('Deadline expired before this tool call was forwarded' if before else
                'Native service unavailable; retain exact request and owner; do not automatically resubmit')
            if debug is not None:message+=f" (phase={phase}, correlation={correlation})"
            if request_label is not None:message+=f"; request: {request_label}"
            raise ProtocolError(-32003,message,{'correlation_id':correlation,'debug':debug} if debug else None) from exc
        if 'failure' in result:
            data={k:result[k] for k in ('correlation_id','guidance','recovery','validation') if k in result}
            message=result['failure']
            debug=public_request_debug(result.get('debug'),result.get('correlation_id'))
            if debug is not None:data['debug']=debug
            context=result.get('failure_context')
            safe=public_control_failure({k:context.get(k) for k in ('stage','code')},result.get('correlation_id')) if isinstance(context,dict) else None
            if (safe is not None and method=='tools/call' and params.get('name') in {
                    'climax_execution_status','climax_execution_collect','climax_execution_cancel'}):
                # Some MCP clients display only error.message, dropping data.
                # Keep the numeric code and coarse failure prefix compatible.
                message=f"{message}: {safe['code']} (stage={safe['stage']}, correlation={safe['correlation_id']}). {safe['guidance']}"
                data['failure_context']={k:safe[k] for k in ('stage','code','correlation_id')}
                data['guidance']=safe['guidance']
            elif debug is not None:
                message=f"{message} (phase={debug['phase']}, correlation={debug['correlation_id']}); execution_state={debug['execution_state']}. Preserve the original request and owner; do not automatically resubmit."
            readiness=public_readiness_diagnostic(result.get('readiness_diagnostic'),result.get('correlation_id'))
            if (readiness is not None and method=='tools/call' and params.get('name') in {
                    'climax_host_control','climax_execution_status','climax_execution_collect','climax_execution_cancel'}):
                message=f"{result['failure']}: {readiness['reason']} (correlation={readiness['correlation_id']}). {READINESS_GUIDANCE}"
                data['readiness_diagnostic']=readiness
                data['guidance']=READINESS_GUIDANCE
            if (result['failure']=='invalid_request' and result['http_status']==400
                    and method=='tools/call' and debug is not None and debug['phase']=='before_dispatch'):
                correction=_public_input_validation(result.get('validation'))
                if correction is not None:message+=' '+correction
            if request_label is not None:message+=f"; request: {request_label}"
            raise ProtocolError({400:-32602,401:-32001,403:-32002,503:-32003}[result['http_status']],message,data)
        return result

    def _list_tools(self,params):
        self._validate_meta_only(params)
        return self._exchange('tools/list',{})

    def _call_tool(self,params):
        self._validate_meta(params)
        return self._exchange('tools/call',params)


class PersonalAuthorizer:
    config=SimpleNamespace(required_scopes=frozenset({'climax:read'}),protected_resource_metadata_paths=())
    def __init__(self,carrier,ingress_limit=None):
        self.carrier=carrier
        self.ingress_limit=ingress_limit
    def authorize(self,headers):
        # Before metadata, configuration or session work, bound this entire
        # dedicated tunnel. Native actor checks and principal limits still run.
        if self.ingress_limit and not self.ingress_limit.consume('tunnel').allowed:
            self.carrier.rejection_code='rate_limited'
            return AuthorizationDecision(False,429,'rate_limited')
        try:
            if isinstance(self.carrier,NativeCarrier) and self.carrier.request_deadline is not None:
                self.carrier.refresh()
            self.carrier.boundary.check()
        except Exception as exc:
            code = ('tunnel_verification_unavailable' if isinstance(exc,TunnelVerificationUnavailable)
                else 'tunnel_trust_invalidated' if isinstance(exc,TunnelTrustInvalidated)
                else 'runtime_boundary_failed' if isinstance(exc,TunnelBoundaryError)
                else 'connection_unavailable')
            self.carrier.rejection_code=code
            # The security wrapper logs this reason too. Do not emit the old
            # ambiguous fence code for an ordinary request denial: only our
            # durable generation marker carries approval identity.
            reason = 'tunnel_reauthorization_required' if code=='tunnel_trust_invalidated' else code
            return AuthorizationDecision(False,503,reason)
        # External bearer/identity headers do not authenticate this surface.
        if any(k in headers for k in ('authorization','x-climax-owner','x-climax-verified','x-openai-app-id','x-openai-tunnel-id')):
            self.carrier.rejection_code='unexpected_identity_evidence'
            return AuthorizationDecision(False,401,'unexpected_identity_evidence')
        try:
            result=self.carrier.exchange('check',{})
            if 'failure' in result:return AuthorizationDecision(False,result['http_status'],result['failure'])
            return AuthorizationDecision(True,200,'owner_connection',principal_id='principal:'+hashlib.sha256(('climax.personal-session/1\0'+result['principal_id']).encode()).hexdigest(),granted_scopes=frozenset({'climax:read'}))
        except PermissionError:return AuthorizationDecision(False,401,'unadmitted_connection')
        except Exception:return AuthorizationDecision(False,503,'native_unavailable')


@dataclass
class PersonalRuntime:
    application: object
    audit_log: HashChainAuditLog
    carrier: NativeCarrier
    def close(self):self.carrier.close();self.audit_log.close()


def build_personal(root:Path,config)->PersonalRuntime:
    security=SecurityProfile.load(root)
    audit=open_personal_audit(config,security.maximum_event_bytes)
    carrier=boundary=None
    try:
        boundary=TrialBoundary(config,audit)
        carrier=NativeCarrier(root,config,boundary,deployment=boundary.transport.deployment)
        sessions=ExpiringSessionStore(security.maximum_sessions,security.session_idle_ttl_seconds)
        internal=InternalAuthorizationBridge()
        inner=OpenAiMcpHttpApplication(PersonalProtocol(carrier),authorizer=internal.authorize,
            allowed_origins=frozenset({'https://chatgpt.com','https://chat.openai.com'}),sessions=sessions)
        application=ProtectedMcpHttpApplication(inner,authorizer=PersonalAuthorizer(carrier,
            FixedWindowRateLimiter(security.requests_per_window,security.window_seconds)),
            rate_limiter=FixedWindowRateLimiter(security.requests_per_window,security.window_seconds),
            audit_log=audit,profile=security,internal_authorization=internal,session_store=sessions,
            required_scopes=frozenset({'climax:read'}))
        runtime=PersonalRuntime(application,audit,carrier)
        def adopt_audit(replacement):
            runtime.audit_log=replacement
            application._audit_log=replacement
        carrier.audit_changed=adopt_audit
        managed=carrier.refresh()
        if not managed:
            ready=carrier.exchange('check',{})
            if 'failure' in ready:raise ValueError('native_owner_admission_unavailable')
        return runtime
    except BaseException:
        if carrier:carrier.close()
        elif boundary is not None:boundary.transport.close()
        audit.close()
        raise


def _write_stdio(data,deadline):
    """A slow tunnel cannot pin the only stdio owner after forwarding."""
    stream=sys.stdout.buffer
    if deadline is None:
        stream.write(data)
        stream.flush()
        return
    try:fd=stream.fileno()
    except (AttributeError,OSError):
        # In-memory ASGI adapters cannot block on a kernel pipe.
        stream.write(data)
        stream.flush()
        return
    blocking=os.get_blocking(fd)
    os.set_blocking(fd,False)
    try:
        with selectors.DefaultSelector() as poll:
            poll.register(fd,selectors.EVENT_WRITE)
            pending=memoryview(data)
            while pending:
                if not poll.select(max(0,deadline-time.monotonic())) or time.monotonic()>=deadline:
                    raise TimeoutError('stdio_delivery_unconfirmed')
                written=os.write(fd,pending)
                if not written:raise BrokenPipeError('stdio_delivery_unconfirmed')
                pending=pending[written:]
    finally:
        os.set_blocking(fd,blocking)


async def serve_stdio(runtime:PersonalRuntime):
    """Only the guarded entrypoint can reach this in-memory ASGI transport.
    Reuse the actual MCP/security/session owners; no loopback HTTP listener.
    """
    session=None
    version=None
    while True:
        # One reader survives notification/deadline wakes; never replay a
        # frame. Configuration and MCP dispatch share this sequential owner.
        pending=asyncio.create_task(asyncio.to_thread(sys.stdin.buffer.readline,1048577))
        schedule = getattr(runtime.carrier, 'background', None)
        while not pending.done():
            if schedule is None:
                # Explicit standalone/legacy compatibility, outside the
                # installed-service bounded notification cost envelope.
                await asyncio.wait({pending}, timeout=.25)
                if not pending.done():runtime.carrier.refresh_background()
            elif await schedule.wait(pending):
                await asyncio.to_thread(runtime.carrier.refresh_background)
        raw=await pending
        if not raw:return
        if len(raw)>1048576 or not raw.endswith(b'\n'):raise ValueError('stdio_frame_limit')
        runtime.carrier.begin_request()
        deadline=getattr(runtime.carrier,'request_deadline',None)
        try:message=McpHttpApplication._json_object(raw)
        except HttpMessageError as exc:
            response=SemanticMcpProtocol.error_response(None,exc.code,exc.message)
            _write_stdio(json.dumps(response).encode()+b'\n',deadline)
            if isinstance(runtime.carrier,NativeCarrier):runtime.carrier.end_request()
            continue
        modern=modern_request(message)
        # An expired synthetic session must never be attached to a fresh
        # initialize. Modern messages do not consume or replace legacy state.
        if not modern and message.get('method')=='initialize' and 'id' in message:
            session=version=None
        headers=[(b'accept',b'application/json, text/event-stream'),(b'content-type',b'application/json')]
        if isinstance(runtime.carrier,NativeCarrier):
            headers.append((b'x-request-id',runtime.carrier.request_correlation.encode('ascii')))
        if session and not modern:
            headers.extend([(b'mcp-session-id',session),(b'mcp-protocol-version',version)])
        events=[]
        async def receive():return {'type':'http.request','body':raw,'more_body':False}
        async def send(event):events.append(event)
        try:
            await runtime.application({'type':'http','method':'POST','path':'/mcp','headers':headers},receive,send)
        finally:
            if isinstance(runtime.carrier,NativeCarrier):runtime.carrier.end_request()
        status=events[0]['status']
        response=b''.join(e.get('body',b'') for e in events[1:])
        if status==200 and not modern and message.get('method')=='initialize':
            session=dict(events[0].get('headers',[])).get(b'mcp-session-id')
            if session:version=json.loads(response)['result']['protocolVersion'].encode()
        if 'id' in message:
            # Preserve protocol errors (including modern version negotiation).
            # Security denials have no JSON-RPC body and remain sanitized.
            try:protocol_reply=json.loads(response)
            except (ValueError,TypeError):protocol_reply={}
            valid_error=isinstance(protocol_reply,dict) and protocol_reply.get('jsonrpc')=='2.0' and 'error' in protocol_reply and protocol_reply.get('id')==message['id']
            if status not in (200,202,204) and not valid_error:
                response=json.dumps({'jsonrpc':'2.0','id':message['id'],'error':{'code':({401:1001,403:1003}.get(status,1013) if modern else {401:-32001,403:-32002}.get(status,-32003)),'message':'Protected request denied','data':runtime.carrier.protected_rejection(status)}}).encode()
            _write_stdio(response+b'\n',deadline)
