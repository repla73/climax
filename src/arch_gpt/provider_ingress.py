"""Named provider HTTP ingress, independent of Workspace and browser identity.

Cloudflare forwards its original Access JWT to native verification. Tailscale
uses the real TLS peer and protected LocalAPI WhoIs. Forwarded identity headers
are never evidence. Both use the same native execution and retry domain.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import socket
import ssl
import stat
import struct
import time
from urllib.parse import quote, urlsplit
from uuid import uuid4
from arch_gpt.diagnostics import event as diagnostic_event

from arch_gpt.chatgpt_carrier import CONFIG_ENV, _json_file
from arch_gpt.configuration import decode
from arch_gpt.personal_chatgpt import NativeCarrier, ConfigurationObservation
from arch_gpt.security.rate_limit import FixedWindowRateLimiter

PROJECTION_SCHEMA = 'climax.connection-projection/3'
MAX_BODY = 262144


@dataclass
class _Call:
    correlation: str
    deadline: float
    peer: str = ''
    control: bool = False
    queue_ms: int = 0
    attempted: bool = False

    def remaining(self):
        ms = int((self.deadline - time.monotonic()) * 1000)
        if ms <= 0:
            raise ValueError('not_sent')
        return ms


def _action(request):
    # Scheduling hint only. The bridge verifies the entire request again,
    # including which verbs may be sent through its separate control pipe.
    if request.get('schema') == 'climax.native-backend-call/1':
        request = request.get('call')
        if not isinstance(request, dict):
            return None
        if request.get('action') != 'dispatch':
            return 'recover' if request.get('action') == 'recover' else None
    action = request.get('request')
    return action.get('action') if isinstance(action, dict) else None


class _PipeQueue:
    """One owner per framed pipe, including while an HTTP reader goes away."""
    def __init__(self):
        self.waiting = []
        self.owner = None
        self.overtakes = 0

    def locked(self):
        return self.owner is not None

    def _advance(self):
        if self.locked() or not self.waiting:
            return
        # FIFO within priority. Give the oldest waiter a turn after four
        # overtakes, even during a continuous stream of higher-priority work.
        index = 0 if self.overtakes >= 4 else min(
            range(len(self.waiting)), key=lambda i: self.waiting[i][0])
        self.overtakes = self.overtakes + 1 if index else 0
        _, self.owner = self.waiting.pop(index)
        self.owner.set_result(None)

    def _finished(self, task):
        self.owner = None
        self._advance()
        if not task.cancelled():
            task.exception()  # A detached caller never consumes a late failure.

    async def run(self, priority, fn, *args, call=None):
        if call and len(self.waiting) >= 32:
            raise ValueError('backpressure')
        entered = time.monotonic()
        turn = asyncio.get_running_loop().create_future()
        self.waiting.append((priority, turn))
        self._advance()
        try:
            async with asyncio.timeout(None if call is None else call.deadline - entered):
                await asyncio.shield(turn)
            if call:
                call.queue_ms = int((time.monotonic() - entered) * 1000)
                call.remaining()
            task = asyncio.create_task(asyncio.to_thread(fn, *args))
            task.add_done_callback(self._finished)
        except BaseException as exc:
            if self.owner is turn:
                self.owner = None
                self._advance()
            else:
                self.waiting.remove((priority, turn))
            if isinstance(exc, TimeoutError):
                raise ValueError('backpressure') from None
            raise
        # Cancellation cannot cancel to_thread. Only the worker's completion
        # callback releases ownership, never an abandoned HTTP coroutine.
        try:
            async with asyncio.timeout(None if call is None else call.deadline - time.monotonic()):
                return await asyncio.shield(task)
        except asyncio.CancelledError:
            # There is no longer a waiting client. The pipe still has the
            # original transport deadline and must finish or be poisoned.
            await asyncio.wait({task})
            raise


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def is_tailnet(address):
    try:
        value = ipaddress.ip_address(address)
        return value in ipaddress.ip_network('100.64.0.0/10') if value.version == 4 else value in ipaddress.ip_network('fd7a:115c:a1e0::/48')
    except ValueError:
        return False


def secret_reference(projection, operation, *, maximum=65536):
    config, instance = projection['settings'], projection['instance']
    connection = config['connection']
    ref = instance['secret_refs'][operation]
    if (set(ref) != {'provider', 'instance', 'operation', 'path'}
            or ref['provider'] != connection['provider'] or ref['instance'] != connection['instance']
            or ref['operation'] != operation):
        raise ValueError('credential_scope_mismatch')
    path = Path(ref['path'])
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError('credential_path')
    for parent in path.parents:
        m = parent.lstat()
        if m.st_uid not in {0, os.getuid()} or m.st_mode & 0o022:
            raise ValueError('credential_path')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        m = os.fstat(fd)
        if (not stat.S_ISREG(m.st_mode) or m.st_uid != os.getuid() or m.st_mode & 0o077
                or m.st_nlink != 1 or m.st_size > maximum):
            raise ValueError('credential_permissions')
        raw = os.read(fd, maximum + 1)
        after = os.fstat(fd)
        if len(raw) != m.st_size or (after.st_mtime_ns, after.st_ctime_ns) != (m.st_mtime_ns, m.st_ctime_ns):
            raise ValueError('credential_changed')
        return path, raw
    finally:
        os.close(fd)


def provider_projection(root, source):
    del root
    if CONFIG_ENV not in source:
        return None
    value = _json_file(Path(source[CONFIG_ENV]))
    if value.get('schema') != PROJECTION_SCHEMA:
        return None
    if set(value) != {'schema', 'settings', 'instance'}:
        raise ValueError('invalid_projection')
    if value['settings'].get('schema') != 'climax.connection-settings/3':
        return None  # OpenAI uses the dedicated stdio proof instead.
    validate_projection(value)
    return value


def validate_projection(projection):
    if set(projection) != {'schema','settings','instance'} or projection['schema'] != PROJECTION_SCHEMA:
        raise ValueError('invalid_projection')
    config, instance = projection['settings'], projection['instance']
    connection, native, boundary = config['connection'], config['native'], config['boundary']
    if (config['schema'] != 'climax.connection-settings/3' or boundary['uid'] != os.getuid()
            or native['uid'] == os.getuid() or connection['generation'] != instance['generation']):
        raise ValueError('invalid_boundary')
    if type(native.get('request_timeout_ms')) is not int or not 1000 <= native['request_timeout_ms'] <= 120000:
        raise ValueError('invalid_boundary')
    if {'client','client_sha256','tunnel_client','tunnel_client_sha256'} & set(boundary):
        raise ValueError('deployment_in_desired_configuration')
    commitment = json.loads(json.dumps(config))
    del commitment['boundary']['context_digest']
    if hashlib.sha256(canonical({'schema':'climax.provider-connection-context/2','settings':commitment})).hexdigest() != boundary['context_digest']:
        raise ValueError('invalid_commitment')
    endpoint = urlsplit(connection['endpoint'])
    if endpoint.scheme != 'https' or not endpoint.hostname or endpoint.username or endpoint.password or endpoint.query or endpoint.fragment:
        raise ValueError('invalid_endpoint')
    if connection['provider'] == 'cloudflare_tunnel':
        if boundary['transport'] != 'protected_http' or connection['listen']['host'] != '127.0.0.1' or instance['exposure'] != 'public':
            raise ValueError('invalid_exposure')
    elif connection['provider'] == 'tailscale':
        if (boundary['transport'] != 'tailnet_direct_tls' or not is_tailnet(connection['listen']['host'])
                or instance['exposure'] != 'private_tailnet' or not endpoint.hostname.endswith('.ts.net')):
            raise ValueError('invalid_exposure')
    else:
        raise ValueError('unsupported_provider')


class LocalAPIConnection(http.client.HTTPConnection):
    def __init__(self, config, *, timeout=2):
        super().__init__('local-tailscaled.sock', timeout=timeout)
        self.config = config

    def connect(self):
        path = Path(self.config['socket_path'])
        uid = self.config['owner_uid']
        if not path.is_absolute() or path.resolve(strict=True) != path:
            raise ValueError('local_api_boundary')
        for parent in path.parents:
            info = parent.lstat()
            if info.st_uid not in {0, uid} or info.st_mode & 0o022:
                raise ValueError('local_api_boundary')
        info = path.lstat()
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid != uid:
            raise ValueError('local_api_boundary')
        peer = socket.socket(socket.AF_UNIX)
        try:
            peer.settimeout(self.timeout)
            peer.connect(str(path))
            _, actual, _ = struct.unpack('3i', peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            if actual != uid:
                raise ValueError('local_api_boundary')
            self.sock = peer
        except BaseException:
            peer.close()
            raise


def whois(config, address, *, timeout=2):
    if not is_tailnet(address):
        raise ValueError('unauthenticated')
    address = str(ipaddress.ip_address(address))
    query = '[' + address + ']:0' if ':' in address else address + ':0'
    call = LocalAPIConnection(config, timeout=timeout)
    try:
        call.request('GET', '/localapi/v0/whois?addr=' + quote(query, safe=''), headers={'Accept':'application/json'})
        response = call.getresponse()
        if response.status != 200 or response.getheader('Content-Type','').split(';')[0] != 'application/json':
            raise ValueError('unauthenticated')
        raw = response.read(16385)
        if len(raw) > 16384:
            raise ValueError('local_api_bounds')
        value = decode(raw)
    finally:
        call.close()
    node, user = value['Node'], value['UserProfile']
    # LocalAPI IDs are signed 64-bit integers. Only the exact decimal
    # subject and stable node name cross the CLImax identity boundary.
    if (any(type(n) is not int or not 0 < n < 1 << 63
            for n in (user['ID'], node['User'], node['ID']))
            or node['User'] != user['ID']
            or not isinstance(node['StableID'], str) or not 1 <= len(node['StableID']) <= 128
            or not any(ipaddress.ip_interface(prefix).ip == ipaddress.ip_address(address) for prefix in node['Addresses'])):
        raise ValueError('unauthenticated')
    return {'address':address, 'node':node['StableID']}, 'user:' + str(user['ID'])


class ProviderRuntime:
    def __init__(self, root, projection, *, bridge=None):
        validate_projection(projection)
        self.projection=decode(canonical(projection))
        self.config=self.projection['settings']
        self.projection_digest=hashlib.sha256(canonical(self.projection)).hexdigest()
        self._validated_observation=None
        self.closed, self.admitted = False, False
        self.observation=ConfigurationObservation()
        self.last_error, self.applied_revision, self.desired_revision = None, None, None
        self.lock, self.controls = _PipeQueue(), _PipeQueue()
        # This runtime is bound to one named instance and mapped principal.
        # Do not let unverified token contents manufacture fresh rate buckets.
        self.rate = FixedWindowRateLimiter(128, 1)
        self.started = time.monotonic()
        from arch_gpt.connection_launch_policy import ProviderDeployment
        self.deployment = None if bridge is not None else ProviderDeployment(root,self.config)
        try:
            self.bridge = bridge or NativeCarrier(root, self.config, None, deployment=self.deployment, bridge_name='provider-bridge.mjs', initial={'projection':self.projection})
        except BaseException:
            if self.deployment is not None:self.deployment.close()
            raise
        self.application = self

    def _exchange(self, method, params, trace=None, *, call=None):
        options = {}
        if call:
            call.remaining()
            if isinstance(self.bridge, NativeCarrier):
                options = dict(deadline=call.deadline, control=call.control,
                               provider_submit=trace, queue_ms=call.queue_ms)
            if method in ('backend/call', 'dispatch'):
                call.attempted = True
        response = self.bridge.exchange(method, params, **options)
        if 'error' in response:
            error = ValueError(response['error'])
            error.code = response['error']
            error.recovery = response.get('recovery')
            if error.code in ('config_apply_pending', 'config_connection_denied'):
                self.admitted, self.last_error = False, error.code
            raise error
        if set(response) != {'ok'}:
            raise ValueError('invalid_response')
        return response['ok']

    def refresh(self, trace=None, call=None):
        self.admitted = False
        try:
            if self.deployment is not None:self.deployment.check()
            return self._refresh_configuration(self._exchange('configuration/read', {}, trace, call=call), trace, call)
        except Exception as exc:
            self.last_error = getattr(exc, 'code', 'native_unavailable')
            return False

    def refresh_background_continuity(self):
        try:
            if self.deployment is not None:
                continuity=getattr(self.deployment,'background_continuity',None)
                (continuity or self.deployment.check)()
            return self._refresh_configuration(self.observation.read(self._exchange))
        except Exception as exc:
            self.admitted = False
            self.observation.clear()
            self.last_error=getattr(exc,'code','native_unavailable')
            return False

    def _refresh_configuration(self, desired, trace=None, call=None):
        self.admitted = False
        try:
            if type(desired.get('revision')) is not int or desired['revision'] < 0 or type(desired.get('enabled')) is not bool:
                raise ValueError('invalid_response')
            self.desired_revision = desired['revision']
            if not desired['enabled']:
                self.last_error = 'connection_disabled'
                return False
            if desired is not self._validated_observation:
                if desired.get('projection') != self.projection:
                    self.last_error = 'runtime_projection_differs'
                    return False
                if self.projection_digest != desired['settings_digest']:
                    raise ValueError('invalid_commitment')
                self._validated_observation=desired
            if desired['apply_requested'] and not desired['applied'] and desired['error'] is None:
                desired = self._exchange('configuration/adopted', {'revision':desired['revision'], 'settings_digest':desired['settings_digest'], 'error':None}, trace, call=call)
                if (desired.get('enabled') is not True or type(desired.get('revision')) is not int
                        or desired.get('projection') != self.projection
                        or desired.get('settings_digest') != self.projection_digest or desired.get('revision') != self.desired_revision):
                    raise ValueError('runtime_projection_differs')
            self.admitted = desired['applied'] is True and desired['error'] is None
            self.applied_revision = desired['revision'] if self.admitted else None
            if isinstance(self.bridge, NativeCarrier):
                self.bridge.configuration_revision = self.applied_revision
            self.last_error = None if self.admitted else 'config_apply_pending'
            return self.admitted
        except Exception as exc:
            self.last_error = getattr(exc, 'code', 'native_unavailable')
            return False

    def health(self):
        alive = self.bridge.process.poll() is None
        protocol = bool(alive and not self.closed and self._validated_observation is not None
                        and self.last_error not in ('native_unavailable', 'runtime_boundary_failed'))
        return {'schema':'climax.connection-health/1','connection':self.config['connection']['instance'],
                'generation':self.config['connection']['generation'], 'provider':self.config['connection']['provider'],
                'admission_ready':self.admitted and protocol, 'backend_ready':protocol,
                'credential_ready':None, 'provider_network_ready':None, 'provider_auth_ready':None,
                'desired_revision':self.desired_revision, 'applied_revision':self.applied_revision,
                'diagnostic_code':self.last_error}

    def close(self):
        self.closed, self.admitted = True, False
        self.observation.close()
        self.bridge.close()
        if self.deployment is not None:self.deployment.close()

    def _dispatch(self, request, token, call):
        if self.closed or self.bridge.process.poll() is not None:
            raise ValueError('not_sent')
        call.remaining()
        if self.config['connection']['provider'] == 'tailscale':
            # Bound LocalAPI work to the pipe owners. Saturated admission
            # traffic cannot consume the thread pool ahead of cancellation.
            auth = self.config['authentication']
            evidence, subject = whois(auth['local_api'], call.peer, timeout=min(2, call.remaining() / 1000))
            if subject not in auth['subjects'] or evidence['node'] not in auth['nodes']:
                raise ValueError('denied')
            token = canonical(evidence).decode()
            call.remaining()
        method = 'backend/call' if isinstance(request, dict) and request.get('schema') == 'climax.native-backend-call/1' else 'dispatch'
        trace=(call.correlation, None)
        if isinstance(self.bridge,NativeCarrier) and isinstance(request,dict):
            envelope=request.get('call') if method=='backend/call' else request
            action=envelope.get('request') if isinstance(envelope,dict) else None
            body=action.get('request') if isinstance(action,dict) and action.get('action')=='submit' else None
            original=body.get('request_id') if isinstance(body,dict) else None
            if isinstance(original,str) and original.isascii() and 0<len(original)<=256:
                trace=(call.correlation,hashlib.sha256(original.encode('ascii')).hexdigest())
        # The bound Node handler makes its own current, authenticated
        # configuration_runtime check before every provider operation. Once
        # adopted, retain local deployment verification without a second read.
        if self.admitted and isinstance(self.bridge, NativeCarrier):
            if self.deployment is not None:
                try:
                    self.deployment.check()
                except Exception:
                    self.admitted, self.last_error = False, 'runtime_boundary_failed'
                    self.bridge._record_diagnostic(diagnostic_event(self.last_error, trace[0],
                        stage='configuration', submit_request_sha256=trace[1]))
                    raise ValueError('not_sent') from None
        elif call.control:
            raise ValueError('config_apply_pending')
        elif not self.refresh(trace, call):
            if isinstance(self.bridge, NativeCarrier):
                self.bridge._record_diagnostic(diagnostic_event(self.last_error,trace[0],stage='configuration',
                    submit_request_sha256=trace[1]))
            raise ValueError(self.last_error or 'unavailable')
        return self._exchange(method, {'input':request,
            'evidence':{'token':token,'rules':self.config['authentication']['rules']},
            'timeout_ms':call.remaining()}, trace, call=call)

    async def __call__(self, scope, receive, send):
        if scope['type'] != 'http':
            return
        deadline = time.monotonic() + self.config['native']['request_timeout_ms'] / 1000
        call = _Call(str(uuid4()), deadline)
        code, result = 503, {'error':'unavailable'}
        try:
            if self.closed:
                raise ValueError('connection_disabled')
            headers = {}
            for raw_name, raw_value in scope.get('headers', []):
                name, value = raw_name.decode('ascii').lower(), raw_value.decode('latin1')
                if name in headers:
                    raise ValueError('invalid_request')
                headers[name] = value
            endpoint = urlsplit(self.config['connection']['endpoint'])
            peer = scope.get('client', ('', 0))[0]
            tailnet = self.config['connection']['provider'] == 'tailscale'
            if tailnet:
                if scope.get('scheme') != 'https' or not is_tailnet(peer):
                    raise ValueError('unauthenticated')
            elif peer not in {'127.0.0.1', '::1', '::ffff:127.0.0.1'}:
                raise ValueError('unauthenticated')
            if headers.get('host') != endpoint.netloc or scope.get('query_string', b''):
                raise ValueError('invalid_request')
            origin = headers.get('origin')
            if origin is not None and origin != f'https://{endpoint.netloc}':
                raise ValueError('denied')
            if headers.get('sec-fetch-site') in {'cross-site','same-site'}:
                raise ValueError('denied')
            # Body and header identities never choose the configured provider,
            # native principal, connection ID or source peer.
            if any(k in headers for k in ('x-climax-owner','x-climax-verified','x-climax-tailnet-address','x-climax-carrier',
                    'tailscale-user-login','tailscale-user-name','tailscale-user-profile-pic')) or (tailnet and any(k in headers for k in ('x-forwarded-for','forwarded'))):
                raise ValueError('unexpected_identity_evidence')
            if scope['method'] != 'POST' or scope['path'] != endpoint.path or headers.get('content-type','').split(';')[0] != 'application/json':
                raise ValueError('invalid_request')
            if 'content-length' in headers and (not headers['content-length'].isdigit() or int(headers['content-length']) > MAX_BODY):
                raise ValueError('request_limit')
            data = bytearray()
            async with asyncio.timeout(deadline - time.monotonic()):
                while True:
                    message = await receive()
                    if message['type'] != 'http.request':
                        raise ValueError('not_sent')
                    data.extend(message.get('body', b''))
                    if len(data) > MAX_BODY:
                        raise ValueError('request_limit')
                    if not message.get('more_body', False):
                        break
                try:
                    request = decode(bytes(data))
                except (ValueError, RecursionError):
                    raise ValueError('invalid_request') from None
                action = _action(request)
                control = action in ('cancel', 'status', 'recover')
                if not self.rate.consume('control' if control else 'foreground').allowed:
                    raise ValueError('backpressure')
                if tailnet:
                    call.peer = peer
                    token = None
                else:
                    token = headers.get('cf-access-jwt-assertion')
                    if not isinstance(token,str) or not 1 <= len(token) <= 16377:
                        raise ValueError('unauthenticated')
            call.control = control and self.admitted and isinstance(self.bridge, NativeCarrier)
            pipe = self.controls if call.control else self.lock
            priority = 0 if action == 'cancel' else 1 if control else 2 if action == 'collect' else 3
            result = await pipe.run(priority, self._dispatch, request, token, call, call=call)
            code = 200
        except Exception as exc:
            error = getattr(exc,'code',None) or (str(exc) if isinstance(exc,ValueError) else 'delivery_unconfirmed')
            if isinstance(exc, TimeoutError) and not call.attempted:
                error = 'not_sent'
            allowed = {'unauthenticated','denied','invalid_request','request_limit','not_sent','scope_changed','backpressure',
                'unexpected_identity_evidence','connection_disabled','config_apply_pending','runtime_projection_differs',
                'authentication','expired','permission_denied','entitlement_required','config_connection_denied'}
            if error not in allowed:
                error = 'delivery_unconfirmed'
            code = 401 if error in {'unauthenticated','authentication','expired','unexpected_identity_evidence'} else 403 if error in {'denied','permission_denied','entitlement_required'} else 400 if error in {'invalid_request','scope_changed','request_limit'} else 503
            result = {'error':error}
            if getattr(exc,'recovery',None) is not None:
                result['recovery'] = exc.recovery
        try:
            raw = canonical(result)
        except (ValueError, TypeError, RecursionError):
            raw = b''
        if not raw or len(raw) > 1048576 or (code == 200 and time.monotonic() >= deadline):
            code, raw = 503, b'{"error":"delivery_unconfirmed"}'
        async with asyncio.timeout(deadline - time.monotonic()):
            await send({'type':'http.response.start','status':code,'headers':[(b'content-type',b'application/json'),(b'cache-control',b'no-store'),(b'x-content-type-options',b'nosniff')]})
            await send({'type':'http.response.body','body':raw})


def build_provider(root, projection):
    return ProviderRuntime(root, projection)


def tls_files(projection):
    if projection['settings']['connection']['provider'] != 'tailscale':
        return {}
    certificate, _ = secret_reference(projection,'tls_cert')
    key, _ = secret_reference(projection,'tls_key')
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certificate, key)
    # A parseable but expired/wrong-name certificate is not ready. Rotation is
    # per-instance and never triggers insecure TLS or public-exposure fallback.
    from cryptography import x509
    from datetime import datetime, timezone
    leaf=x509.load_pem_x509_certificate(certificate.read_bytes())
    now=datetime.now(timezone.utc)
    if not leaf.not_valid_before_utc <= now < leaf.not_valid_after_utc:
        raise ValueError('certificate_expired_or_not_yet_valid')
    hostname=urlsplit(projection['settings']['connection']['endpoint']).hostname
    names=leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    if hostname not in names:
        raise ValueError('certificate_hostname_mismatch')
    # Uvicorn receives only already-validated private paths, never PEM contents.
    return {'ssl_certfile':str(certificate), 'ssl_keyfile':str(key), 'ssl_version':ssl.PROTOCOL_TLS_SERVER}
