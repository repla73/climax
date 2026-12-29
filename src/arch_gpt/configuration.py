"""Configuration client for the existing protected native authority.

No configuration database, identity provider, execution engine or retry owner.
The native authority validates and commits every change with its normal CAS.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import re
from pathlib import Path
import socket
import stat
import struct
import time
import uuid

MAX_FRAME = 262144


class ConfigurationError(ValueError):
    def __init__(self, code: str, request_id: str | None = None):
        self.code, self.request_id = code, request_id
        super().__init__(code)


def decode(raw: bytes):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ConfigurationError('duplicate_key')
            result[key] = value
        return result
    if len(raw) > MAX_FRAME:
        raise ConfigurationError('configuration_too_large')
    try:
        value = json.loads(raw, object_pairs_hook=unique,
                           parse_constant=lambda _: (_ for _ in ()).throw(ConfigurationError('invalid_number')))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ConfigurationError('invalid_json') from exc
    if not isinstance(value, dict):
        raise ConfigurationError('configuration_object_required')
    return value


def protected_export(path: Path, value: dict):
    """Exclusive, protected export. Never overwrite a credential or source file."""
    raw = (json.dumps(value, indent=2, sort_keys=True, allow_nan=False)+'\n').encode()
    if len(raw) > MAX_FRAME:
        raise ConfigurationError('configuration_too_large')
    protected_bytes(path, raw)


def protected_bytes(path: Path, raw: bytes):
    if not path.is_absolute() or path.parent.resolve() != path.parent:
        raise ConfigurationError('protected_path')
    parent = path.parent.stat()
    if parent.st_uid != os.getuid() or parent.st_mode & 0o022:
        raise ConfigurationError('protected_path')
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    parent_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(parent_fd)
    finally:
        os.close(parent_fd)


def operator_group(runtime: dict) -> int:
    """Explicit operator group, with OS-account lookup for legacy settings."""
    group=runtime['native'].get('gid')
    if group is None:
        import pwd
        try:group=pwd.getpwuid(runtime['native']['uid']).pw_gid
        except KeyError as exc:raise ConfigurationError('config_operator_group') from exc
    if type(group) is not int or not 0<=group<=0xffffffff:
        raise ConfigurationError('config_operator_group')
    return group


def read_projection(path:Path, backend_uid:int, operator_gid:int | None = None):
    """Read only the selected backend/operator-shared non-secret projection."""
    if not path.is_absolute() or path.resolve(strict=True)!=path:
        raise ConfigurationError('protected_path')
    group=os.getgid() if operator_gid is None else operator_gid
    if group not in {os.getgid(),*os.getgroups()}:raise ConfigurationError("config_operator_group")
    for parent in path.parents:
        m=parent.stat()
        if m.st_uid not in (0,os.getuid(),backend_uid) or m.st_mode & 0o022:
            raise ConfigurationError('protected_path')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        m=os.fstat(fd)
        if (not stat.S_ISREG(m.st_mode) or m.st_uid!=backend_uid or m.st_gid!=group
                or stat.S_IMODE(m.st_mode)!=0o640 or m.st_nlink!=1 or m.st_size>MAX_FRAME):
            raise ConfigurationError('protected_path')
        raw=os.read(fd,MAX_FRAME+1)
        after=os.fstat(fd)
        if (after.st_mtime_ns,after.st_ctime_ns,after.st_size)!=(m.st_mtime_ns,m.st_ctime_ns,len(raw)):
            raise ConfigurationError('projection_changed')
        return decode(raw)
    finally:os.close(fd)


class ControlClient:
    def __init__(self, path: Path, timeout: float = 10):
        if not path.is_absolute() or not 0 < timeout <= 60:
            raise ConfigurationError('protected_path')
        self.path, self.timeout = path, timeout

    def request(self, body: dict):
        return self._request(body, os.getuid())

    def invalidate_tunnel(self, authority_uid: int, generation: int, context_digest: str):
        """Surrender this listener's admitted generation only, without a session."""
        result = self._request({'command':'invalidate_tunnel', 'application_generation':generation,
                                'context_digest':context_digest}, authority_uid)
        if (not isinstance(result, dict) or type(result.get('retired_generation')) is not int
                or result != {'retired_generation':generation}):
            raise ConfigurationError('invalid_response')

    def _request(self, body: dict, server_uid: int):
        parent = self.path.parent
        info = parent.lstat()
        endpoint = self.path.lstat()
        if (parent.resolve() != parent or not stat.S_ISDIR(info.st_mode)
                or info.st_uid != server_uid or info.st_mode & 0o022
                or not stat.S_ISSOCK(endpoint.st_mode) or endpoint.st_uid != info.st_uid):
            raise ConfigurationError('protected_path')
        raw = json.dumps({'schema': 'climax.control-service/1', 'session': None, 'body': body},
                         sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
        if len(raw) > MAX_FRAME:
            raise ConfigurationError('configuration_too_large')
        sent = False
        with socket.socket(socket.AF_UNIX) as peer:
            deadline = time.monotonic() + self.timeout
            def remaining():
                budget = deadline - time.monotonic()
                if budget <= 0:
                    raise TimeoutError('configuration deadline')
                return budget
            try:
                peer.settimeout(remaining())
                peer.connect(str(self.path))
                _, uid, _ = struct.unpack('3i', peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                if uid != info.st_uid:
                    raise ConfigurationError('authentication')
                peer.settimeout(remaining())
                sent = True
                peer.sendall(struct.pack('!I', len(raw))+raw)
                def exact(size):
                    data = bytearray()
                    while len(data) < size:
                        peer.settimeout(remaining())
                        part = peer.recv(size-len(data))
                        if not part:
                            raise ConnectionError('closed')
                        data.extend(part)
                    return bytes(data)
                size = struct.unpack('!I', exact(4))[0]
                if size > MAX_FRAME:
                    raise ConfigurationError('invalid_response')
                result = decode(exact(size))
            except (OSError, ConnectionError) as exc:
                raise ConfigurationError('outcome_unknown' if sent else 'connection_unavailable', body.get('request_id')) from exc
        if set(result) == {'ok'}:
            return result['ok']
        if set(result) == {'error'} and isinstance(result['error'], str):
            # Native emits fixed codes only; reject arbitrary error text.
            code = result['error']
            if not code.isascii() or not code.replace('_', '').isalnum() or len(code) > 80:
                code = 'request_failed'
            raise ConfigurationError(code, body.get('request_id'))
        raise ConfigurationError('invalid_response', body.get('request_id'))

    def inspect(self):
        return self.request({'command': 'inspect', 'view': 'configuration', 'principal': None, 'after': None})

    def validate(self, configuration: dict):
        """Native, authenticated validation without a management mutation."""
        return self.request({'command': 'validate_configuration', 'configuration': configuration})

    def provider_profile(self, profile_id: str, expected_revision: int):
        """Resolve an installed native verifier profile without guessing trust."""
        after = None
        while True:
            page = self.request({'command': 'inspect', 'view': 'providers', 'principal': None, 'after': after})
            if page['revision'] != expected_revision:
                raise ConfigurationError('config_conflict')
            for row in page['items']:
                if row['id'] == profile_id:
                    if row['value']['retired']:
                        raise ConfigurationError('config_identity')
                    return copy.deepcopy(row['value']['contract'])
            after = page['next']
            if after is None:
                raise ConfigurationError('config_profile')

    def derive_installed_profile(self, source: dict, principal: str):
        return self.request({'command': 'derive_installed_profile', 'source': source, 'principal': principal})

    def enroll_profile(self, source: dict, name: str, principal: str, expected_revision: int, request_id: str):
        derived = self.derive_installed_profile(source, principal)
        current = self.inspect()
        if derived['revision'] != expected_revision or current['revision'] != expected_revision:
            raise ConfigurationError('config_conflict')
        if current['configuration'] is None:
            desired = {'schema': 'climax.configuration/3', 'connections': {}, 'profiles': {},
                       'diagnostics': {'enabled': True, 'max_events': 100, 'retention_ms': 60000}}
        else:
            desired = copy.deepcopy(current['configuration']['desired'])
        if name in desired['profiles'] and desired['profiles'][name] != derived['profile']:
            raise ConfigurationError('config_profile_exists')
        desired['profiles'][name] = derived['profile']
        return self.configure(desired, expected_revision, request_id)

    def configure(self, configuration: dict, expected_revision: int, request_id: str):
        return self.request({'command': 'manage', 'request_id': request_id,
                             'expected_revision': expected_revision,
                             'mutation': {'operation': 'configure', 'configuration': configuration}})

    def apply(self, connection: str, expected_revision: int, request_id: str):
        """Request adoption of staged settings; wait for the affected carrier's
        native acknowledgment. A stored projection or socket is not runtime proof.
        A timeout leaves pending state and never retries the management mutation.
        """
        snapshot = self.inspect()
        if snapshot['revision'] != expected_revision:
            raise ConfigurationError('config_conflict')
        managed = snapshot['configuration']
        row = managed['desired']['connections'].get(connection)
        status=managed['components'].get(connection)
        if status is None:raise ConfigurationError('config_component')
        error=None
        try:
            if row is not None and row['enabled']:
                runtime = read_projection(Path(row['configuration_ref']), row['peer_uid'], operator_group(row['settings']))
                listener = Path(row['settings']['native']['socket']).lstat()
                if not stat.S_ISSOCK(listener.st_mode) or listener.st_uid != os.getuid():
                    raise ConfigurationError('connection_unavailable')
                if runtime != runtime_projection(row):
                    raise ConfigurationError('runtime_projection_differs')
        except (ConfigurationError,OSError,ValueError):
            error='apply_failed'
        result=self.request({'command': 'manage', 'request_id': request_id,
            'expected_revision': expected_revision, 'mutation': {'operation': 'configuration_applied',
            'component': connection, 'desired_revision': status['desired_revision'], 'error': error}})
        if error:raise ConfigurationError(error,request_id)
        end=time.monotonic()+self.timeout
        while True:
            current=self.inspect()['configuration']['components'][connection]
            if current['desired_revision']!=status['desired_revision']:raise ConfigurationError('config_conflict',request_id)
            if current['error']:raise ConfigurationError(current['error'],request_id)
            if current['applied_revision']==status['desired_revision']:return result
            if time.monotonic()>=end:raise ConfigurationError('runtime_adoption_pending',request_id)
            time.sleep(.05)



def stage(configuration: dict, connection: str):
    """Stage one protected adapter projection as its isolated backend user.

    The document is exported from native desired configuration. This creates no
    grant or applied acknowledgement; operator apply verifies exact committed
    bytes afterwards. Existing projections are atomically replaced, never secrets.
    """
    try:
        if configuration.get('schema') != 'climax.configuration/3':
            raise ConfigurationError('unsupported_schema')
        row = configuration['connections'][connection]
        runtime = row['settings']
        projection = runtime_projection(row)
        target = Path(row['configuration_ref'])
        # The installed fixed namespace belongs to the stopped-cohort publisher.
        # Missing/unreadable receipts cannot turn a reserved name into standalone.
        reserved=Path('/var/lib/climax/connections')
        if target.is_relative_to(reserved) or target.resolve(strict=False).is_relative_to(reserved):
            raise ConfigurationError('installed_projection_requires_reconfiguration')
        if os.getuid() not in (0,row['peer_uid']):
            raise ConfigurationError('config_identity')
        if runtime['boundary']['uid'] != row['peer_uid']:
            raise ConfigurationError('config_identity')
    except (KeyError,TypeError) as exc:
        raise ConfigurationError('invalid_configuration') from exc
    if not target.is_absolute() or target.parent.resolve() != target.parent:
        raise ConfigurationError('protected_path')
    group=operator_group(runtime)
    parent=target.parent.stat()
    if parent.st_gid!=group:raise ConfigurationError('config_operator_group')
    if parent.st_uid not in (os.getuid(),row['peer_uid']) or parent.st_mode & 0o022:
        raise ConfigurationError('protected_path')
    if target.exists() or target.is_symlink():
        current=target.lstat()
        if not stat.S_ISREG(current.st_mode) or current.st_uid not in (os.getuid(),row['peer_uid']) or current.st_mode & 0o027 or current.st_nlink!=1:
            raise ConfigurationError('protected_path')
    temporary=target.with_name(target.name+'.'+uuid.uuid4().hex+'.tmp')
    try:
        raw=(json.dumps(projection,sort_keys=True,allow_nan=False)+'\n').encode()
        fd=os.open(temporary,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'wb') as f:
            f.write(raw);f.flush()
            os.fchown(f.fileno(),row['peer_uid'],group)
            os.fchmod(f.fileno(),0o640)
            os.fsync(f.fileno())
        os.replace(temporary,target)
        fd=os.open(target.parent,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)
    finally:
        temporary.unlink(missing_ok=True)
    return {'staged':connection,'configuration_ref':str(target),'requires_operator_apply':True}


def runtime_projection(row: dict) -> dict:
    """The exact runtime adoption image, never credential contents."""
    if not isinstance(row.get('instance'),dict):
        raise ConfigurationError('config_instance')
    return {'schema': 'climax.connection-projection/3',
            'settings': copy.deepcopy(row['settings']), 'instance': copy.deepcopy(row['instance'])}


def native_canonical(value: dict) -> bytes:
    """Native JSON bytes; historical OpenAI ensure_ascii stays separate."""
    def check(value):
        if isinstance(value, dict):
            if any(not isinstance(key, str) or not key.isascii() for key in value):
                raise ConfigurationError('canonical_mismatch')
            for item in value.values(): check(item)
        elif isinstance(value, list):
            for item in value: check(item)
        elif type(value) is int:
            if not -9007199254740991 <= value <= 9007199254740991:
                raise ConfigurationError('number_forbidden')
        elif value is not None and not isinstance(value, (str, bool)):
            raise ConfigurationError('number_forbidden')
    check(value)
    return json.dumps(value, sort_keys=True, ensure_ascii=False,
        separators=(',', ':'), allow_nan=False).encode()


def native_digest(value: dict) -> str:
    return hashlib.sha256(native_canonical(value)).hexdigest()


def provider_context_digest(settings: dict) -> str:
    settings = copy.deepcopy(settings)
    settings['boundary'].pop('context_digest', None)
    return native_digest({'schema': 'climax.provider-connection-context/2', 'settings': settings})


def current_configuration(configuration: dict) -> dict:
    """Copy only the current desired schema. Old pre-production data is not migrated."""
    if not isinstance(configuration, dict) or configuration.get('schema') != 'climax.configuration/3':
        raise ConfigurationError('unsupported_schema')
    return copy.deepcopy(configuration)


def named_openai_connection(name: str, row: dict, profile: dict, tunnel_ref: str) -> dict:
    """Add explicit operational metadata to a new semantic OpenAI connection."""
    if not tunnel_ref:
        raise ConfigurationError('config_secret_reference_required')
    row = copy.deepcopy(row)
    if {'client','client_sha256','tunnel_client','tunnel_client_sha256'} & set(row['settings']['boundary']):
        raise ConfigurationError('config_deployment_field')
    if row['transport'] != 'openai_tunnel' or 'instance' in row:
        raise ConfigurationError('unsupported_transport')
    routes = {}
    for host, broker in row['settings']['brokers'].items():
        target = {'host_ref': host, 'host_generation': broker['host_generation'],
                  'broker_ref': broker['owner']['broker_ref'],
                  'broker_generation': broker['owner']['broker_generation']}
        if target != profile['target']:
            raise ConfigurationError('config_route')
        routes[host] = {'project_id': broker['project_id'], 'target': target,
                        'protocol': 'climax.native/1', 'profile': row['profile']}
    row['instance'] = {'generation': 1, 'exposure': 'provider_permitted_callers',
        'routes': routes, 'lifecycle': {'on_disable': 'finish',
            'drain_timeout_ms': 30000, 'reconnect_backoff_ms': 1000},
        'health': {'interval_ms': 10000, 'timeout_ms': 2000},
        'secret_refs': {'metadata': {'provider': 'openai_tunnel', 'instance': name,
            'operation': 'metadata', 'path': row['settings']['connection']['metadata_credential']},
            'tunnel': {'provider': 'openai_tunnel', 'instance': name, 'operation': 'tunnel', 'path': tunnel_ref}}}
    return row


def openai_connection(*, name: str, principal: str, profile_id: str, profile: dict,
        application: str, peer_uid: int, admission: str, configuration_ref: str,
        native_socket: str, native_uid: int, native_gid: int, broker_socket: str,
        broker_uid: int, project_id: str, audit_path: str, associations: dict | None = None,
        metadata_ref: str, tunnel_ref: str, session_ms: int = 60000,
        application_generation: int = 1, tunnel: dict | None = None,
        trust_mode: str | None = None) -> dict:
    """Construct semantic OpenAI settings from a validated installed slot.

    Legacy association labels are an explicit selection, not a live attestation.
    The separate explicit /2 mode binds a whole tunnel and reviewed organization
    request selector. It never interprets missing associations as approval.
    Neither credentials nor the provider are contacted; native Configure and
    AuthorizeConnection retain validation/consent authority.
    """
    from arch_gpt.tunnel_associations import association_context, tunnel_identity_context
    from arch_gpt.personal_chatgpt import connection_digest
    if tunnel is not None or trust_mode is not None:
        if associations is not None or trust_mode != 'provider_tunnel_id':
            raise ConfigurationError('config_identity')
        tunnel = tunnel_identity_context(tunnel)
        tunnel_id = tunnel['id']
        connection = {'schema': 'climax.dedicated-tunnel/2', 'scope': 'provider_permitted_callers',
            'trust_mode': 'provider_tunnel_id', 'tunnel': tunnel, 'metadata_credential': metadata_ref}
    else:
        associations = association_context(associations)
        tunnel_id = associations['id']
        connection = {'schema': 'climax.dedicated-tunnel/1', 'scope': 'provider_permitted_callers',
            'associations': associations, 'metadata_credential': metadata_ref}
    target = profile['target']
    settings = {'authentication': {'schema': 'climax.authentication-config/1',
        'mode': 'single_owner', 'owner_principal': principal, 'carriers': {'chatgpt': {
            'identity': 'owner_binding', 'tunnel_id': tunnel_id,
            'app_id': application, 'boundary_ref': name}}},
        'boundary': {'transport': 'tunnel_stdio', 'uid': peer_uid, 'context_digest': '', 'audit_path': audit_path},
        'native': {'socket': native_socket, 'uid': native_uid, 'gid': native_gid,
            'application': application, 'application_generation': application_generation,
            'session_ms': session_ms, 'request_timeout_ms': 5000},
        'connection': connection,
        'brokers': {target['host_ref']: {'socket': broker_socket, 'uid': broker_uid,
            'project_id': project_id, 'host_generation': target['host_generation'],
            'owner': {'broker_ref': target['broker_ref'], 'broker_generation': target['broker_generation']}}}}
    settings['boundary']['context_digest'] = connection_digest(settings)
    row = {'enabled': True, 'transport': 'openai_tunnel', 'principal': principal,
        'application': application, 'application_generation': application_generation,
        'peer_uid': peer_uid, 'admission': admission, 'profile': profile_id,
        'configuration_ref': configuration_ref, 'settings': settings,
        'session_ms': session_ms, 'validity': copy.deepcopy(profile['validity'])}
    return named_openai_connection(name, row, profile, tunnel_ref)


def provider_connection(*, name: str, provider: str, principal: str, application: str,
        peer_uid: int, admission: str, profile_id: str, profile: dict, auth_profile: dict,
        configuration_ref: str, native_socket: str, native_uid: int, native_gid: int,
        broker_socket: str, broker_uid: int,
        project_id: str, endpoint: str, listen_host: str, listen_port: int, audit_path: str,
        subjects: list[str], secret_refs: dict[str, str], session_ms: int = 60000,
        local_api: dict | None = None, nodes: list[str] | None = None,
        tunnel_id: str | None = None, application_generation: int = 1) -> dict:
    """Build one explicitly selected provider from native inventory and refs.

    The protected authority performs the complete structural/identity validation.
    This constructor never reads secrets or registers a provider account/tunnel.
    """
    if (type(native_uid) is not int or not 0 <= native_uid <= 0xffffffff
            or type(native_gid) is not int or not 0 <= native_gid <= 0xffffffff
            or type(application_generation) is not int or not 1 <= application_generation <= 9007199254740991):
        raise ConfigurationError('config_identity')
    if provider not in ('cloudflare_tunnel', 'tailscale'):
        raise ConfigurationError('unsupported_transport')
    expected = 'tailscale-whois/1' if provider == 'tailscale' else 'cloudflare-access-human/1'
    if (auth_profile['token_type'] != expected and not (provider == 'cloudflare_tunnel'
            and auth_profile['token_type'] == 'cloudflare-access-service/1')):
        raise ConfigurationError('config_identity')
    if any(len(auth_profile[key]) != 1 for key in ('audiences', 'resources', 'clients', 'frontend_ids')):
        raise ConfigurationError('config_identity')
    if auth_profile['frontend_ids'] != [application]:
        raise ConfigurationError('config_identity')
    rules = {'schema': 'climax.provider-context/1', 'adapter': auth_profile['token_type'],
             'client_claim': None, 'required_claims': {}, 'action_scopes': {}}
    if native_digest(rules) != auth_profile['required_context_digest']:
        raise ConfigurationError('config_identity')
    context = {'audience': auth_profile['audiences'][0], 'resource': auth_profile['resources'][0],
               'client': auth_profile['clients'][0], 'frontend': application,
               'context_digest': native_digest(rules)}
    auth = {'schema': 'climax.authentication-config/2', 'mode': 'single_owner',
            'owner_principal': principal, 'profile': copy.deepcopy(auth_profile), 'rules': rules,
            'context': context, 'subjects': sorted(set(subjects))}
    boundary = {'transport': 'tailnet_direct_tls' if provider == 'tailscale' else 'protected_http',
                'uid': peer_uid, 'boundary_ref': name, 'context_digest': '', 'audit_path': audit_path}
    connection = {'schema': 'climax.provider-connection/1', 'provider': provider, 'instance': name,
                  'generation': 1, 'endpoint': endpoint, 'listen': {'host': listen_host, 'port': listen_port}}
    if provider == 'tailscale':
        auth.update(local_api=copy.deepcopy(local_api), nodes=sorted(set(nodes or [])))
    else:
        connection['tunnel_id'] = tunnel_id
    target = profile['target']
    settings = {'schema': 'climax.connection-settings/3', 'authentication': auth,
        'boundary': boundary, 'native': {'socket': native_socket, 'uid': native_uid, 'gid': native_gid,
            'application': application, 'application_generation': application_generation, 'session_ms': session_ms,
            'request_timeout_ms': 5000}, 'connection': connection,
        'brokers': {target['host_ref']: {'socket': broker_socket, 'uid': broker_uid,
            'project_id': project_id, 'host_generation': target['host_generation'],
            'owner': {'broker_ref': target['broker_ref'], 'broker_generation': target['broker_generation']}}}}
    settings['boundary']['context_digest'] = provider_context_digest(settings)
    return {'enabled': True, 'transport': provider, 'principal': principal,
        'application': application, 'application_generation': application_generation, 'peer_uid': peer_uid,
        'admission': admission, 'profile': profile_id, 'configuration_ref': configuration_ref,
        'settings': settings, 'session_ms': session_ms, 'validity': copy.deepcopy(profile['validity']),
        'instance': {'generation': 1, 'exposure': 'private_tailnet' if provider == 'tailscale' else 'public',
            'routes': {target['host_ref']: {'project_id': project_id, 'target': copy.deepcopy(target),
                'protocol': 'climax.native/1', 'profile': profile_id}},
            'lifecycle': {'on_disable': 'finish', 'drain_timeout_ms': 30000, 'reconnect_backoff_ms': 1000},
            'health': {'interval_ms': 10000, 'timeout_ms': 2000},
            'secret_refs': {operation: {'provider': provider, 'instance': name,
                'operation': operation, 'path': path} for operation, path in secret_refs.items()}}}


def desired_view_identity(meta, raw):
    return {'device': str(meta.st_dev), 'inode': str(meta.st_ino),
            'ctime_ns': str(meta.st_ctime_ns), 'sha256': hashlib.sha256(raw).hexdigest()}


def publish_desired_view(client: ControlClient, destination: Path, expected_revision: int,
                         *, expected_previous=None, expected_digest=None):
    """Publish one authoritative nonsecret collection view under an explicit locator.

    Read native desired state while holding the per-view publication lock. Failed
    or stale publication never changes native CAS state and never retries it.
    """
    import fcntl
    if type(expected_revision) is not int or expected_revision < 0:
        raise ConfigurationError('config_conflict')
    if not destination.is_absolute() or destination.parent.resolve(strict=True) != destination.parent:
        raise ConfigurationError('protected_path')
    parent = destination.parent.stat()
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid() or parent.st_mode & 0o077:
        raise ConfigurationError('protected_path')
    lock_path = destination.with_name(destination.name + '.publish.lock')
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    pending = None
    try:
        held = os.fstat(fd)
        if not stat.S_ISREG(held.st_mode) or held.st_nlink != 1 or held.st_uid != os.geteuid() or held.st_mode & 0o077 or held.st_size:
            raise ConfigurationError('protected_path')
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ConfigurationError('config_view_busy') from None
        def pin_lock():
            actual = lock_path.lstat()
            if (actual.st_dev, actual.st_ino, actual.st_nlink) != (held.st_dev, held.st_ino, 1):
                raise ConfigurationError('config_view_changed')
        pin_lock()
        previous = None
        if destination.exists() or destination.is_symlink():
            prior_fd = os.open(destination, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(prior_fd, 'rb') as prior:
                meta = os.fstat(prior.fileno())
                if not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1 or meta.st_uid != os.geteuid() or meta.st_mode & 0o077:
                    raise ConfigurationError('protected_path')
                previous_raw = prior.read(MAX_FRAME + 1)
                old = decode(previous_raw)
                if expected_previous is not None:
                    if (meta.st_gid != parent.st_gid or stat.S_IMODE(meta.st_mode) != 0o600
                            or desired_view_identity(meta, previous_raw) != expected_previous):
                        raise ConfigurationError('config_view_changed')
                if old.get('schema') != 'climax.configuration/3' or set(old) != {'schema', 'connections', 'profiles', 'diagnostics'}:
                    raise ConfigurationError('config_view_not_owned')
                previous = (meta.st_dev, meta.st_ino)
        if expected_previous is not None and previous is None:
            raise ConfigurationError('config_view_changed')
        current = client.inspect()['configuration']
        if current is None or current['desired_revision'] != expected_revision:
            raise ConfigurationError('config_conflict')
        desired = current['desired']
        if desired.get('schema') != 'climax.configuration/3':
            raise ConfigurationError('config_version')
        # Native authority is the validator and source, never caller JSON.
        raw = native_canonical(desired)
        if expected_digest is not None and hashlib.sha256(raw).hexdigest() != expected_digest:
            raise ConfigurationError('config_view_changed')
        if len(raw) > MAX_FRAME:
            raise ConfigurationError('configuration_too_large')
        pending = destination.with_name(destination.name + '.pending-' + uuid.uuid4().hex)
        out = os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(out, 'wb') as stream:
            # Installed private parents carry the native API group. Preserve
            # that group for both owner-service and ordinary login publishers;
            # the root launch policy still independently admits the exact GID.
            os.fchown(stream.fileno(), -1, parent.st_gid)
            stream.write(raw); stream.flush(); os.fsync(stream.fileno())
            published = os.fstat(stream.fileno())
            if (not stat.S_ISREG(published.st_mode) or published.st_nlink != 1
                    or published.st_uid != os.geteuid() or published.st_gid != parent.st_gid
                    or stat.S_IMODE(published.st_mode) != 0o600):
                raise ConfigurationError('protected_path')
        pin_lock()
        if previous is None:
            if destination.exists() or destination.is_symlink():
                raise ConfigurationError('config_view_changed')
        else:
            actual = destination.lstat()
            if ((actual.st_dev, actual.st_ino) != previous
                    or expected_previous is not None and desired_view_identity(actual, previous_raw) != expected_previous):
                raise ConfigurationError('config_view_changed')
        os.replace(pending, destination); pending = None
        parent_fd = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(parent_fd)
        finally:
            os.close(parent_fd)
        return {'published': True, 'desired_revision': expected_revision, 'destination': str(destination)}
    finally:
        if pending is not None:
            pending.unlink(missing_ok=True)
        os.close(fd)


INSTALLED_SLOT_ROOT = Path('/etc/climax/connections')
INSTALLED_LAUNCH_POLICY = '/etc/climax/connection-launch-policy.json'
INSTALLED_TAILSCALE_VERIFIERS = Path('/var/lib/climax/authority-owner/tailscale-verifiers.json')


def _tailscale_verifier_source():
    """Snapshot only the fixed nonsecret verifier file, never LocalAPI/keys.

    The native parser remains authoritative. Envelope checks here prevent an
    unrelated protected file from being copied into a public trust review.
    """
    from .connection_launch_policy import PinnedFile, directory
    path = INSTALLED_TAILSCALE_VERIFIERS
    directory(path.parent, {0, os.geteuid()})
    try:
        path.lstat()
    except FileNotFoundError:
        directory(path.parent, {0, os.geteuid()})
        return {'schema': 'climax.tailscale-verifiers/1', 'instances': {}}, None
    held = PinnedFile(path, owner=os.geteuid(), modes=(0o600,), maximum=65536)
    try:
        value = decode(held.raw)
        if (set(value) != {'schema', 'instances'} or value['schema'] != 'climax.tailscale-verifiers/1'
                or not isinstance(value['instances'], dict) or len(value['instances']) > 32):
            raise ConfigurationError('tailscale_verifier_source')
        fields = {'socket_path', 'owner_uid', 'issuer', 'client', 'application', 'max_session_ms'}
        if any(not isinstance(row, dict) or set(row) != fields for row in value['instances'].values()):
            raise ConfigurationError('tailscale_verifier_source')
        held.check()
        return value, hashlib.sha256(held.raw).hexdigest()
    finally:
        held.close()


def plan_tailscale_verifier(client, *, connection: str, installed_slot: Path,
        profile_id: str, expected_revision: int, output: Path,
        selection: dict | None = None, remove: bool = False):
    """Prepare an immutable explicit trust review; publish no installed state.

    The root cohort validates this payload through the existing native parser,
    checks expected old bytes and native revision, then explicitly restarts the
    same authority before a separate native provider-profile registration.
    """
    if type(expected_revision) is not int or expected_revision < 0 or type(remove) is not bool:
        raise ConfigurationError('config_conflict')
    if output in (INSTALLED_TAILSCALE_VERIFIERS,
            INSTALLED_TAILSCALE_VERIFIERS.with_name(INSTALLED_TAILSCALE_VERIFIERS.name + '.pending')):
        raise ConfigurationError('tailscale_verifier_review_path')
    if remove == (selection is not None):
        raise ConfigurationError('tailscale_verifier_options')
    current = client.inspect()
    if current['revision'] != expected_revision:
        raise ConfigurationError('config_conflict')
    configured = current['configuration']
    if configured is None:
        raise ConfigurationError('config_profile')
    desired = current_configuration(configured['desired'])
    profile = desired['profiles'].get(profile_id)
    if profile is None:
        raise ConfigurationError('config_profile')
    slot = installed_connection_slot(installed_slot, connection=connection,
        provider='tailscale', target=profile['target'])
    previous, old_digest = _tailscale_verifier_source()
    configuration = copy.deepcopy(previous)
    rows = configuration['instances']
    existing = rows.get(connection)
    application = slot['native']['application']
    if existing is not None and existing['application'] != application:
        raise ConfigurationError('tailscale_verifier_identity')
    if remove:
        if existing is None:
            raise ConfigurationError('tailscale_verifier_missing')
        del rows[connection]
    else:
        if (not isinstance(selection, dict) or set(selection) !=
                {'socket_path', 'owner_uid', 'issuer', 'client', 'max_session_ms'}
                or type(selection['owner_uid']) is not int or not 0 <= selection['owner_uid'] <= 0xffffffff
                or type(selection['max_session_ms']) is not int or not 1000 <= selection['max_session_ms'] <= 300000
                or any(not isinstance(selection[key], str) or not selection[key]
                       for key in ['socket_path', 'issuer', 'client'])):
            raise ConfigurationError('tailscale_verifier_options')
        rows[connection] = dict(copy.deepcopy(selection), application=application)
        if len(rows) > 32:
            raise ConfigurationError('config_limit')
    review = {'schema': 'climax.tailscale-verifier-review/1', 'connection': connection,
        'expected_previous_sha256': old_digest, 'configuration': configuration,
        'configuration_sha256': native_digest(configuration),
        'control_revision': current['revision'], 'desired_revision': configured['desired_revision'],
        'desired_sha256': native_digest(desired)}
    from .native_bootstrap import exclusive, publish
    with exclusive(output.parent):
        publish(output, review)
    return {'review': str(output), 'review_sha256': native_digest(review),
        'configuration_sha256': review['configuration_sha256'], 'expected_previous_sha256': old_digest,
        'restart_required': True, 'published': False, 'granted': False}


def _slot_path(value):
    if (not isinstance(value, str) or not value.startswith('/') or '\x00' in value
            or len(value) > 4096 or str(Path(value)) != value or '..' in Path(value).parts):
        raise ConfigurationError('installed_slot_schema')
    return value


def installed_connection_slot(path: Path, *, connection: str, provider: str, target: dict):
    """Read one root-installed, nonsecret OS identity slot; create no authority.

    The slot selects provisioned identities only. Native validation/CAS and the
    separate immutable root launch policy still decide admission.
    """
    if (not isinstance(connection, str) or not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9._-]{0,127}', connection)
            or path != INSTALLED_SLOT_ROOT / (connection + '.json')
            or path.resolve(strict=True) != path):
        raise ConfigurationError('installed_slot_custody')
    for ancestor in path.parents:
        meta = ancestor.lstat()
        if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != 0 or meta.st_mode & 0o022:
            raise ConfigurationError('installed_slot_custody')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        meta = os.fstat(stream.fileno())
        if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != 0 or meta.st_gid != 0
                or stat.S_IMODE(meta.st_mode) != 0o644 or meta.st_nlink != 1 or meta.st_size > MAX_FRAME):
            raise ConfigurationError('installed_slot_custody')
        value = decode(stream.read(MAX_FRAME + 1))
        after = path.lstat()
        if (after.st_dev, after.st_ino, after.st_nlink) != (meta.st_dev, meta.st_ino, 1):
            raise ConfigurationError('installed_slot_custody')
    return validate_installed_connection_slot(value, connection, provider, target, operator_uid=os.geteuid())


def validate_installed_connection_slot(value, connection, provider, target, *, operator_uid):
    """Pure shared native-slot contract for the root producer and local reader.

    This validates data only. The reader independently proves file custody, and
    the producer supplies its already selected control UID before any effects.
    """
    def fields(obj, names):
        if not isinstance(obj, dict) or set(obj) != set(names):
            raise ConfigurationError('installed_slot_schema')
    fields(value, ('schema', 'release_sha256', 'connection', 'provider', 'operator_uid', 'backend',
                   'native', 'admission', 'configuration_ref', 'audit_path', 'credential_root', 'broker', 'launch_policy'))
    for key, names in [('backend', ('name', 'uid', 'gid')),
                       ('native', ('socket', 'uid', 'gid', 'application', 'application_generation')),
                       ('broker', ('socket', 'uid', 'project_id', 'target')),
                       ('launch_policy', ('path', 'instance'))]:
        fields(value[key], names)
    fields(value['broker']['target'], ('host_ref', 'host_generation', 'broker_ref', 'broker_generation'))
    fields(target, ('host_ref', 'host_generation', 'broker_ref', 'broker_generation'))
    if (value['schema'] != 'climax.installed-connection-slot/1'
            or not isinstance(value['release_sha256'], str) or not re.fullmatch('[0-9a-f]{64}', value['release_sha256'])
            or value['connection'] != connection or value['provider'] != provider
            or provider not in ('openai_tunnel', 'cloudflare_tunnel', 'tailscale')
            or type(operator_uid) is not int or type(value['operator_uid']) is not int or value['operator_uid'] != operator_uid
            or value['native']['uid'] != value['operator_uid']
            or value['backend']['uid'] in (0, value['operator_uid'])
            or value['native']['gid'] == 0 or value['backend']['gid'] == 0
            or value['broker']['target'] != target
            or value['launch_policy'] != {'path': INSTALLED_LAUNCH_POLICY, 'instance': connection}):
        raise ConfigurationError('installed_slot_identity')
    numbers = [value['operator_uid'], value['backend']['uid'], value['backend']['gid'],
               value['native']['uid'], value['native']['gid'], value['broker']['uid']]
    if any(type(v) is not int or not 0 <= v <= 0xffffffff for v in numbers):
        raise ConfigurationError('installed_slot_schema')
    generation = value['native']['application_generation']
    if type(generation) is not int or not 1 <= generation <= 9007199254740991:
        raise ConfigurationError('installed_slot_schema')
    # Application names have the native configuration's additional transport
    # restriction. Admission/project/target IDs retain the actual scalar(id)
    # alphabet; an application restriction must not silently narrow other IDs.
    patterns = [(value['backend']['name'], r'[A-Za-z0-9_][A-Za-z0-9._-]{0,127}'),
                (value['native']['application'], r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}')]
    patterns += [(text, r'[A-Za-z0-9][A-Za-z0-9._:/+-]{0,127}') for text in
                 [value['admission'], value['broker']['project_id'], target['host_ref'], target['broker_ref']]]
    patterns += [(target[key], r'(0|[1-9][0-9]{0,19})') for key in ['host_generation', 'broker_generation']]
    for text, pattern in patterns:
        if not isinstance(text, str) or not re.fullmatch(pattern, text):
            raise ConfigurationError('installed_slot_schema')
    for text in [value['configuration_ref'], value['audit_path'], value['credential_root'],
                 value['native']['socket'], value['broker']['socket']]:
        _slot_path(text)
    if value['credential_root'] == '/':
        raise ConfigurationError('installed_slot_schema')
    return copy.deepcopy(value)


def slot_connection_options(slot: dict, secret_refs: dict[str, str]):
    """Project a validated installed slot; validate lexical secret scope only."""
    root = Path(slot['credential_root'])
    for reference in secret_refs.values():
        path = Path(_slot_path(reference))
        if path == root or not path.is_relative_to(root):
            raise ConfigurationError('installed_slot_secret_scope')
    return {'application': slot['native']['application'],
        'application_generation': slot['native']['application_generation'], 'peer_uid': slot['backend']['uid'],
        'admission': slot['admission'], 'configuration_ref': slot['configuration_ref'],
        'native_socket': slot['native']['socket'], 'native_uid': slot['native']['uid'], 'native_gid': slot['native']['gid'],
        'broker_socket': slot['broker']['socket'], 'broker_uid': slot['broker']['uid'],
        'project_id': slot['broker']['project_id'], 'audit_path': slot['audit_path']}
