"""Independent named connection lifecycle; native owners retain operation truth.

This source never provisions an account, changes tailscaled, installs a service,
changes exposure, or retries an execution. A provider process is not readiness.
The installer may run a collection supervisor as a privileged service, dropping
into each already configured backend UID; ordinary users cannot borrow UIDs.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass

from arch_gpt.chatgpt_carrier import CONFIG_ENV, _json_file
from arch_gpt.provider_ingress import provider_projection, secret_reference, tls_files
from arch_gpt.connection_process import BRIDGE_UNAVAILABLE, ConnectionProcess, ProcessStopIncomplete, ProcessOwnershipUnavailable
from arch_gpt.connection_launch_policy import (LaunchPolicy, ProviderDeployment,
    POLICY_FD_ENV, LEASE_FD_ENV, INSTANCE_ENV, deployment_environment, inherited_deployment_fds)

CONNECTIONS_ENV = 'CLIMAX_CONNECTIONS_CONFIGURATION'


def pinned_executable(path, digest):
    path = Path(path)
    if not path.is_absolute() or path.resolve(strict=True) != path or len(digest) != 64:
        raise ValueError('provider_binary_unadmitted')
    for parent in path.parents:
        info = parent.lstat()
        if info.st_uid not in {0, os.getuid()} or info.st_mode & 0o022:
            raise ValueError('provider_binary_unadmitted')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid not in {0, os.getuid()} or info.st_mode & 0o022:
            raise ValueError('provider_binary_unadmitted')
        hashed = hashlib.sha256()
        while chunk := os.read(fd, 1048576):
            hashed.update(chunk)
        if hashed.hexdigest() != digest:
            raise ValueError('provider_binary_unadmitted')
        os.lseek(fd, 0, os.SEEK_SET)
        return fd
    except BaseException:
        os.close(fd)
        raise


def openai_runtime_key(projection):
    settings, refs = projection['settings'], projection['instance']['secret_refs']
    if set(refs) != {'metadata','tunnel'}:
        raise ValueError('credential_scope_mismatch')
    instance = refs['metadata']['instance']
    for operation, ref in refs.items():
        if (set(ref) != {'provider','instance','operation','path'} or ref['provider'] != 'openai_tunnel'
                or ref['instance'] != instance or ref['operation'] != operation):
            raise ValueError('credential_scope_mismatch')
    if refs['metadata']['path'] != settings['connection']['metadata_credential']:
        raise ValueError('credential_scope_mismatch')
    path = Path(refs['tunnel']['path'])
    if path.stat().st_mode & 0o077 or path.stat().st_uid != os.getuid():
        raise ValueError('credential_permissions')
    material = _json_file(path,16384)
    key = material.get('api_key')
    if set(material) != {'api_key'} or not isinstance(key,str) or not key or len(key)>4096 or not key.isascii() or any(c.isspace() for c in key):
        raise ValueError('invalid_runtime_credential')
    return key


def provider_environment(root, projection_path, source=None):
    # No ambient auth, proxies, deployment tokens, NODE_OPTIONS or Python paths.
    return {'PATH':'/usr/bin:/bin','LANG':'C.UTF-8','PYTHONNOUSERSITE':'1',
            'PYTHONDONTWRITEBYTECODE':'1','ARCH_GPT_RUNTIME_ROOT':str(root),CONFIG_ENV:str(projection_path), **deployment_environment(source)}


def cloudflare_configuration(projection):
    from urllib.parse import urlsplit
    config = projection['settings']
    endpoint = urlsplit(config['connection']['endpoint'])
    credential_path, raw = secret_reference(projection, 'tunnel')
    try:
        credential = json.loads(raw)
        if credential['TunnelID'] != config['connection']['tunnel_id']:
            raise ValueError('credential_scope_mismatch')
    finally:
        del raw
    # Locally managed named tunnel, fixed origin and deny catch-all. No quick
    # tunnel, token in argv, public identity headers, remote config or redirects.
    return {'tunnel':config['connection']['tunnel_id'], 'credentials-file':str(credential_path),
            'loglevel':'error','ingress':[{'hostname':endpoint.hostname,
                'service':f"http://127.0.0.1:{config['connection']['listen']['port']}",
                'originRequest':{'httpHostHeader':endpoint.netloc}}, {'service':'http_status:404'}]}


def check_provider(root, projection, *, deployment=None, source=None):
    own = deployment is None
    deployment = deployment or ProviderDeployment(root, projection['settings'], source=source)
    try:
        return _check_provider(root, projection, deployment)
    finally:
        if own:deployment.close()


def _check_provider(root, projection, deployment):
    deployment.check()
    config = projection['settings']
    if config['connection']['provider'] == 'cloudflare_tunnel':
        cloudflare_configuration(projection)
    else:
        tls_files(projection)
        # This inspects only protected LocalAPI reachability, not identity or
        # network membership. A specific request must still pass WhoIs natively.
        from arch_gpt.provider_ingress import LocalAPIConnection
        local = LocalAPIConnection(config['authentication']['local_api'])
        try:
            local.connect()
        finally:
            local.close()
    bridge = root / 'packages/ingress/bundle/provider-bridge.mjs'
    node = root / 'packages/ingress/bundle/node'
    if not bridge.is_file() or not node.is_file():
        raise ValueError('provider_bundle_missing')
    return {'status':'configuration_verified','connection':config['connection']['instance'],
            'provider':config['connection']['provider'],'native_admission':'checked_on_start',
            'provider_network_ready':None,'provider_auth_ready':None}


def _run_provider_generation(root, projection, source):
    deployment = ProviderDeployment(root, projection['settings'], source=source)
    try:
        return _run_provider_admitted(root,projection,source,deployment)
    finally:
        deployment.close()


def _run_provider_admitted(root, projection, source, deployment):
    check_provider(root, projection, deployment=deployment)
    config = projection['settings']
    from arch_gpt.connection_observation import GenerationWait, observation_paths
    wake = GenerationWait(observation_paths(config, source.get(CONFIG_ENV), projection, deployment))
    children = []
    previous = {}
    stopped = False
    def stop(*_):
        nonlocal stopped
        stopped = True
        wake.wake()
    descriptor = None
    try:
        fingerprint = credential_fingerprint(projection)
        environment = provider_environment(root, source[CONFIG_ENV], source)
        for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            previous[signum] = signal.signal(signum, stop)
        # Private staging only; owned resources disappear on stop. Existing
        # account tunnels, credentials and shared tailscaled are never removed.
        with tempfile.TemporaryDirectory(prefix='.connection-', dir=Path(config['boundary']['audit_path']).parent) as private:
            deployment.admission_check()
            backend = subprocess.Popen([sys.executable,'-I','-B','-m','arch_gpt.production_backend','--root',str(root)],
                env=environment, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                start_new_session=True, pass_fds=inherited_deployment_fds(source))
            children.append(backend)
            if config['connection']['provider'] == 'cloudflare_tunnel':
                local_config = Path(private)/'cloudflared.json'
                fd = os.open(local_config, os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
                with os.fdopen(fd,'w') as f:
                    json.dump(cloudflare_configuration(projection),f)
                deployment.admission_check()
                descriptor = os.dup(deployment.client_fd)
                tunnel = subprocess.Popen([f'/proc/self/fd/{descriptor}','--no-autoupdate','tunnel','--config',str(local_config),'run'],
                    env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'}, pass_fds=(descriptor,*inherited_deployment_fds(source)),
                    stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
                children.append(tunnel)
            while not stopped:
                if any(child.poll() is not None for child in children):
                    return BRIDGE_UNAVAILABLE if backend.returncode == BRIDGE_UNAVAILABLE else 1
                if not wake.wait():
                    continue
                if stopped:
                    break
                if any(child.poll() is not None for child in children):
                    return BRIDGE_UNAVAILABLE if backend.returncode == BRIDGE_UNAVAILABLE else 1
                # Staged projection/key rotation affects this instance only.
                # Preflight new material before draining the working children;
                # no requests or execution identities are replayed on restart.
                try:
                    candidate = provider_projection(root,source)
                    if candidate != projection or credential_fingerprint(projection) != fingerprint:
                        if candidate is None:raise ValueError('provider_changed')
                        check_provider(root,candidate,source=source)
                        return 75
                except (OSError,ValueError,KeyError):
                    pass  # Retain the prior instance; native pending state fences starts.
            return 0
    finally:
        wake.close()
        # The outer ownership guardian applies one shared drain/kill deadline
        # and reaps the entire tree, including detached bridge descendants.
        # Returning 75 cannot launch a replacement until it acknowledges empty.
        for child in reversed(children):
            child.terminate()
        if descriptor is not None:
            os.close(descriptor)
        for signum, handler in previous.items():
            signal.signal(signum, handler)


def credential_fingerprint(projection):
    rows=[]
    for operation, reference in sorted(projection['instance']['secret_refs'].items()):
        info=Path(reference['path']).lstat()
        rows.append((operation,info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns))
    return tuple(rows)


def run_provider(root, projection, source):
    return _run_provider_generation(root, projection, source)


@dataclass
class InstanceState:
    desired: dict
    process: ConnectionProcess | None = None
    diagnostic: str | None = None
    requested_stop: bool = False
    restart_at: float | None = None
    backoff: float = 0
    launched: float = 0


def read_managed_projection(path, owner, group):
    from arch_gpt.configuration import decode
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError('protected_path')
    for parent in path.parents:
        info = parent.lstat()
        if info.st_uid not in {0,os.getuid(),owner} or info.st_mode & 0o022:
            raise ValueError('protected_path')
    # An owner-writable path can become a FIFO between checks and open.
    # Acquire without blocking, then admit only the pinned regular descriptor.
    fd = os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    try:
        info=os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid!=owner or info.st_gid!=group
                or stat.S_IMODE(info.st_mode)!=0o640 or info.st_nlink!=1 or info.st_size>262144):
            raise ValueError('protected_path')
        raw=os.read(fd,262145);after=os.fstat(fd)
        fields=('st_dev','st_ino','st_uid','st_gid','st_mode','st_nlink','st_size','st_mtime_ns','st_ctime_ns')
        if len(raw)!=info.st_size or any(getattr(after,key)!=getattr(info,key) for key in fields):
            raise ValueError('projection_changed')
        return decode(raw)
    finally:os.close(fd)


def validate_desired_view(configuration):
    """Check every consumed shape before any lifecycle action.

    Native Authority still validates semantics/admission. A malformed exported
    view is a local validation error, never a reason to close healthy scopes.
    """
    def obj(value):
        if not isinstance(value,dict):raise ValueError('invalid_connection_view')
        return value
    def number(value, minimum=0, maximum=0xffffffff):
        if type(value) is not int or not minimum<=value<=maximum:
            raise ValueError('invalid_connection_view')
    def text(value):
        if not isinstance(value,str) or not value:raise ValueError('invalid_connection_view')
    try:
        config=obj(configuration)
        if config.get('schema')!='climax.configuration/3':raise ValueError('unsupported_configuration')
        desired=obj(config['connections'])
        for identity, raw in desired.items():
            text(identity);row=obj(raw)
            text(row['transport']);text(row['application']);text(row['configuration_ref'])
            number(row['peer_uid'])
            if type(row['enabled']) is not bool:raise ValueError('invalid_connection_view')
            settings=obj(row['settings']);instance=obj(row['instance'])
            for key in ('native','boundary','authentication','brokers','connection'):obj(settings[key])
            number(settings['native']['gid'])
            connection=settings['connection']
            if 'listen' in connection:
                listen=obj(connection['listen']);text(listen['host']);number(listen['port'],1,65535)
            for broker in settings['brokers'].values():obj(broker)
            number(instance['generation'],1,9007199254740991)
            lifecycle=obj(instance['lifecycle']);number(lifecycle['drain_timeout_ms'],100,300000)
            if 'reconnect_backoff_ms' in lifecycle:
                number(lifecycle['reconnect_backoff_ms'],100,60000)
            for reference in obj(instance['secret_refs']).values():obj(reference)
            for key in ('routes','health'):
                if key in instance:obj(instance[key])
            auth=settings['authentication']
            for key in ('profile','rules','context','local_api','carriers'):
                if key in auth:obj(auth[key])
            if 'carriers' in auth:
                selected={'openai_tunnel':'chatgpt','cloudflare_tunnel':'cloudflare','tailscale':'tailscale'}.get(row['transport'])
                # Legacy authentication/1 permits null for an unselected carrier.
                # The selected binding is still mandatory and must be an object;
                # native verification remains the authority for its actual proof.
                obj(auth['carriers'].get(selected))
                for carrier in auth['carriers'].values():
                    if carrier is not None:obj(carrier)
        return desired
    except (KeyError,TypeError,AttributeError) as exc:
        raise ValueError('invalid_connection_view') from exc


class ConnectionManager:
    """Supervise separately admitted application processes, never a global provider.

    reconcile is invoked with an operator-owned desired configuration projection.
    Native authority independently blocks stale/disabled settings before dispatch.
    An acknowledged empty generation that lost its bridge can be relaunched
    after backoff. No caller, operation, or alternative connection is retried.
    """
    def __init__(self, root, *, spawn=ConnectionProcess, launch_policy=None, release_sha256=None, deployment_guard=None):
        self.root, self.spawn, self.instances = Path(root), spawn, {}
        if os.getuid() == 0 and (launch_policy is None or deployment_guard is None):
            raise ValueError('connection_launch_policy_required')
        self.deployment_guard = deployment_guard
        self.policy = LaunchPolicy(launch_policy, self.root, release_sha256, deployment_guard=deployment_guard) if launch_policy is not None else None

    def _prepare(self, row):
        uid = row['peer_uid']
        if os.getuid() not in {0, uid}:
            raise ValueError('isolated_backend_uid_required')
        if self.deployment_guard is not None:self.deployment_guard.admission_check()
        projection = read_managed_projection(Path(row['configuration_ref']),uid,row['settings']['native']['gid'])
        expected = {'schema':'climax.connection-projection/3','settings':row['settings'],'instance':row['instance']}
        if projection != expected:
            raise ValueError('runtime_projection_differs')
        # Material checks run inside that UID, so no manager borrows its secrets.
        environment = provider_environment(self.root,row['configuration_ref'], {})
        if self.policy is not None and self.deployment_guard is not None:
            self.policy.check()
            identity = next(key for key,value in self.policy.value['instances'].items() if value['uid'] == uid)
            environment.update({POLICY_FD_ENV:str(self.policy.pin.fd),LEASE_FD_ENV:str(self.deployment_guard.lease_fd),INSTANCE_ENV:identity})
        options = {'env':environment,'stdin':subprocess.DEVNULL,'stdout':subprocess.DEVNULL,
                   'stderr':subprocess.DEVNULL,'start_new_session':True}
        if os.getuid() == 0:
            # verify() is performed for the whole desired view before reconcile
            # and again in start(). Never derive a root launch UID from that view.
            admitted = next((v for v in self.policy.value['instances'].values() if v['uid'] == uid), None)
            if admitted is None:raise ValueError('connection_launch_policy_denied')
            options.update(user=admitted['uid'],group=admitted['gid'],extra_groups=admitted['groups'])
        if self.deployment_guard is not None:
            options['deployment_fds'] = (self.policy.pin.fd,self.deployment_guard.lease_fd)
        options['drain_seconds'] = row['instance']['lifecycle']['drain_timeout_ms'] / 1000
        return [sys.executable,'-I','-B','-m','arch_gpt.connection_process','worker'], options

    def start(self, identity):
        state = self.instances[identity]
        if not state.desired['enabled']:
            raise ValueError('connection_disabled')
        if self.policy is not None:
            self.policy.verify(identity, state.desired)
        if state.process is not None:
            try:
                if state.process.poll() is None:
                    if state.process.stop_requested or state.process.stop_incomplete:
                        raise ProcessStopIncomplete('connection_stop_incomplete')
                    return
            except ProcessStopIncomplete:
                state.diagnostic = 'connection_stop_incomplete'
                raise
        command, options = self._prepare(state.desired)
        if self.policy is not None:self.policy.check()
        if self.deployment_guard is not None:self.deployment_guard.admission_check()
        state.process = self.spawn(command, **options)
        state.diagnostic, state.requested_stop = None, False
        state.restart_at, state.launched = None, time.monotonic()
        try:
            state.process.wait_started()
        except BaseException:
            state.diagnostic = 'connection_start_incomplete'
            state.process.request_stop()
            raise

    def stop(self, identity):
        state = self.instances[identity]
        state.requested_stop = True
        if state.process is not None:
            try:
                state.process.stop()
            except ProcessStopIncomplete:
                state.diagnostic = 'connection_stop_incomplete'
                raise
        # Only an explicit, kernel-empty-tree acknowledgement allows removal.
        state.process = None
        state.diagnostic = 'connection_disabled'
        return {'state':'stopped','empty':True}

    def reconcile(self, configuration):
        desired = validate_desired_view(configuration)
        if self.policy is not None:
            observe=getattr(self.policy,'verify_reconciliation',None)
            if observe is not None:observe(desired)
            else:
                for identity,row in desired.items():self.policy.verify(identity,row)
        # Validate whole selection before any process changes. No same-listener
        # ambiguity or silently reused security/credential/application domain.
        seen = [set(), set(), set(), set()]
        for identity, row in desired.items():
            if row['transport'] not in {'openai_tunnel','cloudflare_tunnel','tailscale'}:
                raise ValueError('unsupported_provider')
            keys = [row['peer_uid'], row['application'], row['configuration_ref'],
                    json.dumps(row['settings'].get('connection',{}).get('listen',{'openai':identity}),sort_keys=True)]
            for index, key in enumerate(keys):
                if key in seen[index]:
                    raise ValueError('config_connection_conflict')
                seen[index].add(key)
        for identity in list(self.instances):
            if identity not in desired:
                try:
                    self._selection_action_check()
                    self.stop(identity)
                except ProcessStopIncomplete:
                    continue
                del self.instances[identity]
        for identity, row in desired.items():
            old = self.instances.get(identity)
            if old and old.desired == row:
                self._poll_instance(identity, old)
                continue
            try:
                self._selection_action_check()
                if row['enabled']:
                    self._prepare(row)  # Fail before disturbing a working instance.
                if old:
                    self.stop(identity)
                self.instances[identity] = InstanceState(json.loads(json.dumps(row)))
                if row['enabled']:
                    self.start(identity)
            except Exception as error:
                current = self.instances.get(identity)
                if current is not None and current is not old:
                    # A failed handshake can still own a live guardian/tree.
                    # Do not restore the now-stopped old record over its owner.
                    current.diagnostic = 'connection_process_ownership_unavailable' if isinstance(error, ProcessOwnershipUnavailable) else 'runtime_reload_failed'
                    if current.process is not None:
                        current.requested_stop = True
                        try:self.stop(identity)
                        except ProcessStopIncomplete:pass
                        else:current.diagnostic = 'runtime_reload_failed'
                elif old:
                    old.diagnostic = 'connection_stop_incomplete' if isinstance(error, ProcessStopIncomplete) else 'runtime_reload_failed'
                else:
                    self.instances[identity] = InstanceState(json.loads(json.dumps(row)),diagnostic='runtime_reload_failed')

    def _poll_instance(self, identity, state):
        if state.process is None:
            return
        try:
            result = state.process.poll()  # requires the guardian's ECHILD acknowledgement
            if state.requested_stop or not state.desired['enabled']:
                return
            if result == BRIDGE_UNAVAILABLE and state.desired['transport'] in ('cloudflare_tunnel', 'tailscale', 'openai_tunnel'):
                now = time.monotonic()
                if state.restart_at is None:
                    base = state.desired['instance']['lifecycle'].get('reconnect_backoff_ms', 1000) / 1000
                    if now - state.launched >= 60:
                        state.backoff = 0
                    state.backoff = max(base, min(60, 2 * state.backoff))
                    state.restart_at = now + state.backoff
                    state.diagnostic = 'connection_exited'
                    return
                if now < state.restart_at:
                    return
                # Recheck the protected desired file as well as the projection
                # and deployment guard in start. A stale manager snapshot must
                # never restart a stopped, held or newly untrusted connection.
                if self.policy is not None:
                    path = Path(self.policy.value['configuration']['path'])
                    current = validate_desired_view(self.policy.configuration(path))
                    if current.get(identity) != state.desired:
                        return
                state.restart_at = None
            elif result != 75:  # existing preflighted projection/credential reload
                return
            self._selection_action_check()
            self.start(identity)
        except ProcessStopIncomplete:
            state.diagnostic = 'connection_stop_incomplete'
        except Exception:
            state.diagnostic = 'runtime_reload_failed'

    def poll_instances(self):
        for identity, state in self.instances.items():
            self._poll_instance(identity, state)

    def _selection_action_check(self):
        # Quiet selection continuity is not authority to change processes.
        # Owned failure/shutdown cleanup still uses stop directly and must not
        # be prevented by a failed admission check on a broken deployment.
        if self.policy is not None and hasattr(self.policy,'pin'):self.policy.check()
        elif self.deployment_guard is not None:self.deployment_guard.check()

    def health(self):
        result = {}
        for identity, row in self.instances.items():
            try:
                alive = row.process is not None and row.process.poll() is None
                if row.process is not None and getattr(row.process, 'stop_incomplete', False):
                    row.diagnostic = 'connection_stop_incomplete'
            except ProcessStopIncomplete:
                alive = False
                row.diagnostic = 'connection_stop_incomplete'
            result[identity] = {'connection':identity,'provider':row.desired['transport'],
                'generation':row.desired['instance']['generation'],'enabled':row.desired['enabled'],
                'process_running':alive,'stop_complete':row.process is None,'admission_ready':None,'credential_ready':None,'backend_ready':None,'provider_network_ready':None,'provider_auth_ready':None,
                'diagnostic_code':row.diagnostic or (None if alive or not row.desired['enabled'] else 'connection_exited')}
        return result

    def close(self):
        for state in self.instances.values():
            if state.process is not None:state.process.request_stop()
        incomplete = False
        for identity in list(self.instances):
            try:self.stop(identity)
            except ProcessStopIncomplete:incomplete = True
        if incomplete:raise ProcessStopIncomplete('connection_stop_incomplete')
        if self.policy is not None:self.policy.close()


class CollectionObservation:
    """One installed manager owns hint publication and bounded desired resampling.

    Canonical FLOOR metadata is only an invalidation signal. No native bytes,
    signatures, history or provider credentials are read by this notification
    path. Actual reconciliation and process transitions keep their own proofs.
    """
    def __init__(self, manager, path, locator):
        from arch_gpt.connection_observation import PathInvalidation, ObservationPublisher
        self.manager, self.path = manager, Path(path)
        layout=locator['layout']
        if str(self.path)!=layout['desired_view']:
            raise ValueError('collection_locator')
        self.source=self.selection=self.publisher=None
        try:
            self.source=PathInvalidation([Path(layout['authority_root'])/'protection/FLOOR',
                Path(layout['authority_parent'])/'operator.sock'])
            self.selection=PathInvalidation([self.path])
            # Initial generation is visible before any backend can start.
            self.publisher=ObservationPublisher()
            self.dirty=True;self.hint_dirty=False
            now=time.monotonic();self.next_turn=now;self.next_sweep=now+5
            self.last_error=None
        except BaseException:
            self.close();raise

    def step(self):
        now=time.monotonic()
        if now<self.next_turn:return
        self.next_turn=now+.5
        self.hint_dirty=self.source.drain() or self.hint_dirty
        changed=self.selection.drain()
        self.hint_dirty=changed or self.hint_dirty
        self.dirty=changed or self.dirty
        if now>=self.next_sweep:
            self.next_sweep=now+5
            self.publisher.check()
            self.hint_dirty=self.source.resample() or self.hint_dirty
            self.hint_dirty=self.selection.resample() or self.hint_dirty
            self.dirty=True
        if self.hint_dirty:
            # At most one publication per500ms manager turn, even when an
            # adoption commit creates another global invalidation burst.
            self.publisher.publish();self.hint_dirty=False
        if self.dirty:
            self.dirty=False
            try:
                self.manager.reconcile(self.manager.policy.configuration(self.path))
                self.last_error=None
            except (OSError,ValueError,KeyError,TypeError):
                # Preserve last working instances and retry at a changed input
                # or the absolute watchdog, not every idle manager turn.
                self.last_error='connection_reconciliation_unavailable'
        else:
            self.manager.poll_instances()

    def wait(self, wake):
        import selectors
        # Keep the existing cheap500ms owner turn. Signals wake immediately;
        # filesystem queues are drained once per turn, so even unrelated event
        # floods cannot create level-readiness spins or exceed publication caps.
        with selectors.DefaultSelector() as selector:
            selector.register(wake.fileno(),selectors.EVENT_READ)
            selector.select(max(0,min(self.next_turn,self.next_sweep)-time.monotonic()))
        wake.drain()

    def close(self):
        for name in ('publisher','selection','source'):
            value=getattr(self,name,None)
            if value is not None:value.close();setattr(self,name,None)


def run_collection(root, path, *, launch_policy=None, release_sha256=None, deployment_guard=None, verified_locator=None,
                   local_ready=None):
    manager = ConnectionManager(root, launch_policy=launch_policy, release_sha256=release_sha256, deployment_guard=deployment_guard)
    previous, stopped = {}, False
    observation=wake=None
    def stop(*_):
        nonlocal stopped
        stopped = True
    try:
        for signum in (signal.SIGINT,signal.SIGTERM,signal.SIGHUP):
            previous[signum] = signal.signal(signum,stop)
        if manager.policy is not None and deployment_guard is not None:
            if verified_locator is None:raise ValueError('collection_locator')
            from arch_gpt.connection_observation import SignalWake
            wake=SignalWake((signal.SIGINT,signal.SIGTERM,signal.SIGHUP,signal.SIGCHLD))
            observation=CollectionObservation(manager,path,verified_locator)
        while not stopped:
            if observation is not None:
                observation.step()
                if local_ready is not None and not stopped and not observation.dirty and observation.last_error is None:
                    # Local observation and desired-state reconciliation are
                    # available. Provider access has its own readiness proof.
                    deployment_guard.admission_check()
                    local_ready()
                    local_ready = None
                if not stopped:observation.wait(wake)
                continue
            try:
                manager.reconcile(manager.policy.configuration(path) if manager.policy else _json_file(Path(path)))
            except (OSError,ValueError,KeyError,TypeError):
                # Keep the last working instances while a projection is invalid.
                # Native desired state still independently controls admission.
                pass
            time.sleep(.5)
        return 0
    finally:
        try:manager.close()
        finally:
            if observation is not None:observation.close()
            if wake is not None:wake.close()
            for signum, handler in previous.items():
                signal.signal(signum,handler)
