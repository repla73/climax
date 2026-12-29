"""Reviewed clean installation using existing native authority/host contracts.

Private keys never cross stdout, process arguments or provider boundaries. This
module is an installer detail: it provisions no accounts, root helpers, network
services or provider resources. Every effective ceiling is an explicit input.
"""
from __future__ import annotations
import argparse
import copy
import datetime as dt
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import subprocess
import sys
import time
from contextlib import contextmanager
from .configuration import ConfigurationError, decode

MAX = 262144
ATOM = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:/+-]{0,127}')
DIGEST = re.compile(r'[0-9a-f]{64}')
PHYSICAL = ('host_ref', 'host_generation', 'workspace', 'run_as', 'profile', 'broker')


def need(ok, code):
    if not ok: raise ConfigurationError(code)


def canonical(value):
    # The packaged canonical implementation is the same bounded native format.
    from ._climax_verity.canonical import canonical as encode
    return encode(value)


def sha(value): return hashlib.sha256(value).hexdigest()
def commitment(value): return sha(canonical(value))

def fields(value, names):
    need(isinstance(value, dict) and set(value) == set(names), 'bootstrap_schema')


def absolute(value):
    need(isinstance(value, str) and value.startswith('/') and '\x00' not in value, 'bootstrap_path')
    p = Path(value)
    need(str(p) == value and all(v not in ('.', '..') for v in p.parts), 'bootstrap_path')
    return p


def protected(path, *, directory=False, root=False):
    p = absolute(str(path))
    need(p.resolve(strict=True) == p, 'bootstrap_path')
    for parent in p.parents:
        m = parent.lstat()
        need(stat.S_ISDIR(m.st_mode) and m.st_uid in ((0,) if root else (0, os.geteuid())) and not m.st_mode & 0o022, 'bootstrap_ancestry')
    m = p.lstat()
    need((stat.S_ISDIR(m.st_mode) if directory else stat.S_ISREG(m.st_mode) and m.st_nlink == 1)
         and m.st_uid == (0 if root else os.geteuid()) and (not root or m.st_gid == 0)
         and stat.S_IMODE(m.st_mode) == (0o755 if directory and root else 0o700 if directory else 0o644 if root else 0o600), 'bootstrap_custody')
    return p


def read_bytes(path, *, root=False):
    p = protected(path, root=root)
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = p.lstat(); held = os.fstat(fd)
        need((before.st_dev, before.st_ino) == (held.st_dev, held.st_ino) and held.st_size <= MAX, 'bootstrap_changed')
        raw = bytearray()
        while len(raw) <= MAX:
            chunk = os.read(fd, min(65536, MAX + 1 - len(raw)))
            if not chunk: break
            raw.extend(chunk)
        after = os.fstat(fd)
        need((held.st_size, held.st_mtime_ns, held.st_ctime_ns) == (len(raw), after.st_mtime_ns, after.st_ctime_ns), 'bootstrap_changed')
        current = p.lstat()
        need((current.st_dev, current.st_ino, current.st_nlink) == (held.st_dev, held.st_ino, 1), 'bootstrap_changed')
        return bytes(raw)
    finally: os.close(fd)


def read(path, *, root=False, canonical_required=True):
    raw = read_bytes(path, root=root)
    value = decode(raw)
    need(not canonical_required or canonical(value) == raw, 'bootstrap_noncanonical')
    return value


def sync(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)


def durable_file(path, expected):
    """Reaffirm a verified file and its directory even after a visible rename."""
    p = protected(path)
    before = p.lstat()
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        held = os.fstat(fd)
        need((before.st_dev, before.st_ino, before.st_size) == (held.st_dev, held.st_ino, held.st_size)
             and held.st_nlink == 1 and held.st_size <= MAX, 'bootstrap_changed')
        raw = bytearray()
        while len(raw) <= MAX:
            chunk = os.read(fd, min(65536, MAX + 1 - len(raw)))
            if not chunk: break
            raw.extend(chunk)
        same = raw == expected
        raw[:] = b'\0' * len(raw)
        need(same, 'bootstrap_publication_conflict')
        os.fsync(fd)
        after = p.lstat()
        need((held.st_dev, held.st_ino, held.st_size, held.st_mtime_ns, held.st_ctime_ns) ==
             (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns), 'bootstrap_changed')
    finally: os.close(fd)
    sync(p.parent)


def publish(path, value):
    """Exact immutable publication; retry only this already selected payload."""
    publish_known(absolute(str(path)), canonical(value), duplicate_pending=True)


@contextmanager
def exclusive(parent):
    parent = protected(parent, directory=True)
    path = parent/'bootstrap.lock'
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        m = os.fstat(fd)
        need(stat.S_ISREG(m.st_mode) and m.st_uid == os.geteuid() and m.st_nlink == 1
             and stat.S_IMODE(m.st_mode) == 0o600 and m.st_size == 0, 'bootstrap_custody')
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        os.fsync(fd); sync(parent)
        yield
    finally: os.close(fd)


def installed(plan_path, accounts_path):
    need(str(plan_path) == '/etc/climax/install-plan.json' and str(accounts_path) == '/etc/climax/accounts.json', 'bootstrap_installed_locator')
    receipt = read(plan_path, root=True); accounts = read(accounts_path, root=True)
    fields(receipt, ('schema', 'plan', 'plan_sha256'))
    p = receipt['plan']
    need(receipt['schema'] == 'climax.installed-plan/1' and commitment(p) == receipt['plan_sha256']
         and p['schema'] == 'climax.system-install-plan/1'
         and accounts['schema'] == 'climax.installer-accounts/1'
         and accounts['release_sha256'] == p['release_sha256'] and accounts['operator'] == p['accounts']['operator']
         and accounts['accounts']['host'] == p['accounts']['host'] == p['accounts']['operator']
         and accounts['accounts']['workload'] == p['accounts']['workload']
         and accounts['native_group'] == p['native_group'], 'bootstrap_installed_binding')
    need(p['accounts']['operator']['uid'] == os.geteuid() and p['native_group']['gid'] == os.getegid()
         and p['native_group']['members'] == [p['accounts']['operator']['name']]
         and socket.gethostname() == p['hostname'], 'bootstrap_physical_operator')
    return receipt, accounts


def bootstrap_installation(receipt):
    """Bind deferred enrollment to the protected selection frozen at setup."""
    genesis = receipt['plan']
    if not genesis.get('defer_execution'):
        return genesis
    locator = read(Path('/etc/climax/installation.json'), root=True)
    need(locator.get('schema') == 'climax.installation-locator/1'
         and all(locator[key] == genesis[key] for key in ('hostname', 'layout', 'accounts', 'native_group'))
         and locator.get('purpose', 'production') == genesis.get('purpose', 'production'),
         'bootstrap_installed_binding')
    selected = locator['release_sha256']
    need(type(selected) is str and DIGEST.fullmatch(selected)
         and locator['release'] == str(Path('/opt/climax/releases') / selected),
         'bootstrap_installed_binding')
    installation = dict(genesis, release=locator['release'], release_sha256=selected)
    installation.pop('qualification_sha256', None)
    if 'qualification_sha256' in locator:
        installation['qualification_sha256'] = locator['qualification_sha256']
    return installation


def native_reply(argv,body):
    # All inputs are public commitments/requests. Private keys stay in files.
    try:
        result = subprocess.run(argv, input=canonical(body), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={'PATH': '/usr/bin:/bin', 'LANG': 'C'}, timeout=30, check=False, close_fds=True)
    except subprocess.TimeoutExpired as exc:
        raise ConfigurationError('bootstrap_outcome_unknown') from exc
    need(len(result.stdout) <= MAX and len(result.stderr) <= 4096, 'bootstrap_native_response')
    if result.returncode:
        code = result.stderr.decode('ascii', 'ignore').strip()
        raise ConfigurationError(code if re.fullmatch('[a-z_]{1,80}', code) else 'bootstrap_native_failed')
    return decode(result.stdout)


class Native:
    def __init__(self, installation):
        self.installation = installation
        self.release = absolute(installation['release'])
        self.root = absolute(installation['layout']['authority_root'])
        self.custody = self.root.parent/'authority-custody.json'
        # This entry is selected only by the installed, root-protected plan.
        manifest = self.release/'manifest.json'
        need(manifest.resolve(strict=True) == manifest, 'bootstrap_release')
        for parent in [self.release, *self.release.parents]:
            m = parent.lstat()
            need(stat.S_ISDIR(m.st_mode) and m.st_uid == 0 and not m.st_mode & 0o022, 'bootstrap_release_custody')
        m = manifest.lstat()
        need(stat.S_ISREG(m.st_mode) and m.st_uid == 0 and m.st_nlink == 1 and not m.st_mode & 0o222
             and m.st_size <= 16 * MAX, 'bootstrap_release_custody')
        raw = manifest.read_bytes()
        self.manifest = json.loads(raw)
        need(len(raw) <= 16 * MAX and json.dumps(self.manifest,sort_keys=True,separators=(',', ':'),ensure_ascii=False,allow_nan=False).encode() == raw
             and sha(raw) == installation['release_sha256'] and self.manifest['schema'] == 'climax.linux-release/1'
             and self.manifest['code_layout'] == 'root-owned-readable/1', 'bootstrap_release')
        from ._climax_verity.platform_contract import require_runtime_manifest, read_qualification
        evidence=read_qualification(self.release,installation['release_sha256'],expected_sha256=installation['qualification_sha256']) if installation.get('qualification_sha256') else None
        require_runtime_manifest(self.manifest,installation['release_sha256'],purpose=installation.get('purpose','production'),qualification=evidence['record'] if evidence else None)

    def asset(self, relative):
        need(isinstance(relative, str) and not relative.startswith('/') and '..' not in Path(relative).parts, 'bootstrap_release')
        rows = [r for r in self.manifest['files'] if r['path'] == relative]
        need(len(rows) == 1, 'bootstrap_release')
        p = self.release/relative
        need(p.resolve(strict=True) == p, 'bootstrap_release')
        for parent in [p.parent, *p.parent.parents]:
            m = parent.lstat()
            need(m.st_uid == 0 and not m.st_mode & 0o022, 'bootstrap_release_custody')
        m = p.lstat(); row = rows[0]
        need(stat.S_ISREG(m.st_mode) and m.st_nlink == 1 and m.st_uid == 0
             and stat.S_IMODE(m.st_mode) == row['mode'] and not m.st_mode & 0o222
             and m.st_size == row['bytes'], 'bootstrap_release_custody')
        with p.open('rb') as stream: digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        need(digest == row['sha256'], 'bootstrap_release')
        return p, digest

    def call(self, command, body, *, custody=True):
        binary, _ = self.asset('bin/climax-authority')
        argv = [str(binary), command]
        if custody: argv += [str(self.root), str(self.custody)]
        return native_reply(argv,body)

    def control(self, plan, command):
        return self.call('prepared-control', {'plan': plan, 'command': command})


def dns(value):
    need(isinstance(value, str) and value == value.lower() and value.isascii() and len(value) <= 253, 'bootstrap_server_name')
    try: ipaddress.ip_address(value)
    except ValueError: pass
    else: raise ConfigurationError('bootstrap_server_name')
    need(all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', p) for p in value.split('.')), 'bootstrap_server_name')
    return value


def generation(value):
    # Match the existing native canonical decimal-string vocabulary exactly.
    need(isinstance(value, str) and re.fullmatch(r'(0|[1-9][0-9]{0,19})', value), 'bootstrap_generation')
    return value


def choices(value):
    names = ('schema', 'display_name', 'primary_connection', 'host', 'workspace', 'components',
             'ceilings', 'material_checkpoint', 'authority_server_name', 'certificate', 'clock_uncertainty_ms')
    schema = value.get('schema') if isinstance(value, dict) else None
    fields(value, names + (('idle_transport',) if schema == 'climax.bootstrap-input/2' else ()))
    need(schema in ('climax.bootstrap-input/1', 'climax.bootstrap-input/2') and isinstance(value['display_name'], str)
         and 0 < len(value['display_name'].strip()) <= 256, 'bootstrap_schema')
    if schema == 'climax.bootstrap-input/2':
        need(value['idle_transport'] in ('v2', 'legacy'), 'bootstrap_idle_transport')
    need(value['primary_connection'] is None or isinstance(value['primary_connection'], str)
         and re.fullmatch('[a-z][a-z0-9_-]{0,31}', value['primary_connection']), 'bootstrap_primary')
    for name in ['host', 'workspace']:
        fields(value[name], ('ref', 'generation'))
        need(isinstance(value[name]['ref'], str) and ATOM.fullmatch(value[name]['ref']), 'bootstrap_identity')
        generation(value[name]['generation'])
    fields(value['components'], ('broker', 'supervisor', 'pi'))
    # This ceremony selects the separated native executor, which has no Pi owner.
    # Absence is explicit; a selected Pi worker needs its own measured profile.
    need(value['components']['pi'] is None, 'bootstrap_native_pi_not_selected')
    for name in ('broker', 'supervisor'):
        component = value['components'][name]
        fields(component, ('ref', 'generation', 'store_uuid', 'store_generation'))
        for name in ['ref', 'store_uuid']:
            need(isinstance(component[name], str) and ATOM.fullmatch(component[name]), 'bootstrap_identity')
        for name in ['generation', 'store_generation']: generation(component[name])
    fields(value['ceilings'], ('ceiling', 'workspace_ceiling', 'run_as_ceiling'))
    need(all(isinstance(v, dict) for v in value['ceilings'].values()), 'bootstrap_explicit_ceilings')
    absolute(value['material_checkpoint']); dns(value['authority_server_name'])
    fields(value['certificate'], ('not_before_ms', 'expires_ms'))
    c = value['certificate']; now = int(time.time() * 1000)
    need(all(type(v) is int for v in c.values()) and 0 < c['not_before_ms'] <= now < c['expires_ms'], 'bootstrap_certificate_validity')
    need(type(value['clock_uncertainty_ms']) is int and 0 <= value['clock_uncertainty_ms'] <= 60000, 'untrusted_time')
    return copy.deepcopy(value)


def guided_choices(installation, manifest, selected, *, identity_seed, material_checkpoint,
                   created_ms, certificate_expires_ms):
    """Translate reviewed human choices; native check-maximum remains authoritative.

    The controller generates and journals the public identity seed and times once
    before calling this pure producer. None of these defaults grants a principal
    execution permission. Separate native access review is still required.
    """
    from ._climax_verity.platform_contract import profile_row
    lifetime_field='authorization_duration_ms' if selected.get('schema')=='climax.setup-choices/1' else 'authorization_lifetime'
    fields(selected, ('schema','operator','display_name','purpose','local_execution',
        'material_capacity_bytes','executables','shell_name','allow_workspace_write',
        'timeout_ms','cpu_ms','memory_bytes','pids','open_files','disk_bytes',
        'output_bytes',lifetime_field) + (('idle_transport',) if selected.get('schema')=='climax.setup-choices/3' else ()))
    need(selected['schema'] in ['climax.setup-choices/1','climax.setup-choices/2','climax.setup-choices/3']
         and selected['operator']==installation['accounts']['operator']['name']
         and selected['purpose']==installation.get('purpose','production')
         and type(selected['local_execution']) is bool
         and type(selected['allow_workspace_write']) is bool,'setup_choices')
    need(isinstance(identity_seed,str) and re.fullmatch('[0-9a-f]{32}',identity_seed),'setup_identity')
    for key in ['material_capacity_bytes','timeout_ms','cpu_ms','memory_bytes','pids',
                'open_files','disk_bytes']:
        need(type(selected[key]) is int and 0<selected[key]<=9007199254740991,'setup_limits')
    if lifetime_field=='authorization_duration_ms':
        need(type(selected[lifetime_field]) is int and 0<selected[lifetime_field]<=9007199254740991,'setup_limits')
    else:
        lifetime=selected[lifetime_field]
        need(lifetime=={'kind':'until_revoked'} or isinstance(lifetime,dict) and set(lifetime)=={'kind','duration_ms'}
            and lifetime['kind']=='duration' and type(lifetime['duration_ms']) is int
            and 0<lifetime['duration_ms']<=9007199254740991,'setup_validity')
    need(type(selected['output_bytes']) is int and 0<=selected['output_bytes']<=9007199254740991,'setup_limits')
    need(type(created_ms) is int and type(certificate_expires_ms) is int
         and 0<created_ms<certificate_expires_ms<=9007199254740991,'setup_validity')
    entries=selected['executables']
    need(isinstance(entries,list) and 1<=len(entries)<=64,'setup_materials')
    names=set()
    for row in entries:
        fields(row,('name','path','role'))
        need(isinstance(row['name'],str) and re.fullmatch('[A-Za-z0-9][A-Za-z0-9._-]{0,63}',row['name'])
             and row['name'] not in names and row['role'] in ['executable','interpreter'],'setup_materials')
        absolute(row['path']);names.add(row['name'])
    need(any(row['name']==selected['shell_name'] and row['role']=='interpreter' for row in entries),'setup_shell')
    host='host-'+identity_seed;workspace='workspace-'+identity_seed
    bound={'capability':'general.execute','scope':{'kind':'workspace','host_ref':host,'workspace_ref':workspace},
        'run_as':'uid-'+str(installation['accounts']['workload']['uid']),
        'profile_digest':profile_row(manifest)['sha256'],'native_privilege':'host_user','trust':'trusted_host',
        'filesystem':[workspace],'network':[],'secrets':[],
        'effects':['observe']+(['workspace_mutate'] if selected['allow_workspace_write'] else []),
        'limits':{'cpu_ms':selected['cpu_ms'],'memory_bytes':selected['memory_bytes'],'pids':selected['pids'],
            'open_files':selected['open_files'],'wall_ms':selected['timeout_ms'],'disk_bytes':selected['disk_bytes'],
            'stdout_bytes':selected['output_bytes'],'stderr_bytes':selected['output_bytes']},
        'lifetime':{'kind':'until_revoked'},'required_evidence':['cleanup','output','process_exit','residue'],
        'interruption':'cancel_on_revoke','acquisition':'denied','publication':None,
        'recovery':{'classification':'one_shot','native_key':None,'query_contract':None,
                    'complete_predicate':None,'absent_predicate':None}}
    value={'schema':'climax.bootstrap-input/1','display_name':selected['display_name'],'primary_connection':None,
        'host':{'ref':host,'generation':'1'},'workspace':{'ref':workspace,'generation':'1'},
        'components':{**{role:{'ref':role+'-'+identity_seed,'generation':'1','store_uuid':role+'-store-'+identity_seed,
                            'store_generation':'1'} for role in ['broker','supervisor']},'pi':None},
        'ceilings':{key:copy.deepcopy(bound) for key in ['ceiling','workspace_ceiling','run_as_ceiling']},
        'material_checkpoint':str(absolute(str(material_checkpoint))),
        'authority_server_name':'climax-'+identity_seed+'.invalid',
        'certificate':{'not_before_ms':created_ms,'expires_ms':certificate_expires_ms},'clock_uncertainty_ms':0}
    if selected['schema']=='climax.setup-choices/3':
        value.update(schema='climax.bootstrap-input/2', idle_transport=selected['idle_transport'])
    return choices(value)


def initial_configuration_request(client, source, principal, name, expected_revision, request_id):
    """Prepare an exact native-derived CAS body before its separately reviewed send.

    Persist this returned request once and replay it verbatim after uncertainty;
    do not derive it again against a new revision during commit/recovery.
    """
    need(isinstance(name,str) and re.fullmatch('[a-z][a-z0-9_-]{0,31}',name)
         and type(expected_revision) is int and expected_revision>=0
         and isinstance(request_id,str) and ATOM.fullmatch(request_id),'setup_configuration_request')
    derived=client.derive_installed_profile(source,principal)
    current=client.inspect()
    need(derived['revision']==expected_revision==current['revision'],'config_conflict')
    need(current['configuration'] is None,'setup_configuration_exists')
    desired={'schema':'climax.configuration/3','connections':{},'profiles':{name:derived['profile']},
             'diagnostics':{'enabled':True,'max_events':100,'retention_ms':60000}}
    return {'command':'manage','request_id':request_id,'expected_revision':expected_revision,
            'mutation':{'operation':'configure','configuration':desired}}


def commit_initial_configuration(client, request):
    """Replay only the exact persisted initial Configure, then verify native truth."""
    fields(request,('command','request_id','expected_revision','mutation'))
    fields(request['mutation'],('operation','configuration'))
    desired=request['mutation']['configuration']
    fields(desired,('schema','connections','profiles','diagnostics'))
    need(request['command']=='manage' and request['mutation']['operation']=='configure'
         and desired['schema']=='climax.configuration/3' and desired['connections']=={}
         and isinstance(desired['profiles'],dict) and len(desired['profiles'])==1,'setup_configuration_request')
    result=client.request(copy.deepcopy(request))
    current=client.inspect();configured=current.get('configuration')
    need(isinstance(configured,dict) and configured['desired']==desired,'setup_configuration_changed')
    return {'result':result,'control_revision':current['revision'],
            'desired_revision':configured['desired_revision'],'desired_sha256':commitment(desired)}


def physical(installation, selected, native):
    need(selected['components']['pi'] is None, 'bootstrap_native_pi_not_selected')
    uid = installation['accounts']['workload']['uid']
    workspace = absolute(installation['layout']['workload_root'])
    m = workspace.lstat()
    need(workspace.resolve(strict=True) == workspace and stat.S_ISDIR(m.st_mode)
         and m.st_uid == uid and m.st_gid == installation['accounts']['workload']['gid']
         and stat.S_IMODE(m.st_mode) == 0o700, 'bootstrap_workspace')
    from ._climax_verity.platform_contract import profile_row, require_profile
    row = profile_row(native.manifest)
    path, digest = native.asset(row['path']); profile = require_profile(path.read_bytes(),native.manifest['platform'])
    identity = {'host_ref': selected['host']['ref'], 'host_generation': selected['host']['generation'],
        'workspace': dict(selected['workspace'], root_identity=sha(f'{m.st_dev}:{m.st_ino}'.encode())),
        'run_as': {'ref': f'uid-{uid}', 'generation': '1'},
        'profile': {'ref': profile['ref'], 'generation': '1', 'policy_digest': digest},
        'broker': {k: selected['components']['broker'][k] for k in ('ref', 'generation')}}
    components = {'pi': None}
    for name, image in [('broker', 'bin/climax-broker-service'), ('supervisor', 'bin/climax-supervisor-service')]:
        _, image_digest = native.asset(image)
        components[name] = dict(selected['components'][name], build_digest=image_digest, protocol='climax.local/1')
    components['helper'] = None
    profiles = [dict(identity=identity, **selected['ceilings'])]
    native.call('check-maximum', {'profiles': profiles}, custody=False)
    return identity, components, profiles


def selected_primary(accounts, connection):
    """An explicit null starts management/local-native service without a slot."""
    if connection is None: return None
    primary = accounts['connections'].get(connection)
    need(primary is not None and primary['role'] in accounts['accounts'], 'bootstrap_primary')
    backend = accounts['accounts'][primary['role']]
    need(primary['provider'] in ('openai_tunnel','cloudflare_tunnel','tailscale') and backend['uid'] > 0
         and backend['uid'] != os.geteuid() and backend['gid'] > 0, 'bootstrap_primary')
    return {'connection': connection, 'provider': primary['provider'], 'backend': copy.deepcopy(backend)}


def plan(install_plan, accounts_path, source, output, *, runtime_host=None):
    receipt, accounts = installed(install_plan, accounts_path); installation = bootstrap_installation(receipt)
    selected = choices(read(source, canonical_required=False)); native = Native(installation)
    primary = selected_primary(accounts, selected['primary_connection'])
    identity, components, profiles = physical(installation, selected, native)
    from ._climax_verity import provision
    material = provision.inspect(Path(selected['material_checkpoint']))
    need(material['active'] and material['separated'] and material['pending'] is None, 'bootstrap_active_material_required')
    parent = absolute(installation['layout']['authority_parent'])
    value = {'schema': 'climax.bootstrap-plan/1', 'installed_plan_sha256': receipt['plan_sha256'],
        'installation': installation, 'choices': selected, 'identity': identity, 'components': components, 'profiles': profiles,
        'material': {'head': material['head'], 'authority_sha256': commitment(material['authority'])},
        'primary': primary,
        'host_channel': str(parent/'host-channel.json'), 'operator_socket': str(parent/'operator.sock'),
        'consent': 'Explicit owner creation and reviewed host enrollment; no execution entitlement or provider admission is granted.'}
    if 'runtime_host_contract' in native.manifest:
        need(runtime_host is not None,'bootstrap_runtime_host_required')
        def runtime_asset(relative):
            path, expected = native.asset(relative)
            raw = path.read_bytes()
            need(sha(raw) == expected, 'bootstrap_release')
            return path, raw
        # The runtime validator and its fixed dependencies are manifested release
        # assets, not private wheel modules. Reuse the material producer's verified
        # byte loader; no ambient import, probe or receipt remeasurement is allowed.
        with provision._runtime_host_api(native.release, runtime_asset) as api:
            api.validate(native.release,native.manifest,runtime_host,features=['core'])
        value['runtime_host']=runtime_host
    else:need(runtime_host is None,'bootstrap_runtime_host_unexpected')
    with exclusive(parent): publish(output, value)
    return {'plan': str(output), 'plan_sha256': commitment(value), 'services_activated': False}


def load_plan(path, expected):
    value = read(path)
    need(value.get('schema') == 'climax.bootstrap-plan/1' and DIGEST.fullmatch(expected or '')
         and commitment(value) == expected, 'bootstrap_approval_required')
    receipt, accounts = installed(Path('/etc/climax/install-plan.json'), Path('/etc/climax/accounts.json'))
    need(receipt['plan_sha256'] == value['installed_plan_sha256'] and bootstrap_installation(receipt) == value['installation'], 'bootstrap_installed_binding')
    selected = choices(value['choices']); native = Native(value['installation'])
    identity, components, profiles = physical(value['installation'], selected, native)
    need((identity, components, profiles) == (value['identity'], value['components'], value['profiles']), 'bootstrap_physical_changed')
    need(value['primary'] == selected_primary(accounts, selected['primary_connection']), 'bootstrap_primary_changed')
    return value, native


def initialize_owner(path, expected):
    plan, native = load_plan(path, expected)
    with exclusive(native.root.parent):
        receipt = native.call('prepare-init', {'plan_sha256': expected, 'display_name': plan['choices']['display_name']})
        need(receipt['plan_sha256'] == expected and receipt['root'] == str(native.root), 'bootstrap_custody_binding')
        result = native.call('init-prepared', {'custody_sha256': receipt['custody_sha256'],
            'clock_uncertainty_ms': plan['choices']['clock_uncertainty_ms']})
        need(result['authority'] == receipt['authority'] and len(result['owner']['object_ids']) == 1, 'bootstrap_owner')
        # The native result is public; recovery/setup/signing secrets remain in custody.
        owner_path = native.root.parent/'bootstrap-owner.json'
        if owner_path.exists():
            saved = read(owner_path)
            need(all(saved.get(k) == result.get(k) for k in ['schema','root','authority','public_key','plan_sha256','intent','custody_sha256','owner']), 'bootstrap_owner_changed')
            publish(owner_path, saved)
        else: publish(owner_path, result)
        return {'authority': result['authority'], 'principal': result['owner']['object_ids'][0],
                'owner_receipt': str(native.root.parent/'bootstrap-owner.json'), 'services_activated': False}


def inspect(native, plan, view):
    return native.control(plan, {'command': 'inspect', 'view': view, 'principal': None, 'after': None})


def owner(native, plan):
    receipt = read(native.root.parent/'bootstrap-owner.json')
    need(receipt['plan_sha256'] == commitment(plan), 'bootstrap_owner')
    status = native.control(plan, {'command': 'status'}); installation = status['installation']
    need(installation['authority_id'] == receipt['authority'] and installation['signing_key'] == receipt['public_key']
         and installation['initialized'] and not installation['maintenance'] and not installation['issuer_fenced'], 'bootstrap_owner')
    principal = receipt['owner']['object_ids'][0]
    page = inspect(native, plan, 'principals')
    need(page['revision'] == status['revision'] and page['next'] is None, 'bootstrap_authority_changed')
    rows = [r for r in page['items'] if r['id'] == principal]
    need(len(rows) == 1 and rows[0]['value']['principal']['status'] == 'active'
         and rows[0]['value']['membership']['status'] == 'eligible', 'bootstrap_owner')
    return receipt, status, rows[0]['value']


def material_enrollment(native, plan, status, member):
    from ._climax_verity import provision
    material = provision.inspect(Path(plan['choices']['material_checkpoint']))
    need(material['active'] and material['separated'] and material['pending'] is None, 'bootstrap_active_material_required')
    need(plan['material'] == {'head': material['head'], 'authority_sha256': commitment(material['authority'])}, 'bootstrap_material_changed')
    authority = material['authority']; identity = copy.deepcopy(plan['identity'])
    identity.update(principal=member['principal']['subject'], principal_generation=member['principal']['generation'],
        membership_revision=member['membership']['revision'], authority_generation=str(status['installation']['authority_generation']),
        policy_epoch=str(status['revision']))
    executables = [dict(path=str(Path(authority['root'])/'generations'/authority['generation']['generation_id']/name),
                        sha256=obj['source_sha256'], material=provision.store.material(authority, name))
                   for name, obj in authority['generation']['objects'].items()]
    installation = plan['installation']
    enrollment = {'schema': 'climax.packaged-native-host/1', 'hostname': installation['hostname'], 'identity': identity,
        'components': plan['components'], 'workspace': str(Path(installation['layout']['host_root'])/'workspace'),
        'executables': executables, 'execution_store': authority}
    workload = provision.workload_plan(enrollment, native.release, installation['release_sha256'],
        installation['accounts']['workload']['name'], Path(installation['layout']['workload_root']),
        [native.root.parent], installed=True,**({'runtime_host':plan['runtime_host']} if 'runtime_host' in plan else {}))
    fresh = workload['plan']['fresh_enrollment']
    need({k: fresh['identity'][k] for k in PHYSICAL} == plan['identity'], 'bootstrap_physical_changed')
    return fresh, workload


def make_host_custody(plan, receipt, principal):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    dns_name = plan['choices']['authority_server_name']; validity = plan['choices']['certificate']
    before = dt.datetime.fromtimestamp(validity['not_before_ms']/1000, dt.timezone.utc)
    after = dt.datetime.fromtimestamp(validity['expires_ms']/1000, dt.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Climax ' + receipt['authority'])])
    def certificate(key, name, *, ca=False, server=False):
        builder = (x509.CertificateBuilder().subject_name(name).issuer_name(ca_name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(before).not_valid_after(after)
            .add_extension(x509.BasicConstraints(ca=ca, path_length=0 if ca else None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=ca, crl_sign=ca,
                encipher_only=None, decipher_only=None), critical=True))
        if not ca:
            builder = builder.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            if server: builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(dns_name)]), critical=False)
        return builder.sign(ca_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)
    server = ec.generate_private_key(ec.SECP256R1()); host = ec.generate_private_key(ec.SECP256R1())
    evidence = ed25519.Ed25519PrivateKey.generate()
    private = lambda key: key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).hex()
    certificates = {'ca.der': certificate(ca_key, ca_name, ca=True).hex(),
        'server.der': certificate(server, x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, dns_name)]), server=True).hex(),
        'host.der': certificate(host, x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, plan['identity']['host_ref'])])).hex(),
        'server.pk8': private(server), 'host.pk8': private(host), 'host-evidence.pk8': private(evidence)}
    # No CA signing key is retained: renewing local channel credentials is a new reviewed ceremony.
    return {'schema': 'climax.host-prepared-custody/1', 'plan_sha256': commitment(plan),
        'authority': receipt['authority'], 'authority_public_key': receipt['public_key'], 'principal': principal,
        'target': target(plan), 'evidence_key': list(evidence.public_key().public_bytes_raw()), 'certificates': certificates,
        'broker_recovery':secrets.token_hex(32)}


def target(plan):
    i = plan['identity']
    return {'host_ref': i['host_ref'], 'host_generation': i['host_generation'],
        'broker_ref': i['broker']['ref'], 'broker_generation': i['broker']['generation']}


def validate_host_custody(plan, custody):
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519
    from cryptography.x509.oid import ExtendedKeyUsageOID
    fields(custody, ('schema','plan_sha256','authority','authority_public_key','principal','target','evidence_key','certificates','broker_recovery'))
    need(isinstance(custody['broker_recovery'],str) and DIGEST.fullmatch(custody['broker_recovery']),'bootstrap_host_custody')
    fields(custody['certificates'], ('ca.der','server.der','host.der','server.pk8','host.pk8','host-evidence.pk8'))
    need(custody['schema'] == 'climax.host-prepared-custody/1' and custody['plan_sha256'] == commitment(plan)
         and custody['target'] == target(plan), 'bootstrap_host_custody')
    certificates = custody['certificates']
    ca = x509.load_der_x509_certificate(bytes.fromhex(certificates['ca.der']))
    need(ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca, 'bootstrap_host_custody')
    try:
        ca.public_key().verify(ca.signature, ca.tbs_certificate_bytes, ec.ECDSA(ca.signature_hash_algorithm))
        for role, usage in [('server', ExtendedKeyUsageOID.SERVER_AUTH), ('host', ExtendedKeyUsageOID.CLIENT_AUTH)]:
            certificate = x509.load_der_x509_certificate(bytes.fromhex(certificates[role+'.der']))
            ca.public_key().verify(certificate.signature, certificate.tbs_certificate_bytes, ec.ECDSA(certificate.signature_hash_algorithm))
            key = serialization.load_der_private_key(bytes.fromhex(certificates[role+'.pk8']), None)
            encode = lambda value: value.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            need(encode(key.public_key()) == encode(certificate.public_key())
                 and certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value == x509.ExtendedKeyUsage([usage])
                 and not certificate.extensions.get_extension_for_class(x509.BasicConstraints).value.ca, 'bootstrap_host_custody')
            if role == 'server':
                need(certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
                     == [plan['choices']['authority_server_name']], 'bootstrap_host_custody')
        key = serialization.load_der_private_key(bytes.fromhex(certificates['host-evidence.pk8']), None)
        need(isinstance(key, ed25519.Ed25519PrivateKey) and list(key.public_key().public_bytes_raw()) == custody['evidence_key'], 'bootstrap_host_custody')
    except ConfigurationError: raise
    except Exception as error: raise ConfigurationError('bootstrap_host_custody') from error


def publish_known(path, wanted, *, duplicate_pending=False):
    """Complete only a custody-known exact payload; retain conflicting bytes."""
    protected(path.parent, directory=True)
    pending = path.with_name(path.name+'.pending')
    if path.exists() or path.is_symlink():
        need(read_bytes(path) == wanted, 'bootstrap_publication_conflict')
        durable_file(path, wanted)
        if pending.exists() or pending.is_symlink():
            need(duplicate_pending and read_bytes(pending) == wanted, 'bootstrap_publication_conflict')
            pending.unlink(); sync(path.parent)
        return
    if pending.exists() or pending.is_symlink():
        before = pending.lstat()
        prior = read_bytes(pending)
        need(wanted.startswith(prior), 'bootstrap_publication_conflict')
        fd = os.open(pending, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK)
        held = os.fstat(fd)
        if (before.st_dev,before.st_ino,before.st_nlink,len(prior)) != (held.st_dev,held.st_ino,1,held.st_size):
            os.close(fd); raise ConfigurationError('bootstrap_changed')
    else:
        prior = b''
        fd = os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        remaining = memoryview(wanted)[len(prior):]
        while remaining:
            written = os.write(fd, remaining)
            need(written > 0, 'bootstrap_write_failed')
            remaining = remaining[written:]
        os.fsync(fd)
    finally: os.close(fd)
    need(read_bytes(pending) == wanted and not path.exists() and not path.is_symlink(), 'bootstrap_publication_conflict')
    durable_file(pending, wanted)
    os.rename(pending,path); sync(path.parent)


def publish_blob(path, wanted):
    """Publish an exact binary payload already held in verified custody."""
    publish_known(absolute(str(path)), wanted)


def materialize_custody(native, plan, custody):
    validate_host_custody(plan, custody)
    for name, encoded in custody['certificates'].items():
        publish_blob(native.root.parent/name, bytes.fromhex(encoded))
    base = native.root.parent
    host_config = {'socket': str(base/'host.sock'), 'host': plan['identity']['host_ref'],
        'channel_fingerprint': sha(bytes.fromhex(custody['certificates']['host.der'])),
        'certificate_chain': [str(base/'server.der')], 'private_key': str(base/'server.pk8'), 'roots': [str(base/'ca.der')]}
    publish(base/'host-channel.json', host_config)
    return host_config


def prepare_host(path, expected, output, review_attempt, challenge_expires_ms):
    need(isinstance(review_attempt, str) and re.fullmatch('[0-9a-f]{32}', review_attempt), 'bootstrap_review_attempt_required')
    plan, native = load_plan(path, expected)
    now = int(time.time()*1000)
    need(type(challenge_expires_ms) is int and now + plan['choices']['clock_uncertainty_ms'] < challenge_expires_ms,
         'bootstrap_consent_expired_prepare_again')
    need(challenge_expires_ms - now <= 300000, 'bootstrap_challenge_expiry_exceeds_native_limit')
    with exclusive(native.root.parent):
        receipt, status, member = owner(native, plan)
        hosts = inspect(native, plan, 'hosts')
        need(hosts['revision'] == status['revision'] and hosts['next'] is None, 'bootstrap_authority_changed')
        need(not any(row['id'] == target(plan)['host_ref'] for row in hosts['items']), 'bootstrap_host_already_registered')
        enrollment, workload = material_enrollment(native, plan, status, member)
        custody_path = native.root.parent/'host-custody.json'
        pending = custody_path.with_name(custody_path.name + '.pending')
        if custody_path.exists(): custody = read(custody_path)
        elif pending.exists():
            try: custody = read(pending)
            except (ConfigurationError, ValueError, OSError) as error:
                raise ConfigurationError('bootstrap_initial_custody_unavailable') from error
        else: custody = make_host_custody(plan, receipt, receipt['owner']['object_ids'][0])
        need(custody['authority'] == receipt['authority'] and custody['authority_public_key'] == receipt['public_key']
             and custody['principal'] == receipt['owner']['object_ids'][0], 'bootstrap_host_custody')
        publish(custody_path, custody); channel = materialize_custody(native, plan, custody)
        need(native.control(plan, {'command': 'status'}) == status, 'bootstrap_authority_changed')
        review = {'schema': 'climax.host-bootstrap-review/1', 'plan_sha256': expected, 'authority': receipt['authority'],
            'review_attempt': review_attempt, 'challenge_expires_ms': challenge_expires_ms,
            'principal': custody['principal'], 'revision': status['revision'], 'target': target(plan),
            'profiles': plan['profiles'], 'enrollment': enrollment, 'workload': workload,
            'host_custody_sha256': commitment(custody), 'channel_fingerprint': channel['channel_fingerprint'],
            'authority_channel_fingerprint': sha(bytes.fromhex(custody['certificates']['server.der'])),
            'consent': 'Approve this exact host, measured workspace and independent native ceilings; sign the current native host enrollment challenge.'}
        publish(output, review)
        return {'review': str(output), 'review_sha256': commitment(review), 'host_channel': plan['host_channel'],
                'review_attempt': review_attempt, 'challenge_expires_ms': challenge_expires_ms,
                'next': 'accept-host requires this review SHA256 and the exact host reference', 'services_activated': False}


def manage_request(request_id, revision, operation, **values):
    return {'command': 'manage', 'request_id': request_id, 'expected_revision': revision,
            'mutation': dict(operation=operation, **values)}


def expired_host_review(path, expected, review_path, approved_review, *, registration_status=None):
    """Read-only renewal proof for an expired, unregistered host attempt.

    An observed registration receipt always keeps the original replay route.
    Missing/unknown evidence never permits replacing an uncertain operation.
    """
    plan,native=load_plan(path,expected)
    with exclusive(native.root.parent):
        review=read(review_path)
        need(review.get('schema')=='climax.host-bootstrap-review/1' and commitment(review)==approved_review
             and review['plan_sha256']==expected and review['target']==target(plan),'bootstrap_consent_required')
        receipt,status,_=owner(native,plan)
        if int(time.time()*1000)<=review['challenge_expires_ms']+plan['choices']['clock_uncertainty_ms']:
            return {'renewable':False,'reason':'review_current'}
        query={'command':'host_registration_status','attempt':review['review_attempt'],'review_sha256':approved_review}
        observed=(registration_status or native.control)(plan,query)
        need(isinstance(observed,dict) and set(observed)=={'revision','registered'}
             and type(observed['registered']) is bool and observed['revision']==status['revision'],
             'bootstrap_authority_changed')
        if observed['registered']:
            return {'renewable':False,'reason':'registration_receipt_observed'}
        hosts=inspect(native,plan,'hosts')
        need(hosts['revision']==status['revision'] and hosts['next'] is None,'bootstrap_authority_changed')
        need(not any(row['id']==target(plan)['host_ref'] for row in hosts['items']),'bootstrap_host_already_registered')
        need(native.control(plan,{'command':'status'})==status,'bootstrap_authority_changed')
        return {'renewable':True,'reason':'expired_without_registration','control_revision':status['revision']}


def accept_host(path, expected, review_path, approved_review, confirmed_host, output, challenge_expires_ms):
    need(type(challenge_expires_ms) is int and 0 < challenge_expires_ms <= 9007199254740991,
         'bootstrap_challenge_expiry_required')
    plan, native = load_plan(path, expected)
    with exclusive(native.root.parent):
        review = read(review_path)
        need(review.get('schema') == 'climax.host-bootstrap-review/1' and commitment(review) == approved_review
             and review['plan_sha256'] == expected and review['target'] == target(plan)
             and confirmed_host == target(plan)['host_ref'], 'bootstrap_consent_required')
        need(isinstance(review.get('review_attempt'), str) and re.fullmatch('[0-9a-f]{32}', review['review_attempt'])
             and review.get('challenge_expires_ms') == challenge_expires_ms, 'bootstrap_fresh_review_required')
        publish(review_path, review)
        receipt, status, member = owner(native, plan)
        custody = read(native.root.parent/'host-custody.json')
        validate_host_custody(plan, custody)
        need(commitment(custody) == review['host_custody_sha256'] and custody['principal'] == review['principal'], 'bootstrap_host_custody')
        publish(native.root.parent/'host-custody.json', custody)
        fresh, workload = material_enrollment(native, plan, status, member)
        # Only current policy epoch is expected to advance during exact native
        # challenge/register replay. All measured execution inputs stay exact.
        fresh['identity']['policy_epoch'] = review['enrollment']['identity']['policy_epoch']
        workload['plan']['fresh_enrollment']['identity']['policy_epoch'] = fresh['identity']['policy_epoch']
        workload['plan_sha256'] = commitment(workload['plan'])
        need(fresh == review['enrollment'] and workload == review['workload'] and review['profiles'] == plan['profiles'], 'bootstrap_physical_changed')
        prefix = receipt['intent'] + '-h-' + str(review['revision']) + '-' + approved_review
        begin_path = native.root.parent/(prefix + '-b.json')
        begin = manage_request(prefix + '-b', review['revision'], 'begin_host_enrollment',
            target=target(plan), evidence_key=custody['evidence_key'], expires_ms=challenge_expires_ms)
        if begin_path.exists():
            need(read(begin_path) == begin, 'bootstrap_request_conflict')
        else:
            need(status['revision'] == review['revision'], 'bootstrap_authority_changed')
            now = int(time.time()*1000)
            need(challenge_expires_ms > now + plan['choices']['clock_uncertainty_ms'], 'bootstrap_consent_expired_prepare_again')
            need(challenge_expires_ms - now <= 300000, 'bootstrap_challenge_expiry_exceeds_native_limit')
        publish(begin_path, begin)
        started = native.control(plan, begin)  # Native exact request replay; no replacement on uncertain response.
        registration_path = native.root.parent/(prefix + '-r.json')
        if registration_path.exists():
            request = read(registration_path)
        else:
            need(native.control(plan, {'command': 'status'})['revision'] == review['revision'] + 1, 'bootstrap_authority_changed')
            need(begin['mutation']['expires_ms'] > int(time.time()*1000)+plan['choices']['clock_uncertainty_ms'], 'bootstrap_consent_expired_prepare_again')
            policy = inspect(native, plan, 'enrollment')
            need(int(policy['control_revision']) == review['revision']+1 and policy['authority_id'] == receipt['authority'], 'bootstrap_authority_changed')
            enrollment = {'schema': 'climax.host-enrollment/3', 'policy': policy, 'target': target(plan),
                'local_ceiling_digest': commitment(plan['profiles']), 'legacy_bootstrap': None,
                'mode': 'online', 'supported_contracts': ['climax.control-policy-update/1']}
            body = {'enrollment': enrollment, 'channel_fingerprint': review['channel_fingerprint'],
                'supported_modes': ['online'], 'challenge': started['object_ids'][0], 'expires_ms': begin['mutation']['expires_ms']}
            from cryptography.hazmat.primitives.serialization import load_der_private_key
            key = load_der_private_key(bytes.fromhex(custody['certificates']['host-evidence.pk8']), password=None)
            payload = canonical(body)
            registration = dict(body, evidence_key=custody['evidence_key'], consent={
                'payload': payload.hex(), 'signature': key.sign(b'climax.control-host-consent/1\x00'+payload).hex()})
            request = manage_request(prefix + '-r', review['revision']+1, 'register_host', registration=registration)
        publish(registration_path, request)
        registered = native.control(plan, request)
        channel = materialize_custody(native, plan, custody); base = native.root.parent
        online = {'channel': {'socket': channel['socket'], 'certificate_chain': [str(base/'host.der')],
            'private_key': str(base/'host.pk8'), 'roots': [str(base/'ca.der')], 'fingerprint': review['authority_channel_fingerprint']},
            'signing_key': str(base/'host-evidence.pk8'), 'clock_uncertainty_ms': plan['choices']['clock_uncertainty_ms'],
            'authority_server_name': plan['choices']['authority_server_name']}
        if plan['choices'].get('idle_transport') == 'v2':
            online['idle_protocol'] = 'climax.online-idle/2'
        candidate = {'schema': 'climax.native-cutover-input/1', 'profiles': plan['profiles'], 'links': [], 'online': online,
            'trust': {'authority_id': receipt['authority'], 'authority_generation': str(status['installation']['authority_generation']),
                'key_ref': sha(bytes(receipt['public_key'])), 'public_key_hex': bytes(receipt['public_key']).hex(),
                'channel_fingerprint': review['authority_channel_fingerprint'], 'target': target(plan),
                'enrollment_ceiling_digest': commitment(plan['profiles'])}}
        host = Path(plan['installation']['layout']['host_root'])
        enrollment_path = host/'config/enrollment.json'; candidate_path = host/'config/native-candidate.json'
        publish(enrollment_path, review['enrollment']); publish(candidate_path, candidate)
        result = {'schema': 'climax.native-bootstrap-result/1', 'plan_sha256': expected, 'review_sha256': approved_review,
            'authority': receipt['authority'], 'authority_root': str(native.root), 'principal': review['principal'],
            'target': target(plan), 'registration': registered, 'primary': plan['primary'],
            'host_channel': plan['host_channel'], 'operator_socket': plan['operator_socket'],
            'enrollment': str(enrollment_path), 'enrollment_sha256': commitment(review['enrollment']),
            'candidate': str(candidate_path), 'candidate_sha256': commitment(candidate),
            'workload_plan': review['workload'], 'services_activated': False, 'native_initialization_required': True}
        publish(output, result)
        return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    p = sub.add_parser('plan', help='Measure installed identities and review explicit ceiling choices; no identity creation.')
    p.add_argument('--install-plan', type=Path, default=Path('/etc/climax/install-plan.json'))
    p.add_argument('--accounts', type=Path, default=Path('/etc/climax/accounts.json'))
    p.add_argument('--input', type=Path, required=True); p.add_argument('--output', type=Path, required=True)
    for name in ['initialize-owner', 'prepare-host', 'accept-host']:
        p = sub.add_parser(name); p.add_argument('--plan', type=Path, required=True)
        p.add_argument('--approve-plan-sha256', required=True)
        if name != 'initialize-owner': p.add_argument('--output', type=Path, required=True)
        if name == 'prepare-host':
            p.add_argument('--review-attempt', required=True, help='Installer-recorded public attempt ID (32 lowercase hex).')
        if name in ('prepare-host','accept-host'):
            p.add_argument('--challenge-expires-ms', type=int, required=True,
                help='Installer-recorded native challenge deadline (maximum five minutes); reuse exactly on retry.')
        if name == 'accept-host':
            p.add_argument('--review', type=Path, required=True); p.add_argument('--approve-review-sha256', required=True)
            p.add_argument('--confirm-host', required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == 'plan': result = plan(args.install_plan, args.accounts, args.input, args.output)
        elif args.command == 'initialize-owner': result = initialize_owner(args.plan, args.approve_plan_sha256)
        elif args.command == 'prepare-host': result = prepare_host(args.plan, args.approve_plan_sha256, args.output, args.review_attempt, args.challenge_expires_ms)
        else: result = accept_host(args.plan, args.approve_plan_sha256, args.review, args.approve_review_sha256, args.confirm_host, args.output, args.challenge_expires_ms)
        print(json.dumps(result, sort_keys=True))
    except (ConfigurationError, ValueError, KeyError, TypeError, OSError) as error:
        code = getattr(error, 'code', 'bootstrap_input_or_custody')
        if not re.fullmatch('[a-z_]{1,80}', code): code = 'bootstrap_input_or_custody'
        guidance = 'Retain custody and the original request files. Retry only the same reviewed plan and attempt; an uncertain native result is reconciled by its exact native request ID.'
        if code == 'bootstrap_consent_expired_prepare_again':
            guidance = 'Run prepare-host as a new explicit review attempt, review the new consent and approve its new SHA256. Retain the expired attempt and request files; do not edit or delete them.'
        if code in ('bootstrap_initial_custody_unavailable','prepared_initial_custody_unavailable'):
            guidance = 'Stop this attempt and retain its incomplete first-custody file. Its unknown random keys cannot be reconstructed safely. A separately authorized fresh installation/custody destination is required; no cleanup or replacement is automatic.'
        print(json.dumps({'error': code, 'guidance': guidance}), file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__': raise SystemExit(main())
