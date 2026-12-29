"""Compose an existing registered co-located host's cutover input.

This is preparation only. Released Authority management authenticates the local
operator; released native cutover still verifies host consent and signed policy.
No registration, proof, principal, or authority record is synthesized here.
"""
import hashlib
import ipaddress
import subprocess


def authority_server_name(h, value):
    """Validate one canonical deployment-owned DNS identity, never a URL."""
    h.require(isinstance(value, str) and 0 < len(value) <= 253 and value.isascii()
              and value == value.lower(), 'authority_server_name')
    try:
        ipaddress.ip_address(value)
    except ValueError:
        pass
    else:
        h.require(False, 'authority_server_name')
    labels = value.split('.')
    h.require(all(0 < len(label) <= 63 for label in labels), 'authority_server_name')
    for label in labels:
        h.require(label[0].isalnum() and label[-1].isalnum()
                  and all(c.isdigit() or 'a' <= c <= 'z' or c == '-' for c in label),
                  'authority_server_name')
    return value


def certificate_name(h, certificate, server_name, node=None, expected_hostname=None):
    server_name = authority_server_name(h, server_name)
    from pathlib import Path
    # The already manifested Node binary supplies the X509 parser. Explicitly
    # disable subject/CN fallback and all wildcard expansion; no SAN text parsing.
    code="""const {hostname}=require('node:os');if(hostname()!==process.argv[3])process.exit(1);
const {X509Certificate}=require('node:crypto');const {readFileSync}=require('node:fs');
const match=new X509Certificate(readFileSync(process.argv[1])).checkHost(process.argv[2],
 {subject:'never',wildcards:false,partialWildcards:false,multiLabelWildcards:false,singleLabelSubdomains:false});
if(typeof match!=='string'||match.toLowerCase()!==process.argv[2])process.exit(1);"""
    try:
        subprocess.run([str(node or Path(__file__).resolve().parent/'bin/node'), '-e', code, str(certificate), server_name,
                        expected_hostname or h.socket.gethostname()], stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                       env={'PATH':'/usr/bin:/bin','LANG':'C'},timeout=10,check=True)
    except subprocess.CalledProcessError:
        h.require(False, 'authority_certificate_name')
    return server_name


FRESH_NATIVE = ('climax.packaged-native-host/1', 'climax.packaged-native-host/2')
PHYSICAL = ('host_ref', 'host_generation', 'workspace', 'run_as', 'profile', 'broker')


def installed_profiles(h, enrollment, *, native_profiles=None):
    schema = enrollment.get('schema')
    if schema in FRESH_NATIVE:
        # Fresh enrollment has no ceilings. Only the selected native owner's
        # validated maximum supplies them; never reinterpret it as legacy data,
        # substitute narrower active profiles, deduplicate or reorder its bytes.
        h.require(isinstance(native_profiles, list) and 0 < len(native_profiles) <= 64,
                  'native_profiles_required')
        for profile in native_profiles:
            h.require(isinstance(profile, dict) and set(profile) ==
                      {'identity', 'ceiling', 'workspace_ceiling', 'run_as_ceiling'},
                      'native_profiles_required')
            identity = profile['identity']
            h.require(isinstance(identity, dict) and set(identity) == set(PHYSICAL)
                      and all(identity[k] == enrollment['identity'][k] for k in PHYSICAL),
                      'physical_identity_changed')
        return native_profiles
    h.require(schema in ['climax.host-enrollment/1', 'climax.host-enrollment/2'], 'historical_enrollment_required')
    rows = [dict(identity=enrollment['identity'], authority=enrollment['authority'])] if schema.endswith('/1') else enrollment['native_authorities']
    h.require(isinstance(rows, list) and 0 < len(rows) <= 64, 'native_profiles_required')
    result = []
    dimensions = PHYSICAL
    for row in rows:
        identity = {k: row['identity'][k] for k in dimensions}
        h.require(all(identity[k] == enrollment['identity'][k] for k in dimensions), 'physical_identity_changed')
        authority = row['authority']
        profile = dict(identity=identity, ceiling=authority['local_ceiling'],
                       workspace_ceiling=authority['workspace_ceiling'], run_as_ceiling=authority['run_as_ceiling'])
        same = [p for p in result if p['identity'] == identity]
        h.require(not same or same[0] == profile, 'ambiguous_native_ceiling')
        if not same: result.append(profile)
    return result


def compose(h, enrollment, installation, host_record, config, node=None, *, native_profiles=None, native_trust=None):
    """Pure exact-state composition, separately qualified from CLI transport."""
    profiles = installed_profiles(h, enrollment, native_profiles=native_profiles)
    target = dict(host_ref=enrollment['identity']['host_ref'], host_generation=enrollment['identity']['host_generation'],
                  broker_ref=enrollment['identity']['broker']['ref'], broker_generation=enrollment['identity']['broker']['generation'])
    authority = dict(id=installation['authority_id'], generation=str(installation['authority_generation']))
    h.require(authority == config['authority'] and installation['initialized'] and not installation['maintenance']
              and not installation['issuer_fenced'], 'authority_binding')
    registration = host_record['registration']; registered = registration['enrollment']
    h.require(not host_record['revoked'] and registered['target'] == target and registered['mode'] == 'online'
              and 'online' in registration['supported_modes'], 'registered_host_required')
    digest = lambda v: hashlib.sha256(h.canonical(v)).hexdigest()
    commitment = registered['local_ceiling_digest']
    if enrollment['schema'] in FRESH_NATIVE:
        # The original enrollment commitment stays in trust even after an
        # authorized local Maximum change. Native validation authenticates that
        # trust against the signed selected policy; current maximum is separate.
        h.require(registered['legacy_bootstrap'] is None and isinstance(native_trust, dict)
                  and commitment == native_trust.get('enrollment_ceiling_digest'),
                  'registered_enrollment_changed')
    else:
        # Legacy v1 may commit the local ceiling alone. Its separate exact raw
        # enrollment commitment still binds every ceiling and physical dimension.
        h.require(registered['legacy_bootstrap'] == dict(schema=enrollment['schema'], raw_digest=digest(enrollment)), 'registered_enrollment_changed')
        legacy = (enrollment['schema'] == 'climax.host-enrollment/1' and len(profiles) == 1
                  and commitment == digest(enrollment['authority']['local_ceiling']))
        h.require(commitment == digest(profiles) or legacy, 'registered_enrollment_changed')
    policy = registered['policy']
    h.require(policy['authority_id'] == authority['id'] and str(policy['authority_generation']) == authority['generation'], 'registered_authority_changed')
    public = bytes(installation['signing_key']);h.require(len(public) == 32, 'authority_signing_key')
    online = config['online']
    fields = {'channel', 'signing_key', 'clock_uncertainty_ms'}
    if 'idle_protocol' in online:
        h.require(online['idle_protocol'] == 'climax.online-idle/2', 'unsupported_idle_protocol')
        fields.add('idle_protocol')
    if 'continuity_protocol' in online:
        h.require(online['continuity_protocol'] == 'climax.online-continuity/3', 'unsupported_continuity_protocol')
        fields.add('continuity_protocol')
    if 'required_continuity_version' in online:
        h.require(type(online['required_continuity_version']) is int and online['required_continuity_version'] == 3
                  and online.get('continuity_protocol') == 'climax.online-continuity/3', 'unsupported_continuity_requirement')
        fields.add('required_continuity_version')
    h.require(set(online) == fields, 'online_configuration')
    channel = online['channel']
    h.require(set(channel) == {'socket', 'certificate_chain', 'private_key', 'roots', 'fingerprint'}, 'online_channel')
    from pathlib import Path
    h.require(isinstance(channel['certificate_chain'], list) and len(channel['certificate_chain']) > 0, 'host_certificate_required')
    certificate = Path(channel['certificate_chain'][0]);h.path_check(certificate)
    h.require(certificate.stat().st_size <= 65536, 'certificate_limit')
    h.require(h.sha(certificate) == registration['channel_fingerprint'], 'registered_certificate_changed')
    h.require(isinstance(channel['fingerprint'], str) and len(channel['fingerprint']) == 64
              and all(c in '0123456789abcdef' for c in channel['fingerprint']), 'authority_channel_fingerprint')
    authority_certificate = Path(config['authority_certificate']);h.path_check(authority_certificate)
    h.require(authority_certificate.stat().st_size <= 65536, 'certificate_limit')
    h.require(h.sha(authority_certificate) == channel['fingerprint'], 'authority_certificate_changed')
    # The deployment owns the Authority DNS identity. It is syntax-checked and
    # must match the exact certificate SAN; CN fallback and wildcard expansion
    # remain disabled. Full mTLS/root verification remains in preview/runtime.
    server_name = certificate_name(h, authority_certificate, config['authority_server_name'],
                                   node, enrollment.get('hostname'))
    runtime_online = dict(online)
    runtime_online['authority_server_name'] = server_name
    h.require(isinstance(config['legacy_links'], list), 'legacy_links_required')
    trust = dict(authority_id=authority['id'], authority_generation=authority['generation'],
                 key_ref=hashlib.sha256(public).hexdigest(), public_key_hex=public.hex(),
                 channel_fingerprint=channel['fingerprint'], target=target, enrollment_ceiling_digest=commitment)
    if enrollment['schema'] in FRESH_NATIVE:
        h.require(native_trust == trust, 'native_relationship_changed')
        trust = native_trust  # Preserve the selected owner's exact trust object.
    return dict(schema='climax.native-cutover-input/1', profiles=profiles, trust=trust,
                links=config['legacy_links'], online=runtime_online)



def _candidate(h, args):
    root = args.root
    h.path_check(root, True)
    h.require(not (root/'state/native-cutover.json').exists(), 'cutover_recovery_required')
    record = h.load(root/'installation.json')
    h.require(record['hostname'] == args.hostname and record['release'] == args.manifest_sha,
              'installation_binding')
    release = h.release_path(root, args.manifest_sha, record)
    manifest = h.verified(release, args.manifest_sha,
                          purpose=record.get('purpose', 'production'),
                          qualification=h.installed_qualification(root, record))
    # A floor-backed activation pins the installation purpose independently
    # of any optional qualification receipt. Recheck it at the migration CAS
    # too. Earlier installations without an activation keep their own reader.
    floor = root/'lifecycle/floor.json'
    if 'activation_epoch' in record or floor.exists() or floor.is_symlink():
        api = h.activation_api()
        active = api.selection(root)
        h.require(active is not None and active['current'] == args.manifest_sha
                  and active['epoch'] == record.get('activation_epoch')
                  and api.sha(active) == record.get('activation_digest')
                  and active['release_store'] == str(release.parent), 'activation_binding')
        h.require(active.get('purpose', 'production') == record.get('purpose', 'production'),
                  'installation_purpose_changed')
    # Use only the executable selected by this already verified immutable
    # manifest. Current private-runtime packages do not contain bin/node.
    node = manifest.get('runtime_node')
    h.require(isinstance(node, dict) and set(node) == {'path', 'sha256'}
              and isinstance(node['path'], str), 'runtime_node')
    rows = [row for row in manifest['files'] if row['path'] == node['path']]
    h.require(len(rows) == 1 and rows[0]['sha256'] == node['sha256']
              and rows[0]['mode'] in [0o500, 0o555], 'runtime_node')
    config = h.load(args.native_configuration)
    h.require(set(config) == {'authority_socket', 'authority', 'online', 'authority_certificate',
                              'authority_server_name', 'legacy_links'}, 'native_setup_configuration')
    h.require(set(config['authority']) == {'id', 'generation'}, 'native_setup_authority')
    from pathlib import Path
    socket = Path(config['authority_socket'])
    h.require(socket.is_absolute(), 'authority_socket')

    def query(*fields):
        response = subprocess.run([str(release/'bin/climax-admin'), str(socket), *fields],
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                  timeout=20, check=True)
        h.require(len(response.stdout) <= h.MAX_FRAME, 'authority_response_limit')
        import json
        return json.loads(response.stdout)

    status = query('status')
    installation = status['installation']
    api = h.upgrade_api()
    enrollment = api.historical_enrollment(h.load(root/'config/enrollment.json'))
    native_profiles = native_trust = None
    if enrollment.get('schema') in FRESH_NATIVE:
        # This existing owner entrance validates the real enrollment, activation,
        # floor and signed native policy under its lease. A retained candidate
        # input is not an authority for current maximum profiles.
        with api.native_admin(root, release) as (snapshot, _):
            policy = snapshot.get('native_policy')
            h.require(isinstance(policy, dict) and policy.get('quarantine') is False
                      and policy.get('selected') is not None, 'native_selection_required')
            native_profiles = policy.get('maximum')
            native_trust = policy.get('trust')
    selected = None
    after = None
    for _ in range(8):
        page = query('inspect', 'hosts', '-', *([] if after is None else [after]))
        h.require(page['revision'] == status['revision'], 'authority_changed')
        for row in page['items']:
            if row['id'] == enrollment['identity']['host_ref']:
                selected = row['value']
        after = page['next']
        if after is None:
            break
    h.require(after is None and selected is not None, 'registered_host_required')
    h.require(query('status') == status, 'authority_changed')
    return root, release, compose(h, enrollment, installation, selected, config, release/node['path'],
                                  native_profiles=native_profiles, native_trust=native_trust)


def _selected_relationship(h, root, release, candidate):
    with h.upgrade_api().native_admin(root, release) as (snapshot, _):
        h.require(all(link in candidate['links'] for link in snapshot['legacy_links']),
                  'historical_links_required')
        policy = snapshot.get('native_policy')
        native_selected = policy is not None and policy['selected'] is not None and not policy['quarantine']
        if native_selected:
            h.require(policy['maximum'] == candidate['profiles']
                      and policy['trust'] == candidate['trust']
                      and snapshot['legacy_links'] == candidate['links'],
                      'native_relationship_changed')
        return native_selected


def _legacy_online(candidate):
    legacy = dict(candidate['online'])
    legacy.pop('authority_server_name')
    return legacy


def prepare(h, args):
    root, release, candidate = _candidate(h, args)
    native_selected = _selected_relationship(h, root, release, candidate)
    if native_selected:
        persisted = h.load(root/'config/native.json')
        if persisted != candidate['online']:
            if persisted == _legacy_online(candidate):
                h.require(False, 'native_server_name_migration_required')
            h.require(False, 'native_relationship_changed')
    path = args.candidate
    h.require(path is not None and path.parent == root/'config'
              and path.name not in ['enrollment.json', 'native.json'], 'native_candidate_path')
    h.path_check(path.parent, True)
    if path.exists():
        h.require(h.load(path) == candidate, 'native_candidate_changed')
    else:
        h.write_new(path, candidate)
    return dict(prepared=True, native_selected=native_selected, candidate=str(path),
                candidate_sha256=h.sha(path), expected_policy_digest=h.sha(root/'config/enrollment.json'),
                target=candidate['trust']['target'],
                authority_server_name=candidate['online']['authority_server_name'])


def _migration_protected(h, root):
    protected = [
        'config/enrollment.json',
        'state/broker-floor.json',
        'state/supervisor-floor.json',
        'state/pi-floor.json',
        'state/pi-projection.jsonl',
        'state/bootstrap.json',
    ]
    snapshot = {name: h.sha(root/name) if (root/name).exists() else None for name in protected}
    history = root/'state/runtime-history'
    if history.exists():
        h.path_check(history, True)
        snapshot['state/runtime-history/'] = 'directory'
        for path in sorted(history.rglob('*'), key=str):
            relative = str(path.relative_to(root))
            if path.is_dir():
                h.path_check(path, True)
                snapshot[relative + '/'] = 'directory'
            else:
                h.path_check(path)
                snapshot[relative] = h.sha(path)
    else:
        snapshot['state/runtime-history/'] = None
    return snapshot

def _migration_precondition(h, args, root, release, candidate, path, native_preimage, protected):
    fresh_root, fresh_release, fresh_candidate = _candidate(h, args)
    h.require(
        fresh_root == root and fresh_release == release and fresh_candidate == candidate,
        'native_relationship_changed')
    h.require(
        _selected_relationship(h, fresh_root, fresh_release, fresh_candidate),
        'native_selection_required')
    h.path_check(path)
    h.require(
        path.read_bytes() == native_preimage and h.load(path) == _legacy_online(candidate),
        'native_configuration_changed')
    h.require(_migration_protected(h, root) == protected, 'native_history_changed')

def migrate_server_name(h, args):
    """Explicitly add the server-name field to an already selected legacy native.json."""
    root = args.root
    h.path_check(root, True)
    with h.launcher_lease(root):
        h.reconcile(root)
        root, release, candidate = _candidate(h, args)
        h.require(_selected_relationship(h, root, release, candidate), 'native_selection_required')
        path = root/'config/native.json'
        persisted = h.load(path)
        if persisted == candidate['online']:
            return dict(migrated=False, already_current=True,
                        authority_server_name=candidate['online']['authority_server_name'])
        h.require(persisted == _legacy_online(candidate), 'native_relationship_changed')
        native_preimage = path.read_bytes()
        protected = _migration_protected(h, root)
        api = h.upgrade_api()
        api.replace(
            path,
            candidate['online'],
            precondition=lambda: _migration_precondition(
                h, args, root, release, candidate, path, native_preimage, protected),
        )
        h.require(h.load(path) == candidate['online'], 'native_configuration_changed')
        h.require(_migration_protected(h, root) == protected, 'native_history_changed')
        return dict(migrated=True, already_current=False,
                    authority_server_name=candidate['online']['authority_server_name'])


def migrate_idle_protocol(h, args):
    """Explicit stopped-owner transport opt-in; no trust or history migration."""
    root = args.root
    h.path_check(root, True)
    with h.launcher_lease(root), h.management_authority(root) as authority_check:
        h.reconcile_managed(root)
        root, release, candidate = _candidate(h, args)
        authority_check()
        desired = candidate['online']
        h.require(desired.get('idle_protocol') == 'climax.online-idle/2',
                  'idle_protocol_selection_required')
        h.require(_selected_relationship(h, root, release, candidate), 'native_selection_required')
        path = root/'config/native.json'
        persisted = h.load(path)
        if persisted == desired:
            return dict(migrated=False, already_current=True, idle_protocol=desired['idle_protocol'])
        previous = dict(desired)
        previous.pop('idle_protocol')
        # A server-name migration or other relationship change cannot hitchhike
        # on transport selection. The complete previous configuration must match.
        h.require(persisted == previous, 'native_relationship_changed')
        native_preimage = path.read_bytes()
        protected = _migration_protected(h, root)

        def unchanged():
            authority_check()
            fresh_root, fresh_release, fresh_candidate = _candidate(h, args)
            h.require((fresh_root, fresh_release, fresh_candidate) == (root, release, candidate),
                      'native_relationship_changed')
            h.require(_selected_relationship(h, root, release, fresh_candidate),
                      'native_selection_required')
            h.path_check(path)
            h.require(path.read_bytes() == native_preimage and h.load(path) == previous,
                      'native_configuration_changed')
            h.require(_migration_protected(h, root) == protected, 'native_history_changed')
            authority_check()

        h.upgrade_api().replace(path, desired, precondition=unchanged)
        authority_check()
        h.require(h.load(path) == desired, 'native_configuration_changed')
        h.require(_migration_protected(h, root) == protected, 'native_history_changed')
        return dict(migrated=True, already_current=False, idle_protocol=desired['idle_protocol'])
