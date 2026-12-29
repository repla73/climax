#!/usr/bin/env python3
"""Prepare an inactive administrative-helper installation review; never apply it.

The caller supplies independently measured package/activation/host inputs. This
pure producer verifies their internal bindings, not actual target-host custody.
The fixed privileged installer/launcher must remeasure them. No execution grant,
policy maximum, service, account, Docker permission or activation is created.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import PurePosixPath

PROFILE = 'climax-linux-host-root-verity-v1'
POLICY = '/etc/climax/admin-launcher.json'
LAUNCHER = '/usr/libexec/climax/climax-admin-launcher'


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False,
                      allow_nan=False).encode('utf-8')


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def need(condition, code):
    if not condition:
        raise ValueError(code)


def fields(value, expected):
    need(isinstance(value, dict) and set(value) == set(expected), 'admin_review_fields')


def sha(value):
    need(isinstance(value, str) and len(value) == 64
         and all(c in '0123456789abcdef' for c in value), 'admin_review_digest')
    return value


def path(value):
    need(isinstance(value, str) and '\0' not in value and value.startswith('/') and not value.startswith('//')
         and str(PurePosixPath(value)) == value
         and all(part not in ('', '.', '..') for part in value.split('/')[1:]), 'admin_review_path')
    return value


def number(value, *, positive=False):
    need(type(value) is int and (0 < value if positive else 0 <= value) and value <= 0xffffffff,
         'admin_review_number')
    return value


def prepare(spec, profile_raw):
    """Return only reviewable bytes/actions. Target custody remains unestablished."""
    fields(spec, ['schema', 'release', 'activation', 'installation', 'broker_peer',
                  'state_root', 'floor_path', 'journal_key_path', 'executables', 'execution_store']
                  + (['runtime_host'] if isinstance(spec, dict) and 'runtime_host' in spec else []))
    need(spec['schema'] == 'climax.admin-installation-review-input/1', 'admin_review_version')
    profile = json.loads(profile_raw)
    need(profile.get('ref') == PROFILE and profile.get('enabled_by_default') is False
         and profile.get('native_privilege') == 'host_root' and profile.get('trust') == 'trusted_host',
         'admin_review_profile')
    release = spec['release']
    fields(release, ['manifest_path', 'sha256', 'manifest'])
    path(release['manifest_path']); sha(release['sha256'])
    manifest = release['manifest']
    need(digest(canonical(manifest)) == release['sha256'], 'admin_review_release_changed')
    need(manifest.get('schema') == 'climax.linux-release/1'
         and manifest.get('platform') in profile['supported_targets'], 'admin_review_platform')
    rows = manifest.get('files')
    need(isinstance(rows, list), 'admin_review_release_assets')

    def asset(name):
        selected = [row for row in rows if row.get('path') == name]
        need(len(selected) == 1, 'admin_review_release_asset')
        return sha(selected[0]['sha256'])

    helper_image = asset('bin/climax-admin-launcher')
    need(asset('linux-host-root-profile.json') == digest(profile_raw), 'admin_review_profile_changed')
    peer = spec['broker_peer']
    fields(peer, ['uid', 'gid', 'image_sha256'])
    number(peer['uid'], positive=True); number(peer['gid'], positive=True)
    need(sha(peer['image_sha256']) == asset('bin/climax-broker-service'), 'admin_review_broker_image')
    activation = spec['activation']
    fields(activation, ['path', 'sha256', 'uid'])
    path(activation['path']); sha(activation['sha256']); number(activation['uid'])
    need(activation['uid'] in (0, peer['uid']), 'admin_review_activation_owner')
    installation = json.loads(canonical(spec['installation']))
    fields(installation, ['schema', 'enabled', 'broker', 'helper', 'identity', 'ceiling', 'target'])
    need(installation['schema'] == 'climax.admin-installation/1'
         and installation['enabled'] is False, 'admin_review_requires_disabled_policy')
    identity = installation['identity']; target = installation['target']; ceiling = installation['ceiling']
    need(identity['profile']['ref'] == PROFILE
         and identity['profile']['policy_digest'] == digest(profile_raw)
         and identity['run_as']['ref'] == 'uid-0', 'admin_review_identity')
    fields(target, ['uid', 'gid', 'groups', 'capabilities', 'cwd'])
    need(target['uid'] == target['gid'] == 0 and target['groups'] == [], 'admin_review_run_as')
    capabilities = target['capabilities']
    need(isinstance(capabilities, list)
         and all(type(n) is int and 0 <= n < 64 for n in capabilities)
         and capabilities == sorted(set(capabilities)), 'admin_review_capabilities')
    fields(target['cwd'], ['path', 'root_identity'])
    path(target['cwd']['path']); sha(target['cwd']['root_identity'])
    need(ceiling['native_privilege'] == 'host_root' and ceiling['trust'] == 'trusted_host'
         and ceiling['scope'] == {'kind': 'host', 'host_ref': identity['host_ref']}
         and ceiling['run_as'] == 'uid-0'
         and ceiling['profile_digest'] == digest(profile_raw), 'admin_review_ceiling')
    need(installation['broker']['ref'] != installation['helper']['ref']
         and installation['broker']['store_uuid'] != installation['helper']['store_uuid'],
         'admin_review_owner_collision')
    locations = [path(spec[k]) for k in ['state_root', 'floor_path', 'journal_key_path']]
    need(len(set(locations)) == 3, 'admin_review_path_alias')
    need(not PurePosixPath(locations[1]).is_relative_to(locations[0])
         and not PurePosixPath(locations[2]).is_relative_to(locations[0]), 'admin_review_external_checkpoint')
    from runtime_host import administrative_projection
    runtime = administrative_projection(manifest, spec.get('runtime_host'))
    need(isinstance(runtime, list), 'admin_review_host_runtime')
    runtime = [{'path': path(row['path']), 'sha256': sha(row['sha256'])} for row in runtime]
    need(len({row['path'] for row in runtime}) == len(runtime), 'admin_review_runtime_alias')
    executables = spec['executables']
    need(isinstance(executables, list) and 0 < len(executables) <= 32, 'admin_review_executables')
    for row in executables:
        fields(row, ['path', 'sha256', 'material']); path(row['path']); sha(row['sha256'])
        fields(row['material'], ['ref', 'digest']); sha(row['material']['digest'])
        need(row['material']['ref'].startswith('climax.execution-binding/2/'), 'admin_review_material_version')
    need(len({row['path'] for row in executables}) == len(executables), 'admin_review_executable_alias')
    need(spec['execution_store'].get('schema') == 'climax.execution-authority/2'
         and spec['execution_store'].get('policy', {}).get('schema') == 'climax.execution-store/3',
         'admin_review_material_store')
    policy = dict(schema='climax.admin-launcher-policy/2', enabled=False,
                  installation=installation, broker_peer=peer, launcher_sha256=helper_image,
                  state_root=spec['state_root'], floor_path=spec['floor_path'],
                  journal_key_path=spec['journal_key_path'], activation=activation,
                  release={k: release[k] for k in ['manifest_path', 'sha256']},
                  executables=executables, execution_store=spec['execution_store'], host_runtime=runtime)
    need(len(canonical(policy)) <= 1_048_576, 'admin_review_policy_bounds')
    policy_sha = digest(canonical(policy))
    return dict(schema='climax.admin-installation-review/1', policy=policy, policy_sha256=policy_sha,
                broker_selector={'schema': 'climax.administrative-selection/1', 'policy_sha256': policy_sha},
                broker_selector_relative_path='config/administrative.json',
                fixed_policy_path=POLICY, fixed_launcher_path=LAUNCHER,
                source_launcher_asset='bin/climax-admin-launcher', launcher_sha256=helper_image,
                changes=[
                    {'kind': 'install_optional_private_broker_selector', 'relative_path': 'config/administrative.json',
                     'mode': '0600', 'policy_sha256': policy_sha},
                    {'kind': 'install_root_owned_file', 'path': LAUNCHER, 'mode': '4755', 'sha256': helper_image},
                    {'kind': 'install_root_owned_file', 'path': POLICY, 'mode': '0640', 'gid': peer['gid'], 'sha256': policy_sha},
                    {'kind': 'initialize_new_root_owner', 'state_root': spec['state_root'],
                     'floor_path': spec['floor_path'], 'journal_key_path': spec['journal_key_path']}],
                activation='not_authorized_or_performed', grants='not_created', target_custody='not_measured_here',
                warning='Full host-root and rootful Docker authority can alter CLImax, host controls and same-host evidence.',
                next_decision='Review exact installation and qualification first; separately authorize profile enablement, local ceiling and finite owner grant.')


def prepare_update(spec):
    """Build review bytes only; the packaged Rust consumer must check within().

    Caller-supplied current bytes are not target custody or authority evidence.
    The installer remeasures them under existing locks and requires approval of
    this exact result. This producer never executes the helper or changes files.
    """
    fields(spec, ['schema', 'transaction_id', 'operation', 'expected', 'current_policy',
                  'current_selector', 'enabled', 'ceiling'])
    need(spec['schema'] == 'climax.admin-policy-update-input/1', 'admin_update_review_version')
    transaction = spec['transaction_id']
    need(isinstance(transaction, str) and 0 < len(transaction) <= 128
         and all(c in 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-' for c in transaction)
         and transaction not in ('.', '..'), 'admin_update_transaction')
    operation = spec['operation']; need(operation in ('enable', 'disable', 'narrow'), 'admin_update_operation')
    expected = spec['expected']
    fields(expected, ['binding_sha256', 'activation_sha256', 'activation_epoch', 'release_sha256',
                      'policy_sha256', 'selector_sha256', 'installer_revision'])
    for name in ['binding_sha256', 'activation_sha256', 'release_sha256', 'policy_sha256', 'selector_sha256']:
        sha(expected[name])
    for name in ['activation_epoch', 'installer_revision']:
        need(type(expected[name]) is int and 0 <= expected[name] <= 9007199254740991, 'admin_update_expected')
    need(expected['activation_epoch'] > 0, 'admin_update_expected')
    old = spec['current_policy']; selector = spec['current_selector']
    need(isinstance(old, dict) and old.get('schema') in ('climax.admin-launcher-policy/1', 'climax.admin-launcher-policy/2')
         and type(old.get('enabled')) is bool and isinstance(old.get('installation'), dict)
         and old['installation'].get('enabled') == old['enabled'], 'admin_update_policy')
    need(digest(canonical(old)) == expected['policy_sha256']
         and digest(canonical(selector)) == expected['selector_sha256'], 'admin_update_expected')
    fields(selector, ['schema', 'policy_sha256'])
    need(selector == {'schema': 'climax.administrative-selection/1', 'policy_sha256': expected['policy_sha256']},
         'admin_update_selector')
    need(old.get('activation', {}).get('sha256') == expected['activation_sha256']
         and old.get('release', {}).get('sha256') == expected['release_sha256'], 'admin_update_expected')
    need(type(spec['enabled']) is bool and isinstance(spec['ceiling'], dict), 'admin_update_policy')
    need((operation == 'enable' and not old['enabled'] and spec['enabled'])
         or (operation == 'disable' and not spec['enabled'] and spec['ceiling'] == old['installation']['ceiling'])
         or (operation == 'narrow' and (old['enabled'] or not spec['enabled'])), 'admin_update_operation')
    policy = json.loads(canonical(old))
    policy['enabled'] = policy['installation']['enabled'] = spec['enabled']
    policy['installation']['ceiling'] = json.loads(canonical(spec['ceiling']))
    need(len(canonical(policy)) <= 1_048_576, 'admin_update_bounds')
    policy_sha = digest(canonical(policy))
    selected = {'schema': 'climax.administrative-selection/1', 'policy_sha256': policy_sha}
    return dict(schema='climax.admin-policy-update-review/1', transaction_id=transaction, operation=operation,
                expected=json.loads(canonical(expected)), policy=policy, policy_sha256=policy_sha,
                selector=selected, selector_sha256=digest(canonical(selected)))


def prepare_disabled_install(spec, profile_raw):
    """Review the first disabled adjunct at an already-active exact tuple.

    Absence is a proposed precondition, not measured by this pure producer. The
    existing installer must prove it and journal ownership before publication.
    This operation installs no grant and cannot enable administrative execution.
    """
    fields(spec, ['schema', 'transaction_id', 'expected', 'installation'])
    need(spec['schema'] == 'climax.admin-disabled-install-input/1', 'admin_install_review_version')
    transaction = spec['transaction_id']
    need(isinstance(transaction, str) and 0 < len(transaction) <= 128
         and all(c in 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-' for c in transaction)
         and transaction not in ('.', '..'), 'admin_update_transaction')
    expected = spec['expected']
    fields(expected, ['binding_sha256', 'activation_sha256', 'activation_epoch', 'release_sha256',
                      'installer_revision'])
    for name in ['binding_sha256', 'activation_sha256', 'release_sha256']: sha(expected[name])
    for name in ['activation_epoch', 'installer_revision']:
        need(type(expected[name]) is int and 0 <= expected[name] <= 9007199254740991, 'admin_update_expected')
    need(expected['activation_epoch'] > 0, 'admin_update_expected')
    review = prepare(spec['installation'], profile_raw)
    policy = review['policy']
    need(policy['state_root'] == '/var/lib/climax/admin/state'
         and policy['journal_key_path'] == '/var/lib/climax/admin/journal.key'
         and policy['floor_path'] == '/var/lib/climax/admin/floor.json', 'admin_install_fixed_paths')
    need(policy['activation']['sha256'] == expected['activation_sha256']
         and policy['release']['sha256'] == expected['release_sha256'], 'admin_update_expected')
    selector = review['broker_selector']
    return dict(schema='climax.admin-disabled-install-review/1', transaction_id=transaction,
                expected=json.loads(canonical(expected)), policy=policy, policy_sha256=review['policy_sha256'],
                selector=selector, selector_sha256=digest(canonical(selector)))


if __name__ == '__main__':
    import argparse
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', required=True, type=Path)
    parser.add_argument('--profile', type=Path)
    kind = parser.add_mutually_exclusive_group()
    kind.add_argument('--update', action='store_true', help='Produce a same-tuple update review only; never apply it')
    kind.add_argument('--install-disabled', action='store_true', help='Review first disabled adjunct only; never install or enable it')
    arguments = parser.parse_args()
    if not arguments.update and arguments.profile is None:
        parser.error('--profile is required unless --update is selected')
    source = json.loads(arguments.input.read_bytes())
    result = (prepare_update(source) if arguments.update else
              prepare_disabled_install(source, arguments.profile.read_bytes()) if arguments.install_disabled else
              prepare(source, arguments.profile.read_bytes()))
    sys.stdout.buffer.write(canonical(result))
