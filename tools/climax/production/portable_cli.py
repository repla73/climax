"""CLImax configuration portability through the existing native lifecycle."""
from __future__ import annotations

import argparse
import getpass
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import time
import warnings
import zlib

import guided_connections as guided
import install
import portable
import portable_backup as backup
import setup
from portable import Invalid, require
from setup_questions import SetupCancelled


CONTINUE_IMPORT = ('To review connections, run sudo climax configure import FILE with the original file. '
                   'For encrypted input, add --key-file KEY or --encrypted.')

GUIDANCE = {
    'administrator_required': 'Use sudo for this operation.',
    'input_file_unavailable': 'Cannot read the input file. Check its location and permissions.',
    'key_file_unavailable': 'Cannot read the private passphrase file. Check --key-file and its permissions.',
    'unprotected_private_file': 'Use a private passphrase file readable only by its owner.',
    'private_key_file_required': 'Use --key-file FILE or open a private terminal to enter the passphrase.',
    'choose_one_key_source': 'Use --key-file FILE or --encrypted, never both.',
    'destination_already_exists': 'Choose a new filename. The existing file was left untouched.',
    'backup_encryption_failed': 'GnuPG could not encrypt the backup. No backup was written.',
    'backup_authentication_failed': 'Check the backup and passphrase. No settings were imported.',
    'invalid_configuration_or_backup': 'Check the input format. Encrypted files need --encrypted or --key-file.',
    'different_installation_use_configure': 'This installation already has its own setup. Use sudo climax configure.',
    'resume_configuration_first': 'A different change is unfinished. Use sudo climax configure resume.',
    'profile_expired': 'The original authorization expired. Review access before granting new rights.',
    'gpg_required': 'Encrypted backups require GnuPG at /usr/bin/gpg.',
    'installation_release_mismatch': 'The installed release and setup records disagree. Check sudo climax setup status before exporting.',
    'provider_release_mismatch': 'The saved releases differ. Only preferences without provider connections can be adopted.',
    'provider_client_missing': 'Use the verified installer with the required provider clients.',
    'secure_terminal_required': 'Use a private terminal or a protected passphrase file.',
    'connection_expired': 'A connection expired. Review it on the source before exporting again.',
    'missing_archived_credential': 'This backup is missing credentials for a configured connection.',
    'credential_identity_mismatch': 'The saved credential does not match the selected connection.',
    'unsupported_filesystem_scope': 'This profile restricts workspace access. Fresh setup cannot preserve that restriction.',
    'unsupported_provider_binding': 'This provider requires fresh configuration on the destination.',
}


def password(key_file, prompt, creating=False):
    if key_file:
        require(not prompt, 'choose_one_key_source')
        try:
            uid = key_file.stat().st_uid
            require(uid == os.geteuid() or os.geteuid() == 0 and str(uid) == os.environ.get('SUDO_UID'),
                    'unprotected_private_file')
            key = backup.private_read(key_file, 1026, uid=uid)
        except (FileNotFoundError, PermissionError, NotADirectoryError):
            raise Invalid('key_file_unavailable') from None
        return key.removesuffix(b'\n').removesuffix(b'\r')
    if not (prompt or creating):
        return None
    require(sys.stdin.isatty(), 'private_key_file_required')
    try:
        with warnings.catch_warnings():
            warnings.simplefilter('error', getpass.GetPassWarning)
            value = getpass.getpass('Backup passphrase (hidden): ')
            if creating:
                require(value == getpass.getpass('Repeat passphrase: '), 'passphrases_differ')
    except getpass.GetPassWarning:
        raise Invalid('secure_terminal_required') from None
    return value.encode()


def read_input(path, key_file, encrypted):
    try:
        return backup.read(path, password(key_file, encrypted))
    except Invalid:
        raise
    except (FileNotFoundError, PermissionError, NotADirectoryError):
        raise Invalid('input_file_unavailable') from None
    except (ValueError, KeyError, TypeError, AttributeError, OSError, EOFError, RecursionError,
            subprocess.SubprocessError, tarfile.TarError, zlib.error):
        raise Invalid('invalid_configuration_or_backup') from None


def current(system, with_credentials):
    """Observe the selected installation and its native desired revision once."""
    from arch_gpt.configuration import decode, validate_installed_connection_slot
    with setup.setup_state_observation(system) as state:
        _, change = guided._configuration_state(state)
        require(not change or change['phase'] == 'complete', 'resume_configuration_first')
        locator, record, _, _ = install.installed_inputs(system)
        intent = state['setup']['intent']
        status = json.loads(setup.setup_status_projection(state))
        # The locator stays with the original setup. Updates advance the selected
        # record and the service publication together.
        require(locator['release_sha256'] == intent['release_sha256']
                and record['release'] == status['release_sha256'], 'installation_release_mismatch')
        inventory = guided._owner(system, state, 'connections-inspect', {})
        desired = inventory['snapshot']['configuration']['desired']
        document = portable.project(intent, desired, status, record['release'])
        material = {}
        if with_credentials:
            owners = {}
            for name, operation, path in backup.credential_paths(desired):
                if name not in owners:
                    row = desired['connections'][name]
                    slot_path = system.path(install.CONFIG/'connections'/(name+'.json'))
                    slot = decode(install.file_bytes(slot_path, system, mode=0o644))
                    target = desired['profiles'][row['profile']]['target']
                    validate_installed_connection_slot(slot, name, row['transport'], target,
                        operator_uid=locator['accounts']['operator']['uid'])
                    require(slot['backend']['uid'] == row['peer_uid']
                            and slot['credential_root'] == '/var/lib/climax/connections/' + name + '/credentials'
                            and all(slot['native'][key] == row[key] for key in ('application','application_generation')),
                            'credential_identity_mismatch')
                    guided._check_slot_generation(system, state, slot)
                    owners[name] = slot['backend']['uid']
                    system.allowed_owners = frozenset(set(system.allowed_owners) | {owners[name]})
                raw = install.file_bytes(system.path(Path(path)), system, uid=owners[name], mode=0o600, limit=16384)
                material.setdefault(name, {})[operation] = decode(raw)
    return document, material


def summary(document, material):
    return {'schema': document['schema'], 'source': document['source'],
            'local_execution': document['settings']['local_execution'],
            'validity': document['validity'], 'workspace_write': document['settings']['allow_workspace_write'],
            'limits': {k: document['settings'][k] for k in ('timeout_ms','cpu_ms','memory_bytes',
                                                           'pids','open_files','disk_bytes','output_bytes')},
            'providers': [{'name': name, 'provider': row['provider'], 'enabled': row['enabled'],
                           'protected_material': name in material}
                          for name, row in document['connections'].items()],
            'binding': 'new_identity_required', 'grants_imported': False,
            'historical_owner_restore': False}


def emit(result, as_json):
    if as_json:
        print(json.dumps(result, sort_keys=True))
    else:
        print('CLImax — ' + result['status'].replace('_', ' '))
        if 'providers' in result:
            print('Local execution requested:', 'yes' if result['local_execution'] else 'no')
            print('Workspace writes:', 'allowed' if result['workspace_write'] else 'denied')
            print('Command limit:', result['limits']['timeout_ms'], 'ms')
            print('Connections:', ', '.join(item['name'] for item in result['providers']) or 'none')
            print('Fresh identity required. Original grants and execution history remain with the source.')
            if not result['source']['locator_matches']:
                print('Source installer and active release differ. Only preferences can be adopted.')
        if result.get('error'):
            print(GUIDANCE.get(result['error'], result['error'].replace('_', ' ')))
        if result.get('next_command'):
            print('Next:', result['next_command'])


def finish(system, document, material, interactive, as_json, *, defer_connections=False):
    """One native change at a time. Never replace a pending change or reissue an add."""
    require(os.geteuid() == 0, 'administrator_required')
    portable.validate(document)
    with setup.setup_state_observation(system) as state:
        saved = state['setup']
        require(saved['phase'] == 'complete' and saved['intent'].get('adoption') == portable.origin(document),
                'different_installation_use_configure')
        _, pending = guided._configuration_state(state)
    output = (lambda text: print(text, file=sys.stderr)) if as_json else print
    portable.check_expiry(document, int(time.time()*1000))
    if defer_connections and document['connections']:
        require(not pending or pending['phase'] == 'complete', 'resume_configuration_first')
        if not as_json:
            print('Local setup complete. Connections unchanged.')
            print(CONTINUE_IMPORT)
        emit(dict(status='connections_deferred', guidance=CONTINUE_IMPORT, next_command='climax status'), as_json)
        return 0
    for name, row in document['connections'].items():
        if pending and pending['phase'] != 'complete' and pending['choices']['name'] == name:
            require(pending['plans'].get('adoption') == row, 'resume_configuration_first')
            result = guided.resume_change(system, expected_identity=pending['identity'])
            pending = None
        else:
            snapshot = guided.connection_catalog(system)['snapshot']
            rows = snapshot['configuration']['desired']['connections']
            if name in rows:
                require(portable.connection_intent(rows[name]) == row, 'existing_connection_differs')
                continue
            require(not pending or pending['phase'] == 'complete', 'resume_configuration_first')
            used = {value['settings']['connection']['listen']['port'] for value in rows.values()
                    if value['transport'] != 'openai_tunnel'}
            port = next((p for p in range(8443, 65536) if p not in used), None)
            choice = portable.named_choice(name, row, port)
            result = guided.prepare_change(choice, system, adoption=row)
        try:
            result = guided.continue_reviews(result, system, interactive=interactive, output=output,
                                             material=material.get(name), expected=(name, row))
        except (SetupCancelled, KeyboardInterrupt):
            if not as_json:
                output('Local setup complete. Connection review paused.')
                output(CONTINUE_IMPORT)
                output('To discard a pending choice before its first approval, use sudo climax configure cancel.')
            emit(dict(status='connection_review_paused', guidance=CONTINUE_IMPORT,
                      next_command='sudo climax configure status'), as_json)
            return 2
        if result['status'] != 'complete':
            if not as_json and result['status'] in ('review_required','input_required'):
                output('Connection review pending.')
                output(CONTINUE_IMPORT)
                return 2
            return guided._render_result(result, json_output=as_json)
    require(not pending or pending['phase'] == 'complete', 'resume_configuration_first')
    result = dict(status='configuration_adopted', connections=len(document['connections']),
                  provider_access='not_granted_by_import', next_command='climax status')
    if document['connections']:
        result['next_command'] = 'sudo climax configure'
        if not as_json:
            print('Review provider execution permissions separately. Connectivity remains unverified.')
    emit(result, as_json)
    return 0


def main(args, *, backup_mode=False):
    parser = argparse.ArgumentParser(
        prog='climax backup' if backup_mode else 'climax configure', allow_abbrev=False,
        description=('Encrypt settings and credentials, or check a backup without restoring it.'
                     if backup_mode else 'Export settings without credentials, check a file or review an import.'))
    parser.add_argument('action', choices=('create','inspect','verify') if backup_mode else ('export','validate','import'))
    parser.add_argument('path', type=Path, metavar='FILE')
    parser.add_argument('--key-file', type=Path, metavar='FILE', help='Read the passphrase from a private file')
    parser.add_argument('--encrypted', action='store_true',
                        help=argparse.SUPPRESS if backup_mode else 'Ask for the backup passphrase privately')
    if not backup_mode:
        parser.add_argument('--defer-connections', action='store_true',
                            help='Import local settings now and leave connections unchanged')
    # Keep the existing structured refusal for import options passed to backup.
    def import_help(text):
        return argparse.SUPPRESS if backup_mode else text
    parser.add_argument('--plan', action='store_true', help=import_help('Preview an import without changing settings'))
    parser.add_argument('--save-plan', type=Path, help=import_help('Save the exact deferred setup plan for review'))
    parser.add_argument('--plan-file', type=Path, help=import_help('Check a previously reviewed deferred setup plan'))
    parser.add_argument('--approve', action='append', default=[], metavar='STEP=DIGEST',
                        help=import_help('Use a reviewed approval for this import step'))
    parser.add_argument('--json', action='store_true')
    parser.add_argument('--non-interactive', action='store_true', help='Never prompt for input')
    parsed = parser.parse_args(args)
    action = parsed.action
    defer_connections = not backup_mode and parsed.defer_connections
    try:
        require(not defer_connections or action == 'import', 'import_option_required')
        require(action == 'import' or not any((parsed.plan, parsed.approve, parsed.save_plan, parsed.plan_file)),
                'import_option_required')
        require(not parsed.save_plan or parsed.plan, 'preview_required')
        require(not parsed.plan or not (parsed.plan_file or parsed.approve), 'preview_only')
        require(not (parsed.non_interactive and (parsed.encrypted or backup_mode and not parsed.key_file)),
                'private_key_file_required')
        if action in ('create', 'export'):
            from arch_gpt.configuration import protected_bytes, protected_export
            require(os.geteuid() == 0, 'administrator_required')
            require(backup_mode or not parsed.key_file and not parsed.encrypted, 'use_backup_create')
            system = install.System()
            with setup.lifecycle_lease(system, owner='guided_configuration'):
                document, material = current(system, backup_mode)
            if backup_mode:
                secret = password(parsed.key_file, parsed.encrypted, creating=True)
                protected_bytes(parsed.path, backup.pack(document, material, secret))
            else:
                protected_export(parsed.path, document)
            emit(dict(status='backup_created' if backup_mode else 'configuration_exported'), parsed.json)
            return 0
        document, material = read_input(parsed.path, parsed.key_file,
                                        parsed.encrypted or backup_mode and not parsed.key_file)
        if action == 'import':
            portable.check_expiry(document, int(time.time()*1000))
        if action != 'import' or parsed.plan:
            facts = summary(document, material)
            if parsed.save_plan:
                require(os.geteuid() == 0, 'administrator_required')
                system = install.System()
                with setup.setup_state_observation(system) as state:
                    planned = setup.execution_plan(system, state, portable_document=document)
                setup.save_plan(parsed.save_plan, planned, system)
                facts['review'] = planned['review']
                if not parsed.json:
                    print(*planned['review']['summary'], *planned['review']['consequences'], sep='\n')
                    print('Installation approval:', planned['review']['approval_token'])
            emit(dict(status='configuration_preview' if action == 'import' else 'verified', **facts), parsed.json)
            return 0
        require(os.geteuid() == 0, 'administrator_required')
        system = install.System()
        with setup.setup_state_observation(system) as state:
            saved = state['setup']
            if saved['phase'] != 'installed':
                require(saved['intent'].get('adoption') == portable.origin(document),
                        'different_installation_use_configure')
            complete = saved['phase'] == 'complete'
        if not complete:
            reviewed = setup.saved_plan(parsed.plan_file, system) if parsed.plan_file else None
            options = ['enable-execution']
            if defer_connections:
                options.append('--defer-connections')
            if parsed.json:
                options.append('--json')
            if parsed.non_interactive:
                options.append('--non-interactive')
            for approval in parsed.approve:
                options.extend(['--approve', approval])
            return setup.main(options, portable_document=document, portable_material=material, reviewed_plan=reviewed)
        require(not parsed.plan_file and not parsed.approve, 'installation_already_complete')
        return finish(system, document, material,
                      sys.stdin.isatty() and not parsed.non_interactive, parsed.json,
                      defer_connections=defer_connections)
    except (SetupCancelled, KeyboardInterrupt):
        result = {'status': 'paused', 'next_command': 'climax status'}
    except (ValueError, KeyError, TypeError, AttributeError, OSError, EOFError, RecursionError,
            subprocess.SubprocessError, tarfile.TarError, zlib.error) as error:
        if isinstance(error, FileExistsError):
            reason = 'destination_already_exists'
        elif isinstance(error, Invalid):
            reason = str(error)
        else:
            reason = 'configuration_or_backup_unavailable'
        result = {'status': 'blocked', 'error': reason}
    emit(result, parsed.json)
    return 2
