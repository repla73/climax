"""Portable setup intent. Native setup and connection owners make every change."""
from __future__ import annotations

import hashlib
import json
import re

from setup_questions import EXPLICIT_FIELDS, PortableInputError as Invalid, validate_choices, validate_runtime_limits

SCHEMA = 'climax.portable-configuration/1'
SETTINGS = EXPLICIT_FIELDS - {'operator', 'schema', 'purpose', 'authorization_lifetime'}
MAX_DOCUMENT = 262144


def require(condition, reason='invalid_portable_configuration'):
    if not condition:
        raise Invalid(reason)


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'),
                                     ensure_ascii=False, allow_nan=False).encode()).hexdigest()


def fields(value, names):
    require(type(value) is dict and set(value) == set(names))


def _identifier(value):
    require(isinstance(value, str) and re.fullmatch(r'[a-zA-Z0-9._:@/-]{1,256}', value))
    return value


def expiry(value):
    if value == {'kind': 'until_revoked'}:
        return None
    fields(value, ('kind', 'expires_ms'))
    require(value['kind'] == 'expires_at' and type(value['expires_ms']) is int
            and 0 < value['expires_ms'] <= 2**53 - 1)
    return value['expires_ms']


def binding(provider, options, verifier):
    """Only stable public associations. Never include a projection or a path."""
    if provider == 'openai_tunnel':
        require(options.get('trust_mode') == 'provider_tunnel_id', 'unsupported_provider_binding')
        tunnel = options['tunnel']
        return {'id': tunnel['id'], 'organization_id': tunnel['organization_id']}
    require(provider == 'cloudflare_tunnel', 'unsupported_provider_binding')
    return {'tunnel_id': options['tunnel_id'], 'endpoint': options['endpoint'],
            'subjects': sorted(options['subjects']), 'issuer': verifier['issuer'],
            'audiences': sorted(verifier['audiences'])}


def connection_intent(row):
    settings = row['settings']
    options = dict(settings['connection'])
    auth = settings['authentication']
    if 'subjects' in auth:
        options['subjects'] = auth['subjects']
    return {'provider': row['transport'], 'profile': row['profile'], 'enabled': row['enabled'],
            'session_ms': row['session_ms'], 'validity': row['validity'],
            'request_timeout_ms': settings['native']['request_timeout_ms'],
            'binding': binding(row['transport'], options, auth.get('profile'))}


def validate_connection(name, row):
    import guided_connections as guided
    fields(row, ('provider', 'profile', 'enabled', 'session_ms', 'validity',
                 'request_timeout_ms', 'binding'))
    require(row['profile'] == 'default' and type(row['enabled']) is bool)
    named_choice(name, row, 8443)
    expiry(row['validity'])
    require(type(row['request_timeout_ms']) is int and 1000 <= row['request_timeout_ms'] <= 120000)
    target = row['binding']
    if row['provider'] == 'openai_tunnel':
        fields(target, ('id', 'organization_id'))
        guided._openai_scope({'trust_mode': 'provider_tunnel_id', 'tunnel': target,
                              'session_ms': row['session_ms']})
    else:
        require(row['provider'] == 'cloudflare_tunnel', 'unsupported_provider_binding')
        fields(target, ('tunnel_id', 'endpoint', 'subjects', 'issuer', 'audiences'))
        _identifier(target['tunnel_id'])
        for key in ('subjects', 'audiences'):
            items = target[key]
            require(type(items) is list and 0 < len(items) <= 128)
            require(sorted(set(map(_identifier, items))) == items)
        require(re.fullmatch(r'https://[a-zA-Z0-9.-]+/mcp', target['endpoint']))
        require(re.fullmatch(r'https://[a-z0-9.-]+\.cloudflareaccess\.com', target['issuer']))


def named_choice(name, row, port):
    import guided_connections as guided
    return guided.validate_choices(dict(schema=guided.NAMED_SCHEMA, action='add', name=name,
        provider=row['provider'], profile=row['profile'], authorize=False,
        session_ms=row['session_ms'], listen_port=port))


def setup_choices(document, operator, now, *, purpose='production'):
    """Bind the destination login locally and retain the absolute expiry."""
    settings = document['settings']
    fields(settings, SETTINGS)
    end = expiry(document['validity'])
    require(end is None or end > now, 'profile_expired')
    lifetime = ({'kind': 'until_revoked'} if end is None else
                {'kind': 'duration', 'duration_ms': end - now})
    choices = validate_choices(dict(settings, operator=operator, schema='climax.setup-choices/3',
                                    purpose=purpose, authorization_lifetime=lifetime))
    validate_runtime_limits(choices)
    return choices


def validate(document):
    fields(document, ('schema', 'source', 'settings', 'validity', 'connections'))
    require(document['schema'] == SCHEMA, 'unsupported_portable_schema')
    source = document['source']
    fields(source, ('identity_sha256', 'release_sha256', 'locator_matches'))
    require(type(source['locator_matches']) is bool)
    for key in ('identity_sha256', 'release_sha256'):
        require(re.fullmatch('[a-f0-9]{64}', source[key]))
    setup_choices(document, 'operator', 0)
    rows = document['connections']
    require(isinstance(rows, dict) and len(rows) <= 32)
    require(source['locator_matches'] or not rows, 'provider_release_mismatch')
    for name, row in rows.items():
        validate_connection(name, row)
    require(len(encode(document)) <= MAX_DOCUMENT, 'configuration_too_large')
    return document


def encode(value):
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + '\n').encode()


def check_expiry(document, now):
    expiry_ms = expiry(document['validity'])
    require(expiry_ms is None or expiry_ms > now, 'profile_expired')
    for row in document['connections'].values():
        end = expiry(row['validity'])
        require(end is None or end > now, 'connection_expired')


def origin(document):
    return {'digest': digest(document), 'source': document['source'],
            'connections': len(document['connections'])}


def project(intent, desired, status, selected_release):
    """Project supported preferences without copying grants, native IDs or secrets."""
    require(desired['schema'] == 'climax.configuration/3' and status['phase'] == 'complete',
            'incomplete_source')
    require(set(desired['profiles']) == {'default'}, 'multiple_profiles_require_review')
    profile = desired['profiles']['default']
    choices = validate_choices(intent['choices'])
    require(choices['schema'] == 'climax.setup-choices/3',
            'unsupported_setup')
    settings = {key: choices[key] for key in SETTINGS}
    settings['local_execution'] = status['local_enabled']
    bounds = profile['bounds']
    # Fresh setup always grants the selected workspace. A narrower profile
    # cannot be represented without widening the original filesystem scope.
    workspace = profile['identity']['workspace']
    require(workspace and bounds.get('filesystem') == [workspace['ref']],
            'unsupported_filesystem_scope')
    require(not bounds['network'] and not bounds['secrets'] and
            set(bounds['effects']) in ({'observe'}, {'observe','workspace_mutate'}), 'nonstandard_profile')
    settings['allow_workspace_write'] = choices['allow_workspace_write'] and 'workspace_mutate' in bounds['effects']
    # Preserve reductions made after installation. No grant is copied or extended.
    limits = bounds['limits']
    for key in ('cpu_ms', 'disk_bytes', 'memory_bytes', 'open_files', 'pids'):
        settings[key] = min(settings[key], limits[key])
    settings['timeout_ms'] = min(settings['timeout_ms'], limits['wall_ms'], profile['timeout_ms'])
    require(limits['stdout_bytes'] == limits['stderr_bytes'], 'asymmetric_output_requires_review')
    settings['output_bytes'] = min(settings['output_bytes'], limits['stdout_bytes'])
    validity = min((intent['profile_validity'], profile['validity']),
                   key=lambda v: expiry(v) or 2**53)
    source = dict(identity_sha256=digest([profile['identity'], profile['target']]),
                  release_sha256=status['release_sha256'],
                  locator_matches=selected_release == status['release_sha256'])
    rows = {name: connection_intent(row) for name, row in desired['connections'].items()}
    return validate(dict(schema=SCHEMA, settings=settings, source=source,
                         validity=validity, connections=rows))
