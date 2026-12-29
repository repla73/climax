"""Semantic release compatibility; pure checks, never store open or admission.

Historical v1/v2 retain their literal interpretation. The clean current v3
contract selects mutable code only through the protected activation tuple.
The owner supplies history/recovery requirements; this module does not infer
settlement, reset floors, or authorize a migration from package metadata.
"""
import re

V1 = 'climax.runtime-compatibility/1'
V2 = 'climax.runtime-compatibility/2'
V3 = 'climax.runtime-compatibility/3'
CONTRACT = 'climax.production-owner/1'
AUTHORITY_STORAGE_WRITES = frozenset((
    'authority.access-projection/2', 'authority.management-archive/1',
    'authority.funded-revocation/1'))
BASE_FIELDS = {'schema', 'runtime_abi', 'version', 'durable_contract', 'reads', 'writes', 'legacy_releases', 'pi_update'}
DOMAIN_FIELDS = {'store_format', 'reads', 'writes', 'recovery', 'migration_id'}
CAPABILITY = re.compile(r'[a-z][a-z0-9._-]*(?:/[a-z0-9._-]+)+\Z')
DIGEST = re.compile(r'[0-9a-f]{64}\Z')


def need(ok, code):
    if not ok:
        raise ValueError(code)


def names(value, code, nonempty=False):
    need(isinstance(value, list) and len(value) <= 256 and (not nonempty or bool(value)), code)
    need(all(isinstance(item, str) and CAPABILITY.fullmatch(item) for item in value), code)
    need(len(value) == len(set(value)), code)
    return set(value)


def validate_policy(value, *, allow_legacy=True):
    """Return the original policy unchanged after strict validation."""
    need(isinstance(value, dict), 'compatibility_fields')
    schema = value.get('schema')
    need(schema in [V1, V2, V3] and (allow_legacy or schema in [V2, V3]), 'semantic_compatibility_required')
    fields = BASE_FIELDS - {'legacy_releases', 'pi_update'} if schema == V3 else BASE_FIELDS
    need(set(value) == fields | ({'domains'} if schema in [V2, V3] else set()), 'compatibility_fields')
    need(value['runtime_abi'] == 'climax.production-runtime/2', 'runtime_abi')
    need(isinstance(value['version'], str) and re.fullmatch(r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)', value['version']), 'runtime_version')
    need(value['durable_contract'] == value['writes'] == CONTRACT and value['reads'] == [CONTRACT], 'unsupported_durable_contract')
    if schema != V3:
        need(value['pi_update'] == 'same_worker_only', 'unsupported_durable_contract')
        releases = value['legacy_releases']
        need(isinstance(releases, list) and len(releases) <= 256 and all(isinstance(item, str) and DIGEST.fullmatch(item) for item in releases) and len(releases) == len(set(releases)), 'legacy_compatibility')
    if schema in [V2, V3]:
        domains = value['domains']
        need(isinstance(domains, dict) and 0 < len(domains) <= 32, 'semantic_domains')
        for domain, spec in domains.items():
            need(isinstance(domain, str) and re.fullmatch(r'[a-z][a-z0-9_-]{0,63}', domain), 'semantic_domain')
            need(isinstance(spec, dict) and set(spec) == DOMAIN_FIELDS, 'semantic_domain_fields')
            need(isinstance(spec['store_format'], str) and CAPABILITY.fullmatch(spec['store_format']), 'semantic_store_format')
            reads = names(spec['reads'], 'semantic_reads', True)
            writes = names(spec['writes'], 'semantic_writes')
            need(writes <= reads, 'writer_without_reader')
            names(spec['recovery'], 'semantic_recovery')
            need(spec['migration_id'] is None or (isinstance(spec['migration_id'], str) and CAPABILITY.fullmatch(spec['migration_id'])), 'semantic_migration')
    return value


def validate_requirements(value):
    need(isinstance(value, dict) and set(value) == {'schema', 'domains'}, 'requirements_fields')
    need(value['schema'] == 'climax.recovery-requirements/1', 'requirements_schema')
    need(isinstance(value['domains'], dict) and 0 < len(value['domains']) <= 32, 'requirements_domains')
    for domain, spec in value['domains'].items():
        need(isinstance(domain, str) and re.fullmatch(r'[a-z][a-z0-9_-]{0,63}', domain), 'requirements_domain')
        need(isinstance(spec, dict) and set(spec) == {'store_format', 'history', 'enabled_writes', 'recovery'}, 'requirements_domain_fields')
        need(isinstance(spec['store_format'], str) and CAPABILITY.fullmatch(spec['store_format']), 'requirements_store_format')
        for field in ['history', 'enabled_writes', 'recovery']:
            names(spec[field], 'requirements_' + field)
    return value


def require_current(policy, requirements):
    """Check one current image without inventing fallback or admission evidence.

    Fresh-domain absence and real-process qualification are lifecycle checks.
    This same check can describe a later selection with rollback unavailable;
    it does not permit unreadable existing history or missing recovery verbs.
    """
    validate_policy(policy, allow_legacy=False)
    need(policy['schema'] == V3, 'current_compatibility_required')
    validate_requirements(requirements)
    need(set(policy['domains']) == set(requirements['domains']), 'semantic_domain_coverage')
    for domain, requirement in requirements['domains'].items():
        spec = policy['domains'][domain]
        need(spec['store_format'] == requirement['store_format'], 'incompatible_store_format:' + domain)
        readable = set(spec['reads'])
        need(set(requirement['history']) <= readable, 'unreadable_history:' + domain)
        need(set(spec['writes']) | set(requirement['enabled_writes']) <= readable, 'unreadable_new_write:' + domain)
        need(set(requirement['enabled_writes']) <= set(spec['writes']), 'unwritable_enabled_capability:' + domain)
        need(set(requirement['recovery']) <= set(spec['recovery']), 'unsupported_recovery:' + domain)
    return {'schema': 'climax.semantic-current-check/1', 'domains': sorted(requirements['domains']),
            'compatible': True, 'fallback': None, 'rollback_available': False, 'activation_authorized': False}


def lifecycle_required_writes(policy, requirements):
    """Retain existing authority and add only the installed runtime's prerequisites.

    Advertising a capability does not activate it. In particular an old active
    tuple can predate completion funding and output collection while selecting
    binaries which require both. This calculation is not an activation and must
    still pass native owner/history, qualification and fallback checks.
    """
    validate_policy(policy, allow_legacy=False)
    validate_requirements(requirements)
    need(policy['schema'] == V3 and set(policy['domains']) == set(requirements['domains']),
         'semantic_domain_coverage')
    required = {'broker': {'broker.completion-capacity/1', 'broker.output-collection/1'},
                'supervisor': {'supervisor.completion-capacity/1'}}
    # Management-only installs must not gain execution writes. Retiring a
    # no-permit exclusion also needs the fence-preserving checkpoint writer.
    supervisor = requirements['domains'].get('supervisor', {})
    if 'supervisor.native-execution/2' in supervisor.get('enabled_writes', ()):
        for cap in ('supervisor.birth-exclusion/1', 'supervisor.principal-exclusion/1'):
            if cap in policy['domains']['supervisor']['writes']:
                required['supervisor'].add(cap)
        if 'supervisor.principal-exclusion/1' in required['supervisor']:
            required['supervisor'].add('supervisor.fenced-retirement/2')
    if 'authority' in policy['domains']:
        required['authority'] = AUTHORITY_STORAGE_WRITES
    if 'supervisor.native-execution/2' in supervisor.get('enabled_writes', ()):
        domains = ('authority', 'broker')
        capable = [d for d in domains if 'managed-files/1' in policy['domains'].get(d, {}).get('writes', ())]
        need(len(capable) in (0, 2), 'file_capability_pair')
        for domain in capable:
            required[domain] = required[domain] | {'managed-files/1'}
    if policy['domains'].get('broker', {}).get('store_format') == 'climax.broker-store/2':
        required['broker'].add('broker.checkpoint/1')
    result = {}
    for domain, row in requirements['domains'].items():
        selected = set(row['enabled_writes']) | required.get(domain, set())
        need(selected <= set(policy['domains'][domain]['writes']),
             'lifecycle_capability_unavailable:' + domain)
        result[domain] = sorted(selected)
    need(set(required) <= set(result), 'lifecycle_native_domains_required')
    return result


def require_pair(candidate, fallback, requirements):
    """Prove set containment only; callers still need real reader/fault tests."""
    validate_policy(candidate, allow_legacy=False)
    validate_policy(fallback, allow_legacy=False)
    need(candidate['schema'] == fallback['schema'], 'compatibility_schema_mismatch')
    validate_requirements(requirements)
    # A new writer cannot hide a domain by omitting it from owner requirements.
    need(set(candidate['domains']) == set(fallback['domains']) == set(requirements['domains']), 'semantic_domain_coverage')
    for domain, requirement in requirements['domains'].items():
        c, f = candidate['domains'][domain], fallback['domains'][domain]
        need(c['store_format'] == f['store_format'] == requirement['store_format'], 'incompatible_store_format:' + domain)
        common = set(c['reads']) & set(f['reads'])
        need(set(requirement['history']) <= common, 'unreadable_history:' + domain)
        # Test every advertised write, not only the caller's current feature set.
        need(set(c['writes']) | set(f['writes']) | set(requirement['enabled_writes']) <= common, 'unreadable_new_write:' + domain)
        need(set(requirement['enabled_writes']) <= set(c['writes']) & set(f['writes']), 'unwritable_enabled_capability:' + domain)
        need(set(requirement['recovery']) <= set(c['recovery']) & set(f['recovery']), 'unsupported_recovery:' + domain)
    return {'schema': 'climax.semantic-pair-check/1', 'domains': sorted(requirements['domains']), 'compatible': True}


def capability_arguments(domain, store_format):
    """Closed format query; the legacy default is unchanged."""
    if domain != 'broker' or store_format == 'climax.broker-store/1':
        return ['--reader-capabilities']
    need(store_format == 'climax.broker-store/2', 'native_capability_format')
    return ['--reader-capabilities', '--store-format', store_format]


def require_native_capabilities(policy, domain, proof):
    """Bind an advertised domain to the selected binary's compiled capabilities."""
    validate_policy(policy, allow_legacy=False)
    need(domain in policy['domains'], 'native_capability_domain')
    need(isinstance(proof, dict) and set(proof) == {'schema', 'domain', 'store_format', 'reads', 'writes', 'recovery'}, 'native_capability_fields')
    need(proof['schema'] == 'climax.reader-capabilities/1' and proof['domain'] == domain, 'native_capability_domain')
    spec = policy['domains'][domain]
    need(proof['store_format'] == spec['store_format'], 'native_capability_format')
    for field in ['reads', 'writes', 'recovery']:
        need(names(proof[field], 'native_capability_' + field) == set(spec[field]), 'native_capability_mismatch:' + domain + ':' + field)
    return proof
