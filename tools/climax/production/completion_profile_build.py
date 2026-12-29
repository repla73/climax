"""Bind retained native completion evidence into a new immutable build.

This maintainer input is separate from target release qualification. It never
collects a measurement, marks a check passed or changes an existing package.
"""
import json
from pathlib import Path

from release_closure import canonical, digest, regular
from release_compatibility import need


def assemble(package, evidence_path=None, expected_sha256=None, *, platform):
    """Produce an internal recipe from exact reviewed qualification output.

    Optional for unqualified candidate assembly. Production distribution rejects
    a missing profile. Ordinary install/update users never see either input.
    """
    need((evidence_path is None) == (expected_sha256 is None), 'completion_build_evidence_arguments')
    if evidence_path is None:
        return {'completion_profile': 'unavailable', 'qualification': 'not_established'}
    import completion_storage as completion
    from release_delivery import _json
    package = Path(package).absolute()
    evidence_path = Path(evidence_path).absolute()
    completion._digest(expected_sha256)
    path, _ = regular(evidence_path.parent, evidence_path.name, completion.LIMIT // 2)
    raw = path.read_bytes()
    need(digest(raw) == expected_sha256, 'completion_build_evidence_identity')
    evidence = _json(raw)
    need(canonical(evidence) == raw, 'completion_build_evidence_canonical')
    source, _ = regular(package, 'provenance/source.json', 16 * completion.LIMIT)
    source_raw = source.read_bytes(); source_sha = digest(source_raw)
    # A bundled optional helper does not enroll its owner or prove its route.
    # Evidence names the supported owners; each named executable must exist and
    # match. Runtime selection can later omit only an unconfigured admin owner.
    stores = evidence.get('stores') if type(evidence) is dict else None
    need(type(stores) is dict and {'broker', 'supervisor'} <= set(stores)
         <= {'broker', 'supervisor', 'admin'}, 'completion_build_evidence_roles')
    roles = set(stores)
    names = ['bin/climax-workload-launcher'] + [
        'bin/climax-admin-launcher' if role == 'admin' else 'bin/climax-' + role + '-service'
        for role in sorted(roles)]
    images = {}
    for name in names:
        image, _ = regular(package, name)
        images[name] = digest(image.read_bytes())
    reference = {'path': 'provenance/completion-evidence.json', 'sha256': expected_sha256}
    # Copy the actual retained reports/output, with original bytes and path
    # references intact. The runtime resolves those references only through
    # this immutable package index, never through a maintainer's filesystem.
    artifacts = {}
    def read_asset(name, limit):
        path, _ = regular(evidence_path.parent, name, limit)
        raw = path.read_bytes()
        need(name not in artifacts or artifacts[name] == raw, 'completion_build_evidence_changed')
        artifacts[name] = raw
        return raw
    reader = completion.evidence_artifact_reader(evidence, read_asset) if 'native_artifacts' in evidence else None
    import platform_contract
    execution_profile = platform_contract.target(platform)['separated_profile']['ref']
    profile = completion.release_profile_from_evidence(source_sha, images, reference, evidence,
        platform=platform, source=_json(source_raw), execution_profile=execution_profile,
        artifact_reader=reader)
    need(set(profile['stores']) == roles, 'completion_build_evidence_roles')
    policy, _ = regular(package, 'compatibility.json', completion.LIMIT)
    need(json.loads(policy.read_bytes())['domains']['broker']['store_format'] == profile['broker_format'],
         'completion_build_evidence_format')
    destinations = [(package / reference['path'], raw),
                    (package / completion.PROFILE_ASSET, canonical(profile)),
                    *[(package / name, content) for name, content in sorted(artifacts.items())]]
    need(reader is None or set(artifacts) == {row['path'] for row in evidence['native_artifacts']},
         'completion_build_unused_native_artifact')
    need(all(not path.exists() and not path.is_symlink() for path, _ in destinations),
         'completion_build_profile_exists')
    # Both records are candidate build output before its first manifest. Existing
    # packages, external evidence and native build identities are never rewritten.
    for path, content in destinations:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with path.open('xb') as output:
            output.write(content)
        path.chmod(0o400)
    return {'completion_profile': completion.PROFILE_ASSET, 'sha256': digest(canonical(profile)),
            'evidence_sha256': expected_sha256, 'qualification': 'separate_target_evidence_required'}
