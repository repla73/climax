"""Common private-release inventory and compiled semantic binding for builders."""
import json
from pathlib import Path
import stat

from release_closure import canonical,digest,file_digest,compiled_capabilities,NATIVE,ROOT_READABLE,regular,package_entries
from release_compatibility import V3,need,validate_policy,require_native_capabilities,names


def inventory(package, layout=None):
    rows = []
    for path in sorted(map(Path, package_entries(package))):
        need(not path.is_symlink(), 'release_symlink')
        if path.is_dir():
            path.chmod(0o755 if layout == ROOT_READABLE else 0o700)
            continue
        info = path.stat()
        need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, 'release_nonregular')
        mode = (0o555 if info.st_mode & 0o111 else 0o444) if layout == ROOT_READABLE else (0o500 if info.st_mode & 0o111 else 0o400)
        path.chmod(mode)
        checksum = file_digest(path, info.st_size)
        rows.append({'path': path.relative_to(package).as_posix(), 'mode': mode,
                     'bytes': info.st_size, 'sha256': checksum})
    return rows



def selected_compatibility(source, store_format):
    """Select one exact source declaration, never generate a third policy."""
    need(store_format in ['climax.broker-store/1','climax.broker-store/2'], 'build_storage_profile')
    name = 'compatibility-checkpoint.json' if store_format == 'climax.broker-store/2' else 'compatibility.json'
    raw = (Path(source)/'tools/climax/production'/name).read_bytes()
    policy = validate_policy(json.loads(raw), allow_legacy=False)
    need(policy['schema'] == V3 and policy['domains']['broker']['store_format'] == store_format,
         'build_storage_profile')
    return raw


def bind_compiled_capabilities(package):
    """Verify advertised metadata without changing the compiled policy bytes.

    New capabilities must be declared in the source policy before compilation.
    Semantic/fallback qualification remains separate from this metadata check.
    """
    package=Path(package);path=package/'compatibility.json';original=path.read_bytes()
    policy=validate_policy(json.loads(original),allow_legacy=False)
    need(policy['schema']==V3,'current_compatibility_required')
    need(set(policy['domains'])==set(NATIVE),'native_capability_domains')
    images={domain:file_digest(regular(package,name)[0]) for domain,name in NATIVE.items()}
    reports={};frames={}
    for domain,spec in policy['domains'].items():
        query={'store_format':spec['store_format']} if domain=='broker' and spec['store_format']!='climax.broker-store/1' else {}
        received=compiled_capabilities(package/NATIVE[domain],include_raw=True,**query);report=received['response']
        need(file_digest(regular(package,NATIVE[domain])[0])==images[domain],'native_capability_image_changed')
        need(isinstance(report,dict) and set(report)=={'schema','domain','store_format','reads','writes','recovery'},'native_capability_fields')
        need(report['schema']=='climax.reader-capabilities/1' and report['domain']==domain,'native_capability_domain')
        need(report['store_format']==spec['store_format'],'native_capability_format')
        for field in ['reads','writes','recovery']:
            actual=names(report[field],'native_capability_'+field)
            need(set(spec[field])<=actual,'compiled_historical_capability_lost')
            need(actual<=set(spec[field]),'compiled_unreviewed_capability')
        require_native_capabilities(policy,domain,report);reports[domain]=report
        frames[domain]=bytes.fromhex(received['frame_hex'])
    # All domains validate before any receipt is published. Keep the original
    # array order and raw bytes: native consumers bind both JSON and its digest.
    need(all(file_digest(regular(package,name)[0])==images[domain] for domain,name in NATIVE.items()),'native_capability_image_changed')
    raw_paths={}
    for domain,raw in frames.items():
        name='provenance/'+domain+'-reader-capabilities.frame';(package/name).write_bytes(raw)
        raw_paths[domain]={'path':name,'sha256':digest(raw)}
    proof={'schema':'climax.compiled-release-capabilities/1','domains':reports,'raw_responses':raw_paths,
           'images':images,
           'template_policy_sha256':digest(original),'policy_sha256':digest(original),
           'qualification':'advertised_metadata_only; independent semantic and retained-pair qualification required'}
    (package/'provenance/compiled-capabilities.json').write_bytes(canonical(proof))
    return proof
