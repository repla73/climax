"""Copy notices from the already archive-verified Cargo source closure.

Some published archives omit their upstream license files. Such omissions need
reviewed, exact-version supplements; a declared SPDX expression alone is never
substituted for the original notice bytes. Collection is entirely offline.
"""
import json
from pathlib import Path
import re
import shutil
import tomllib

from release_closure import canonical, digest
from release_compatibility import need


def supplements(source):
    path=Path(source)/'tools/climax/production/native-notices/supplements.json'
    if not path.exists():return {},None
    need(not path.is_symlink(),'native_notice_supplement')
    raw=path.read_bytes();value=json.loads(raw)
    need(set(value)=={'schema','packages'} and value['schema']=='climax.native-notice-supplements/1'
         and isinstance(value['packages'],list),'native_notice_supplement')
    entries={}
    for row in value['packages']:
        need(set(row)=={'name','version','crate_sha256','license','repository','revision','path_in_vcs','notices'},
             'native_notice_supplement')
        key=(row['name'],row['version'])
        need(key not in entries and re.fullmatch(r'[a-zA-Z0-9_-]+',row['name'])
             and re.fullmatch(r'[a-zA-Z0-9.+_-]+',row['version'])
             and re.fullmatch(r'[0-9a-f]{64}',row['crate_sha256'])
             and re.fullmatch(r'[0-9a-f]{40}',row['revision'])
             and isinstance(row['license'],str) and row['license']
             and isinstance(row['repository'],str) and row['repository'].startswith('https://')
             and isinstance(row['path_in_vcs'],str) and isinstance(row['notices'],list) and row['notices'],
             'native_notice_supplement')
        entries[key]=row
    return entries,digest(raw)


def supplement_notices(source, package, root, out, entry, metadata, supplement, manifest_sha256):
    """Bind reviewed upstream originals to the exact already-verified archive."""
    need(supplement is not None,'native_notice_unresolved:'+entry['name']+'-'+entry['version'])
    need(supplement['crate_sha256']==entry['checksum']
         and supplement['license']==metadata.get('license')
         and supplement['repository']==metadata.get('repository'),'native_notice_supplement')
    vcs_path=root/'.cargo_vcs_info.json'
    need(vcs_path.is_file() and not vcs_path.is_symlink(),'native_notice_supplement')
    vcs=json.loads(vcs_path.read_bytes())
    need(vcs.get('git',{}).get('sha1')==supplement['revision']
         and vcs.get('path_in_vcs')==supplement['path_in_vcs'],'native_notice_supplement')
    base=Path(source)/'tools/climax/production/native-notices'
    folder=base/(entry['name']+'-'+entry['version'])
    need(not base.is_symlink() and not folder.is_symlink(),'native_notice_supplement')
    notices=[];seen=set();verified=[]
    # Verify every byte before copying any supplement for this dependency.
    for row in supplement['notices']:
        need(set(row)=={'file','sha256','upstream_path'} and isinstance(row['file'],str)
             and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*',row['file'])
             and re.match(r'^(license|licence|copying|notice|unlicense)',row['file'],re.I)
             and row['file'] not in seen and re.fullmatch(r'[0-9a-f]{64}',row['sha256'])
             and isinstance(row['upstream_path'],str) and row['upstream_path']
             and not Path(row['upstream_path']).is_absolute()
             and '..' not in Path(row['upstream_path']).parts,'native_notice_supplement')
        seen.add(row['file']);path=folder/row['file']
        need(path.is_file() and not path.is_symlink(),'native_notice_supplement')
        raw=path.read_bytes();need(raw and digest(raw)==row['sha256'],'native_notice_supplement')
        verified.append((row['file'],raw))
    for name,raw in verified:
        dest=out/name;dest.write_bytes(raw);notices.append(dest.relative_to(package).as_posix())
    provenance=out/'supplement.json'
    provenance.write_bytes(canonical({'schema':'climax.native-notice-supplement/1',
        'manifest_sha256':manifest_sha256,'upstream':supplement}))
    return notices,provenance.relative_to(package).as_posix()


def collect(source, cargo_home, package, metadata):
    lock=tomllib.loads((Path(source)/'Cargo.lock').read_text())
    supplemental,manifest_sha256=supplements(source)
    nodes={row['id']:row for row in metadata['resolve']['nodes']}
    packages={row['id']:row for row in metadata['packages']}
    selected={row['id'] for row in metadata['packages'] if row['name'] in
              ['climax-broker','climax-supervisor','climax-coordinator','climax-helper']}
    need(len(selected)==4,'native_notice_roots')
    pending=list(selected)
    while pending:
        for row in nodes[pending.pop()]['deps']:
            if any(kind['kind']!='dev' for kind in row['dep_kinds']) and row['pkg'] not in selected:
                selected.add(row['pkg']);pending.append(row['pkg'])
    selected={(packages[key]['name'],packages[key]['version']) for key in selected if packages[key]['source']}
    destination=Path(package)/'licenses/native';destination.mkdir(parents=True,exist_ok=False)
    rows=[]
    for entry in lock['package']:
        if not entry.get('source') or (entry['name'],entry['version']) not in selected:continue
        name=entry['name']+'-'+entry['version']
        roots=list((Path(cargo_home)/'registry/src').glob('*/'+name));need(len(roots)==1,'cargo_notice_source')
        root=roots[0];metadata=tomllib.loads((root/'Cargo.toml').read_text())['package']
        notices=[];out=destination/name;out.mkdir()
        for path in sorted(root.iterdir()):
            if re.match(r'^(license|licence|copying|notice|unlicense)',path.name,re.I):
                for member in sorted(path.rglob('*')) if path.is_dir() else [path]:
                    if not member.is_file():continue
                    need(not member.is_symlink(),'cargo_notice_symlink')
                    dest=out/member.relative_to(root);dest.parent.mkdir(parents=True,exist_ok=True)
                    shutil.copyfile(member,dest);notices.append(dest.relative_to(package).as_posix())
        need(metadata.get('license'),'native_notice_unresolved:'+name)
        supplement=None
        if not notices:
            notices,supplement=supplement_notices(source,package,root,out,entry,metadata,
                supplemental.get((entry['name'],entry['version'])),manifest_sha256)
        shutil.copyfile(root/'Cargo.toml',out/'Cargo.toml')
        row={'name':entry['name'],'version':entry['version'],'license':metadata['license'],
            'crate_sha256':entry['checksum'],'notices':notices}
        if supplement is not None:row['supplement']=supplement
        rows.append(row)
    proof={'schema':'climax.native-dependency-notices/1','scope':'selected-platform-normal-and-build-dependency-closure','packages':rows}
    (Path(package)/'provenance/native-dependencies.json').write_bytes(canonical(proof))
    return proof
