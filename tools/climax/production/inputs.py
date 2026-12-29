"""Release-only input verification. No service, authority, or runtime store."""
import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import stat
import tarfile
import tomllib

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location('m15', ROOT/'tools/climax/m15-qualify.py')
m15 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m15)


def need(ok, code):
    if not ok:
        raise ValueError(code)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def archive_members(archive, algorithm, expected):
    need(hashlib.new(algorithm, archive.read_bytes()).hexdigest() == expected, 'archive_integrity_mismatch')
    files = {}
    with tarfile.open(archive, 'r:gz') as tar:
        prefix = None
        for member in tar:
            if prefix is None:
                prefix = member.name.split('/', 1)[0]
            need(prefix not in ['', '.', '..'] and (member.name == prefix or member.name.startswith(prefix+'/')), 'archive_root')
            rel = member.name.removeprefix(prefix+'/')
            need(not Path(rel).is_absolute() and '..' not in Path(rel).parts, 'archive_path')
            if member.isdir():
                continue
            rel = Path(rel).as_posix()
            need(member.isfile(), 'archive_member')
            digest = hashlib.sha256(tar.extractfile(member).read()).hexdigest()
            need(rel not in files or files[rel] == digest, 'archive_member_conflict')
            files[rel] = digest
    need(bool(files), 'archive_empty')
    return files


def files_under(root):
    result = {}
    for path in root.rglob('*'):
        if path.is_symlink():
            raise ValueError('dependency_symlink')
        if path.is_dir():
            continue
        st = path.stat()
        need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1, 'dependency_nonregular')
        result[path.relative_to(root).as_posix()] = sha(path)
    return result


def foreign(package, target=None):
    target = {"os": "linux", "cpu": "arm64", "libc": "glibc"} if target is None else target
    need(set(target) == {"os", "cpu", "libc"} and target["os"] == "linux" and target["cpu"] in ["arm64", "x64"] and target["libc"] == "glibc", "dependency_target")
    def matches(values, target):
        if isinstance(values, str):
            values = [values]
        need(isinstance(values, list) and all(isinstance(v, str) and re.fullmatch(r'!?[A-Za-z0-9_-]+', v) for v in values), 'dependency_platform')
        if values == ['any']:
            return True
        return not values or (target not in [v[1:] for v in values if v.startswith('!')] and
                              (all(v.startswith('!') for v in values) or target in values))
    matched = [matches(package.get(key, []), target[key]) for key in ['os', 'cpu', 'libc']]
    return not all(matched)


def npm_required_locations(lock, target=None):
    """Required locations in the frozen lock; never resolve replacement versions.

    npm's optional platform pruning applies to a dependency branch, not just
    the os/cpu flags on an individual package. Resolve edges at their locked
    node_modules locations; identical names/archives at another location do
    not satisfy them. Supported optional branches remain required build inputs.
    npm can also retain other locked packages when expanding a published
    shrinkwrap. Every present package is authenticated separately below.
    """
    foreign({}, target)  # Validate even a graph with no registry packages.
    need(isinstance(lock, dict) and lock.get('lockfileVersion') == 3, 'dependency_lock_format')
    packages = lock.get('packages')
    need(isinstance(packages, dict) and isinstance(packages.get(''), dict), 'dependency_lock_root')
    name_pattern = r'(?:@[A-Za-z0-9_~.-]+/)?[A-Za-z0-9_~.-]+'

    def name_ok(name):
        return isinstance(name, str) and re.fullmatch(name_pattern, name) is not None and all(p not in ['.', '..', 'node_modules'] for p in name.split('/'))

    def path_ok(path):
        return isinstance(path, str) and bool(path) and not path.startswith('/') and '\\' not in path and '\x00' not in path and all(p not in ['', '.', '..'] for p in path.split('/'))

    workspaces = packages[''].get('workspaces', [])
    need(isinstance(workspaces, list) and all(path_ok(p) and not any(c in p for c in '*?[]{}!') and 'node_modules' not in p.split('/') for p in workspaces), 'dependency_workspaces')
    need(len(set(workspaces)) == len(workspaces) and all(p in packages for p in workspaces), 'dependency_workspaces')
    roots = {'', *workspaces}
    registry, links, parents = set(), {}, {}
    for location, row in packages.items():
        need(isinstance(row, dict), 'dependency_lock_row')
        if location in roots:
            need(not row.get('link'), 'dependency_workspace_link')
            continue
        need(path_ok(location), 'dependency_location')
        marker = location.rfind('node_modules/')
        need(marker == 0 or (marker > 0 and location[marker-1] == '/'), 'dependency_location')
        parent = location[:marker].rstrip('/')
        name = location[marker + len('node_modules/'):]
        need(name_ok(name) and parent in packages, 'dependency_location')
        parents[location] = parent
        if 'link' in row:
            need(row['link'] is True and set(row) == {'link', 'resolved'} and parent == '' and row.get('resolved') in workspaces, 'dependency_workspace_link')
            need(packages[row['resolved']].get('name') == name, 'dependency_workspace_link')
            links[location] = row['resolved']
        else:
            registry.add(location)
        for flag in ['optional', 'dev', 'peer', 'devOptional']:
            need(flag not in row or isinstance(row[flag], bool), 'dependency_lock_flag')
        foreign(row, target)
    need(set(links.values()) == set(workspaces) and len(links) == len(workspaces), 'dependency_workspace_link')
    need(all(parent not in links for parent in parents.values()), 'dependency_link_child')

    def resolve(location, name):
        # Registry nodes use the logical parent package; workspace targets
        # resolve from their real directory and then the project root.
        at = location
        while True:
            candidate = (at + '/' if at else '') + 'node_modules/' + name
            if candidate in packages:
                return candidate
            if not at:
                return None
            at = parents.get(at, '')

    edges, incoming = {}, {location: [] for location in packages}
    for location, row in packages.items():
        if location in links:
            edges[location] = [(links[location], False, True)]
        else:
            declarations = {}
            meta = row.get('peerDependenciesMeta', {})
            need(isinstance(meta, dict) and all(name_ok(n) and isinstance(v, dict) and set(v) <= {'optional'} and ('optional' not in v or isinstance(v['optional'], bool)) for n, v in meta.items()), 'dependency_peer_metadata')
            for kind in ['peerDependencies', 'dependencies', 'optionalDependencies', 'devDependencies']:
                mapping = row.get(kind, {})
                need(isinstance(mapping, dict) and all(name_ok(n) and isinstance(spec, str) and bool(spec) for n, spec in mapping.items()), 'dependency_edges')
                if kind == 'devDependencies' and location not in roots:
                    continue
                for name in mapping:
                    optional = kind == 'optionalDependencies' or (kind == 'peerDependencies' and meta.get(name, {}).get('optional') is True)
                    declarations[name] = (optional, kind == 'peerDependencies' and optional)
            edges[location] = []
            for name, (optional, optional_peer) in declarations.items():
                selected = resolve(location, name)
                # An optional peer is not auto-installed and need not have a
                # lock row. An optional dependency still needs an exact row.
                need(selected is not None or optional_peer, 'dependency_edge_missing:' + location + ':' + name)
                if selected is not None:
                    edges[location].append((selected, optional, not optional_peer))
            if location == '':
                edges[location].extend((link, False, True) for link in links)
        for selected, optional, _ in edges[location]:
            incoming[selected].append((location, optional))

    def reachable(blocked):
        seen, pending = set(), ['']
        while pending:
            location = pending.pop()
            if location not in seen and location not in blocked:
                seen.add(location)
                # A locked optional peer does not by itself cause installation.
                pending.extend(selected for selected, _, installs in edges[location] if installs)
        return seen

    # An unused but well-formed lock row is metadata, not an installed input.
    # Only rooted reachability requires locations. This is not an allowlist for
    # present files: verify_npm authenticates every present locked package.
    blocked = {location for location in registry if foreign(packages[location], target)}
    pending = list(blocked)
    while pending:
        location = pending.pop()
        for parent, optional in incoming[location]:
            if not optional and parent not in blocked:
                blocked.add(parent)
                pending.append(parent)
    need(not roots.intersection(blocked), 'dependency_required_platform')
    return reachable(blocked)


def npm_archive_members(archive, digest, root):
    members = archive_members(archive, 'sha512', digest)
    ignores = [name for name in members if Path(name).name == '.gitignore']
    if not ignores:
        m15.verify_archive(archive, digest, root, None, 'sha512')
        return members
    # npm's pacote extraction renames .gitignore to .npmignore; an explicit
    # .npmignore at that same path wins in either archive order. Derive this
    # mapping from authenticated archive bytes, never from installed contents.
    # Retain M15's duplicate-member check on this mapped path as well.
    with tarfile.open(archive, 'r:gz') as tar:
        names = [entry.name for entry in tar if entry.isfile()]
        need(len(names) == len(set(names)), 'archive_duplicate_member')
    for name in ignores:
        value = members.pop(name)
        members.setdefault(str(Path(name).with_name('.npmignore')), value)
    for name, value in members.items():
        path = root/name
        need(path.is_file() and not path.is_symlink(), 'archive_member_missing')
        need(sha(path) == value, 'archive_payload_substitution:'+name)
    return members


def verify_npm(root, cache, target=None):
    lock = json.loads((root/'package-lock.json').read_text())
    required = npm_required_locations(lock, target)
    expected = {}; packages = []; links = {}
    for location, package in sorted(lock['packages'].items()):
        if 'node_modules/' not in location:
            continue
        if package.get('link'):
            links[location] = package['resolved']
            continue
        if not (root/location).exists():
            need(location not in required and not (root/location).is_symlink(), 'required_package_missing:' + location)
            continue
        need(package['resolved'].startswith('https://registry.npmjs.org/'), 'dependency_source')
        # A published npm-shrinkwrap can omit a child's integrity. Its parent's
        # archive hash authenticates the shrinkwrap, not a separately fetched
        # child payload. Require an exact, independently locked archive here;
        # hasShrinkwrap is never an integrity exemption or a registry fallback.
        integrity = package.get('integrity')
        need(isinstance(integrity, str) and integrity.startswith('sha512-'), 'dependency_integrity')
        try:
            digest_bytes = base64.b64decode(integrity[7:], validate=True)
        except ValueError as exc:
            raise ValueError('dependency_integrity') from exc
        need(len(digest_bytes) == 64, 'dependency_integrity')
        digest = digest_bytes.hex()
        archive = cache/'_cacache/content-v2/sha512'/digest[:2]/digest[2:4]/digest[4:]
        members = npm_archive_members(archive, digest, root/location)
        for path, value in members.items():
            full = location+'/'+path
            need(full not in expected or expected[full] == value, 'overlapping_dependency_payload')
            expected[full] = value
        packages.append(dict(location=location, integrity=package['integrity'], files=len(members), payload_sha256=m15.canonical_sha256(members)))
    actual = {}
    module_roots = [root/'node_modules'] + [root/p/'node_modules' for p in lock['packages'][''].get('workspaces', [])]
    for path in (path for module_root in module_roots for path in module_root.rglob('*')):
        rel = path.relative_to(root).as_posix()
        # npm's launch symlinks and advisory hidden lock are never build inputs:
        # fixed absolute tools and direct package paths are used, with clean env.
        if '/.bin/' in rel or rel.endswith('/node_modules/.bin') or rel == 'node_modules/.bin' or rel == 'node_modules/.package-lock.json':
            continue
        if rel in links:
            need(path.is_symlink() and path.resolve() == (root/links[rel]).resolve(), 'workspace_link')
            continue
        need(not path.is_symlink(), 'dependency_symlink')
        if path.is_dir():
            continue
        need(path.is_file() and path.stat().st_nlink == 1, 'dependency_nonregular')
        actual[rel] = sha(path)
    need(actual == expected, 'dependency_inventory_mismatch')
    need(all((root/p).is_symlink() for p in links), 'workspace_link_missing')
    return dict(packages=packages, files=len(expected), payload_sha256=m15.canonical_sha256(expected), members=expected,
                required_locations=sorted(p for p in required if 'node_modules/' in p))


def verify_cargo(root, home):
    need(not any((home/n).exists() for n in ['config', 'config.toml']), 'ambient_cargo_config')
    need(not any((p/'.cargo'/n).exists() for p in [root, *root.parents] for n in ['config', 'config.toml']), 'ambient_cargo_config')
    records = []
    for package in tomllib.loads((root/'Cargo.lock').read_text())['package']:
        if not package.get('source'):
            continue
        need(package['source'] == 'registry+https://github.com/rust-lang/crates.io-index', 'cargo_source')
        name = package['name']+'-'+package['version']
        archives = list((home/'registry/cache').glob('*/'+name+'.crate'))
        roots = list((home/'registry/src').glob('*/'+name))
        need(len(archives) == len(roots) == 1, 'cargo_cache_missing')
        expected = archive_members(archives[0], 'sha256', package['checksum'])
        actual = files_under(roots[0])
        actual.pop('.cargo-ok', None); actual.pop('.cargo-checksum.json', None)
        need(actual == expected, 'cargo_payload_mismatch')
        metadata = roots[0]/'.cargo-checksum.json'
        if metadata.exists():
            check = json.loads(metadata.read_text())
            need(check['package'] == package['checksum'] and all(expected.get(p) == v for p, v in check['files'].items()), 'cargo_checksum_metadata')
        records.append(dict(package=name, archive_sha256=package['checksum'], files=len(expected), payload_sha256=m15.canonical_sha256(expected)))
    return records
