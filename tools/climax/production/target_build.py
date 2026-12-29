"""Capture and verify native target inputs; never qualifies or installs a release.

Run capture only on the actual selected target after acquiring reviewed official
archives and building SQLite there. The reviewed specification distinguishes
recursive header/compiler resources from direct library-search membership and
explicit files. Capture is a measurement, not source-authentication or acceptance
of that specification. It is not a general filesystem-access sandbox.
"""
import argparse
from collections import deque
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import tempfile
import urllib.parse

from platform_contract import canonical, digest, need, target, require_host, REGISTRY_SHA256

SCHEMA = 'climax.native-target-build-inputs/2'
ROOTS = {'rust', 'node', 'sqlite'}
TOOLS = {'compiler', 'archiver', 'assembler', 'linker', 'readelf'}
LOCK_FIELDS = {'schema', 'target', 'qualification', 'registry_sha256', 'runtime_lock_sha256',
               'sqlite_source_sha256', 'rust_version', 'node_version', 'tools', 'trees',
               'search_directories', 'system_files', 'files',
               'official_archives', 'host', 'sqlite', 'cargo_jobs'}
HEX = re.compile('[0-9a-f]{64}')


def file_digest(path):
    from hashlib import sha256
    value = sha256()
    with Path(path).open('rb') as source:
        while data := source.read(1024 * 1024):
            value.update(data)
    return value.hexdigest()


def absolute(path):
    path = Path(path)
    need(path.is_absolute() and '..' not in path.parts and '\x00' not in str(path), 'target_input_path')
    return path


def resolved(row, roots):
    need(row['root'] in ROOTS | {'system'}, 'target_input_root')
    if row['root'] == 'system':
        return absolute(row['path'])
    relative = Path(row['path'])
    need(not relative.is_absolute() and '..' not in relative.parts and str(relative) == row['path'], 'target_input_path')
    return absolute(roots[row['root']]) / relative


def system_scopes(trees, search_directories, system_files):
    """Scopes are reviewed canonical paths, never inferred from a link target."""
    result = []
    for values in (trees, search_directories, system_files):
        need(isinstance(values, list) and all(isinstance(value, str) for value in values)
             and len(values) == len(set(values)), 'target_system_scopes')
        paths = [absolute(value) for value in values]
        need(all(str(path) == value and path == path.resolve() for path, value in zip(paths, values)), 'target_system_scope_alias')
        result.append(paths)
    return result


def covered(path, trees, directories=(), files=(), *, directory=False):
    """A shallow directory admits itself/direct files, never a nested subtree."""
    path = path.resolve()
    return (any(path.is_relative_to(base) for base in trees)
            or (path in directories if directory else path.parent in directories or path in files))


def tree_members(base):
    # Path.rglob can suppress traversal errors. A captured resource tree must
    # fail if unreadable, rather than silently attest an incomplete inventory.
    def failed(error):
        raise error
    for directory, names, files in os.walk(base, followlinks=False, onerror=failed):
        for name in sorted(names + files):
            path = Path(directory)/name
            if not path.is_dir() or path.is_symlink():
                yield path


def system_custody(path, info):
    # Symlink permission bits are normally 0777 and do not grant write access.
    # Its owner and every actual containing/resolved directory are checked.
    need(info.st_uid == 0 and (stat.S_ISLNK(info.st_mode) or not info.st_mode & 0o022),
         'target_input_custody:' + str(path))


def reference(path, observe=lambda path, info: None):
    """Resolve one finite reference, retaining all file/directory link hops.

    Resolving a directory component does not admit its contents. Missing ends
    remain explicit dangling references; cycles and special files fail closed.
    """
    spelling = os.fspath(path)
    path = Path(spelling)
    need(path.is_absolute(), 'target_input_path')
    current = Path('/'); pending = deque(spelling.split('/')[1:]); hops = []; states = set()
    observe(current, current.lstat())
    while pending:
        part = pending.popleft()
        if part in ('', '.'):
            continue
        if part == '..':
            current = current.parent
            continue
        current /= part
        try:
            info = current.lstat()
        except FileNotFoundError:
            observe(current, None)
            return Path(os.path.normpath(str(current.joinpath(*pending)))), None, hops
        observe(current, info)
        if stat.S_ISLNK(info.st_mode):
            state = (current, tuple(pending))
            need(state not in states and len(hops) < 40, 'target_input_link_cycle:' + str(path))
            states.add(state)
            link = os.readlink(current); hops.append((current, link))
            # Keep trailing '/' and '/.': a preceding component must really be
            # a directory. Path.parts would erase that kernel path requirement.
            absolute_link = link.startswith('/')
            current = Path('/') if absolute_link else current.parent
            pending.extendleft(reversed(link.split('/')[1:] if absolute_link else link.split('/')))
        else:
            need(stat.S_ISDIR(info.st_mode) if pending else stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode),
                 'target_input_nonregular:' + str(current))
    return current, current.lstat(), hops


def inventory(trees, tools, roots, search_directories, system_files, *, host=None):
    """Pin reviewed seeds and their finite exact-file reference closure.

    A system file alias adds its hops and terminal bytes, never a search root or
    destination subtree. Private archive escapes and directory-member aliases
    retain their separately inventoried scope requirement.
    """
    need(set(roots) == ROOTS, 'target_roots')
    paths = {}; observations = {}; hashes = {}; completed = set()
    recursive, direct, explicit = system_scopes(trees, search_directories, system_files)
    private = [absolute(value) for value in roots.values()]
    need(all(path == path.resolve() for path in private), 'target_root_directory')
    admitted_roots = private + recursive

    def identity(info):
        return None if info is None else (info.st_dev, info.st_ino, info.st_mode, info.st_uid,
            info.st_gid, info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_nlink)

    def observe(path, info):
        value = identity(info)
        need(path not in observations or observations[path] == value, 'target_input_changed:' + str(path))
        observations[path] = value

    def system_observe(path, info):
        if info is not None:
            system_custody(path, info)
        observe(path, info)

    def hash_regular(path, info):
        observe(path, info)
        if path not in hashes:
            from hashlib import sha256
            # NONBLOCK avoids waiting on a special file substituted after the
            # type check; it has no effect on an ordinary regular-file read.
            with os.fdopen(os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as source:
                held = os.fstat(source.fileno())
                need(stat.S_ISREG(held.st_mode) and identity(held) == identity(info), 'target_input_changed:' + str(path))
                value = sha256()
                while data := source.read(1024 * 1024):
                    value.update(data)
                need(identity(os.fstat(source.fileno())) == identity(held), 'target_input_changed:' + str(path))
            hashes[path] = value.hexdigest()
        return hashes[path]

    def row(path, root, base, terminal, info):
        link = os.readlink(path) if path.is_symlink() else None
        directory = info is not None and stat.S_ISDIR(info.st_mode)
        dangling = info is None
        need(link is not None or not directory and not dangling, 'target_input_nonregular:' + str(path))
        name = str(path) if base is None else path.relative_to(base).as_posix()
        value = {'root': root, 'path': name, 'sha256': digest(link.encode()) if directory or dangling else hash_regular(terminal, info),
               'kind': 'directory_symlink' if directory else 'dangling_symlink' if dangling else 'file',
               'symlink': link, 'resolved': str(terminal) if link is not None else None}
        key = (root, name)
        need(key not in paths or paths[key] == value, 'target_input_collision')
        paths[key] = value

    def add_private(path, root, base):
        terminal, info, hops = reference(path, observe)
        directory = info is not None and stat.S_ISDIR(info.st_mode)
        if hops:
            # Archive references do not inherit the system seed expansion rule.
            need(covered(terminal, admitted_roots, () if directory else direct,
                         () if directory else explicit)
                 and all(any(hop.is_relative_to(parent) for parent in admitted_roots)
                         or hop.parent in direct or hop in explicit for hop, _ in hops),
                 'target_input_external_link:' + str(path))
        row(path, root, base, terminal, info)

    def add_system(path, *, seed=True):
        terminal, info, hops = reference(path, system_observe)
        directory = info is not None and stat.S_ISDIR(info.st_mode)
        if seed and directory:
            # Directory members still need an independently walked subtree.
            # A component alias used to reach one exact file does not walk it.
            need(covered(terminal, admitted_roots), 'target_input_external_link:' + str(path))
        row(path, 'system', None, terminal, info)
        if info is not None and stat.S_ISREG(info.st_mode):
            row(terminal, 'system', None, terminal, info)
        if path in completed:
            return
        completed.add(path)
        for hop, _ in hops:
            if hop not in completed:
                add_system(hop, seed=False)

    for root in sorted(ROOTS):
        base = absolute(roots[root])
        need(base.is_dir() and not base.is_symlink(), 'target_root_directory')
        for path in tree_members(base):
            add_private(path, root, base)
    for base in recursive:
        need(base.is_dir(), 'target_system_tree')
        reference(base, system_observe)
        for path in tree_members(base):
            add_system(path)
    for base in direct:
        need(not base.is_symlink() and (not base.exists() or base.is_dir()), 'target_search_directory')
        reference(base, system_observe)
        # Some default search directories do not exist. Bind their absence too;
        # creating even an empty directory changes the captured input receipt.
        kind = 'search_directory' if base.is_dir() else 'absent_search_directory'
        paths[('system', str(base))] = {'root': 'system', 'path': str(base),
            'sha256': digest(kind.encode()), 'kind': kind, 'symlink': None, 'resolved': None}
        if base.is_dir():
            for path in sorted(base.iterdir()):
                if not path.is_dir() or path.is_symlink():
                    add_system(path)
    for path in explicit:
        need(path.is_file() and not path.is_symlink(), 'target_system_file')
        add_system(path)
    for name in sorted(set(tools.values())):
        add_system(absolute(name))
    if host is not None:
        # GCC/ld can spell the reviewed /usr/lib search scope as /lib. Pin those
        # directory-component aliases too, but only after the existing scope
        # validator accepts their destination. No destination is walked here.
        for path in require_search_scopes(host, recursive, direct):
            _, info, hops = reference(path, system_observe)
            need(info is None or stat.S_ISDIR(info.st_mode), 'target_search_directory')
            for hop, _ in hops:
                add_system(hop, seed=False)
    for path, expected in observations.items():
        try:
            current = path.lstat()
        except FileNotFoundError:
            current = None
        need(identity(current) == expected, 'target_input_changed:' + str(path))
    return [paths[key] for key in sorted(paths)]


def clean_env(roots):
    return {'PATH': str(absolute(roots['rust'])/'bin') + ':' + str(absolute(roots['node'])/'bin') + ':/usr/bin:/bin',
            'LANG': 'C', 'LC_ALL': 'C', 'SOURCE_DATE_EPOCH': '315532800'}


def command(argv, roots, *, stderr=False, **kwargs):
    result = subprocess.run([str(word) for word in argv], check=True, env=clean_env(roots),
                            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120, **kwargs)
    return (result.stdout, result.stderr) if stderr else result.stdout.strip()


def header_search(stdout, stderr):
    start = '#include <...> search starts here:'
    end = 'End of search list.'
    need(stderr.count(start) == 1 and stderr.count(end) == 1, 'target_header_search')
    section = stderr.split(start, 1)[1].split(end, 1)[0]
    directories = [line.strip() for line in section.splitlines() if line.strip()]
    need(directories and all(Path(name).is_absolute() for name in directories), 'target_header_search')
    observed = sorted(set(re.findall(r'^# [0-9]+ "([^"\n]+)"', stdout, re.MULTILINE)) - {'/dev/null', '<built-in>', '<command-line>'})
    need(all(Path(name).is_absolute() for name in observed), 'target_header_input')
    return {'directories': directories, 'inputs': observed}


def linker_search(output):
    names = re.findall(r'SEARCH_DIR\("([^"\n]+)"\)', output)
    need(names and len(names) == output.count('SEARCH_DIR'), 'target_linker_search')
    # Native GNU ld uses '=' for paths relative to its default '/' sysroot.
    # Cross/sysroot builds are outside these native target profiles.
    names = [name.removeprefix('=') for name in names]
    need(all(Path(name).is_absolute() for name in names), 'target_linker_search')
    return names


def loader_paths(output):
    """Remove ASLR addresses, preserving every path reported by trusted ldd."""
    paths = []
    for line in output.splitlines():
        line = line.strip()
        if re.fullmatch(r'linux-vdso\.so\.1 \(0x[0-9a-f]+\)', line):
            continue
        match = re.fullmatch(r'(?:\S+ => )?(/\S+) \(0x[0-9a-f]+\)', line)
        need(match is not None, 'target_loader_report')
        paths.append(match.group(1))
    need(paths, 'target_loader_report')
    return sorted(set(paths))


def runtime_images(tools, roots, programs):
    names = [*tools.values(), *programs.values(),
             str(Path(roots['rust'])/'bin/rustc'), str(Path(roots['rust'])/'bin/cargo'),
             str(Path(roots['node'])/'bin/node')]
    return sorted({str(absolute(name).resolve()) for name in names})


def host_measurement(tools, roots):
    compiler = tools['compiler']
    programs = {}
    for name in ('cc1', 'collect2', 'as', 'ld'):
        value = command([compiler, '-print-prog-name=' + name], roots)
        if not Path(value).is_absolute():
            need(value == name, 'target_compiler_program')
            value = shutil.which(value, path=clean_env(roots)['PATH'])
        need(value is not None, 'target_compiler_program')
        programs[name] = value
    return {'system': platform.system(), 'machine': platform.machine(), 'libc': list(platform.libc_ver()),
            'os_release_sha256': file_digest('/etc/os-release'),
            'versions': {name: command([path, '--version'], roots) for name, path in tools.items()},
            'compiler_search': command([compiler, '-print-search-dirs'], roots),
            'compiler_machine': command([compiler, '-dumpmachine'], roots),
            'compiler_sysroot': command([compiler, '-print-sysroot'], roots),
            'linker_sysroot': command([tools['linker'], '--print-sysroot'], roots),
            'compiler_programs': programs,
            'compiler_resources': {name: command([compiler, '-print-file-name=' + name], roots)
                                   for name in ('liblto_plugin.so', 'libgcc.a', 'crtbegin.o', 'crti.o')},
            'headers': header_search(*command([compiler, '-E', '-v', '-x', 'c', '/dev/null'], roots, stderr=True)),
            'linker_search': linker_search(command([tools['linker'], '--verbose'], roots)),
            'loader_tool': '/usr/bin/ldd',
            'runtime_libraries': {image: loader_paths(command(['/usr/bin/ldd', image], roots))
                                  for image in runtime_images(tools, roots, programs)}}


def require_search_scopes(host, recursive, direct):
    """Validate queried search semantics and return only already-bound paths."""
    references = []
    need(host['compiler_sysroot'] in ('', '/') and host['linker_sysroot'] in ('', '/'), 'target_native_sysroot')
    seen = set()
    for line in host['compiler_search'].splitlines():
        field, separator, names = line.partition(':')
        need(separator and field in {'install', 'libraries', 'programs'} and field not in seen, 'target_compiler_search')
        seen.add(field)
        for name in names.strip().removeprefix('=').split(':'):
            need(name and Path(name).is_absolute(), 'target_compiler_search')
            path = Path(name)
            need(field != 'install' or path.is_dir(), 'target_compiler_install')
            if path.is_dir():
                need(covered(path, recursive, () if field == 'install' else direct, directory=True),
                     'target_compiler_search_unbound:' + str(path))
            if covered(path, recursive, () if field == 'install' else direct, directory=True):
                references.append(path)
    need(seen == {'install', 'libraries', 'programs'}, 'target_compiler_search')
    for name in host['linker_search']:
        path = Path(name)
        need(path.is_absolute(), 'target_linker_search')
        if path.is_dir():
            need(covered(path, recursive, direct, directory=True), 'target_linker_search_unbound:' + name)
        if covered(path, recursive, direct, directory=True):
            references.append(path)
    need(host['linker_search'] and host['headers']['directories'], 'target_search_empty')
    for name in host['headers']['directories']:
        path = Path(name)
        need(path.is_absolute() and path.is_dir() and covered(path, recursive, directory=True), 'target_headers_unbound:' + name)
        references.append(path)
    return references


def require_system_closure(host, trees, search_directories, system_files, tools, roots, files=None):
    recursive, direct, explicit = system_scopes(trees, search_directories, system_files)
    need(set(roots) == ROOTS, 'target_roots')
    private = [absolute(value) for value in roots.values()]
    need(all(path == path.resolve() for path in private), 'target_root_directory')
    need(absolute(host['loader_tool']) in explicit, 'target_loader_tool_unbound')
    require_search_scopes(host, recursive, direct)
    need(set(host['compiler_programs']) == {'cc1', 'collect2', 'as', 'ld'}
         and set(host['compiler_resources']) == {'liblto_plugin.so', 'libgcc.a', 'crtbegin.o', 'crti.o'}, 'target_compiler_resources')
    # Observed compiler/loader files must belong to the exact seeded reference
    # closure. Resolving an unrecorded alias to a recorded file is insufficient.
    if files is None:
        files = inventory(trees, tools, roots, search_directories, system_files, host=host)
    members = {resolved(row, roots): row for row in files}
    def file_member(path):
        if not path.is_absolute():
            return False
        terminal, info, hops = reference(path)
        row = members.get(terminal)
        return (info is not None and stat.S_ISREG(info.st_mode) and row is not None
                and row['kind'] == 'file' and row['symlink'] is None
                and all(hop in members and members[hop]['symlink'] == link for hop, link in hops))
    for name in [*host['compiler_programs'].values(), *host['compiler_resources'].values(), *host['headers']['inputs']]:
        path = Path(name)
        need(file_member(path), 'target_compiler_input_unbound:' + name)
    for program, tool in [('as', 'assembler'), ('ld', 'linker')]:
        need(Path(host['compiler_programs'][program]).resolve() == absolute(tools[tool]).resolve(), 'target_compiler_tool_mismatch:' + program)
    need(set(host['runtime_libraries']) == set(runtime_images(tools, roots, host['compiler_programs'])), 'target_loader_images')
    for names in host['runtime_libraries'].values():
        need(isinstance(names, list) and names, 'target_loader_report')
        for name in names:
            path = Path(name)
            need(file_member(path), 'target_loader_input_unbound:' + name)


SQLITE_PROBE = r'''#include <stdio.h>
#include "sqlite3.h"
int main(void) { puts(sqlite3_libversion()); puts(sqlite3_sourceid());
for (int i=0; sqlite3_compileoption_get(i); ++i) puts(sqlite3_compileoption_get(i)); return 0; }
'''


def sqlite_measurement(source, roots, tools, scratch):
    historical = json.loads((Path(source)/'tools/climax/sqlite.json').read_bytes())
    base = absolute(roots['sqlite'])
    with tempfile.TemporaryDirectory(prefix='sqlite-target-probe-', dir=scratch) as temporary:
        probe = Path(temporary)/'probe.c'; image = Path(temporary)/'probe'
        probe.write_text(SQLITE_PROBE)
        command([tools['compiler'], '-O2', '-I'+str(base/'include'), probe,
                 base/'lib/libsqlite3.a', '-lm', '-ldl', '-lpthread', '-o', image], roots)
        lines = command([image], roots).splitlines()
    need(len(lines) >= 3 and lines[0] == historical['sqlite'] and lines[1] == historical['source_id'], 'target_sqlite_source')
    options = sorted(lines[2:])
    compilers = [item for item in options if item.startswith('COMPILER=')]
    need(len(compilers) == 1 and len(options) == len(set(options)), 'target_sqlite_options')
    # Only the measured compiler identity may differ from the preserved ARM
    # contract. Feature removal or additions require an explicit design change.
    unchanged = lambda values: sorted(item for item in values if not item.startswith('COMPILER='))
    need(unchanged(options) == unchanged(historical['compile_options']), 'target_sqlite_options')
    return {'schema': 'climax.sqlite-target-contract/1', 'sqlite': lines[0], 'source_id': lines[1],
            'compile_options': options, 'source_contract_sha256': file_digest(Path(source)/'tools/climax/sqlite.json'),
            'library_sha256': file_digest(base/'lib/libsqlite3.a'), 'header_sha256': file_digest(base/'include/sqlite3.h')}


def validate_archives(rows, cache=None):
    need(isinstance(rows, list) and rows, 'target_official_archives')
    families = set(); seen = set()
    for row in rows:
        need(isinstance(row, dict) and set(row) == {'family', 'url', 'sha256'} and row['family'] in {'rust','node','sqlite','compiler'}, 'target_archive_fields')
        need(isinstance(row['url'], str), 'target_archive_origin')
        url = urllib.parse.urlparse(row['url'])
        domains = {'rust': {'static.rust-lang.org'}, 'node': {'nodejs.org'}, 'sqlite': {'www.sqlite.org'},
                   'compiler': {'archive.ubuntu.com', 'security.ubuntu.com', 'ports.ubuntu.com', 'snapshot.ubuntu.com'}}
        need(url.scheme == 'https' and url.hostname in domains[row['family']] and not url.username
             and not url.password and not url.fragment and not url.query
             and url.netloc == url.hostname and url.path.startswith('/') and url.path != '/'
             and isinstance(row['sha256'], str) and HEX.fullmatch(row['sha256']), 'target_archive_origin')
        if url.hostname == 'snapshot.ubuntu.com':
            # Exact historical Ubuntu archive snapshots are needed when an
            # installed signed package has aged out of the current indexes.
            # No moving snapshot alias, arbitrary endpoint or escaped path.
            need(re.fullmatch(r'/ubuntu/[0-9]{8}T[0-9]{6}Z/pool/(main|restricted|universe|multiverse)/(?:[A-Za-z0-9_+.-]+/)+[A-Za-z0-9_+.~-]+\.deb', url.path)
                 and not {'.', '..'} & set(url.path.split('/')), 'target_archive_origin')
        need(row['url'] not in seen, 'target_duplicate_archive'); seen.add(row['url'])
        families.add(row['family'])
        if cache is not None:
            path = Path(cache)/row['sha256']
            need(path.is_file() and not path.is_symlink() and file_digest(path) == row['sha256'], 'target_archive_identity')
    need(families == {'rust','node','sqlite','compiler'}, 'target_archive_closure')


def selected_node(name):
    binding = target(name)['runtime_inputs']
    raw = Path(__file__).with_name(binding['file']).read_bytes()
    need(digest(raw) == binding['sha256'], 'target_runtime_lock_changed')
    runtime = json.loads(raw)
    need(runtime['target'] == name, 'target_runtime_lock_changed')
    return runtime['node']


def validate_lock(lock, roots=None):
    need(isinstance(lock, dict) and set(lock) == LOCK_FIELDS and lock['schema'] == SCHEMA
         and lock['qualification'] == 'candidate_inputs_only', 'native_target_build_lock')
    selected = target(lock['target'])
    need(lock['registry_sha256'] == REGISTRY_SHA256 and lock['runtime_lock_sha256'] == selected['runtime_inputs']['sha256'], 'target_lock_contract')
    need(lock['rust_version'] == '1.98.1' and lock['node_version'] == selected_node(lock['target'])['version'], 'target_toolchain_version')
    need(type(lock['cargo_jobs']) is int and 1 <= lock['cargo_jobs'] <= 2, 'target_build_jobs')
    need(set(lock['tools']) == TOOLS and all(absolute(value) for value in lock['tools'].values()), 'target_tools')
    need(isinstance(roots, dict), 'target_roots')
    need(lock['host']['system'] == selected['system'] and lock['host']['machine'] == selected['machine']
         and lock['host']['libc'][0] == selected['libc'] and lock['host']['compiler_machine'] == selected['rust_target'].replace('unknown-', ''), 'target_host_receipt')
    validate_archives(lock['official_archives'])
    node = selected_node(lock['target'])
    need([row for row in lock['official_archives'] if row['family'] == 'node'] ==
         [dict(family='node', url=node['url'], sha256=node['sha256'])], 'target_official_version')
    need(isinstance(lock['files'], list) and lock['files'], 'target_files')
    seen = set()
    for row in lock['files']:
        need(set(row) == {'root','path','sha256','symlink','resolved','kind'} and row['root'] in ROOTS | {'system'}
             and row['kind'] in {'file','directory_symlink','dangling_symlink','search_directory','absent_search_directory'}
             and isinstance(row['sha256'], str) and HEX.fullmatch(row['sha256'])
             and (row['symlink'] is None or isinstance(row['symlink'], str))
             and (row['resolved'] is None if row['symlink'] is None else isinstance(row['resolved'], str) and Path(row['resolved']).is_absolute()), 'target_file')
        key = (row['root'], row['path'])
        resolved(row, roots)
        need(key not in seen, 'target_duplicate_file'); seen.add(key)
    require_system_closure(lock['host'], lock['trees'], lock['search_directories'], lock['system_files'], lock['tools'], roots, lock['files'])
    need({('rust','bin/rustc'), ('rust','bin/cargo'), ('node','bin/node'), ('sqlite','lib/libsqlite3.a'),
          ('sqlite','include/sqlite3.h')} <= seen and {('system', value) for value in lock['tools'].values()} <= seen, 'target_toolchain_incomplete')
    sqlite = lock['sqlite']
    need(sqlite['schema'] == 'climax.sqlite-target-contract/1' and sqlite['source_contract_sha256'] == lock['sqlite_source_sha256'], 'target_sqlite_contract')
    return lock


def require_inventory(expected, observed):
    """Keep exact list equality; explain failure using only bounded metadata.

    Inputs have already passed lock validation or inventory construction. Never
    read files, commands or environment here. Link targets are fingerprinted,
    not printed; paths are bounded and JSON-escaped against log injection.
    """
    if observed == expected:
        return
    before = {(row['root'], row['path']): row for row in expected}
    after = {(row['root'], row['path']): row for row in observed}
    fields = ('kind', 'resolved', 'sha256', 'symlink')
    counts = {'added': 0, 'missing': 0, 'changed': 0}
    samples = []; limit = 8; path_limit = 120

    def fingerprint(value):
        return None if value is None else {
            'sha256': digest(value.encode('utf-8', 'surrogatepass')), 'characters': len(value)}

    def metadata(row):
        return None if row is None else {
            'kind': row['kind'], 'sha256': row['sha256'],
            'symlink': fingerprint(row['symlink']), 'resolved': fingerprint(row['resolved'])}

    for key in sorted(before.keys() | after.keys()):
        old = before.get(key); new = after.get(key)
        if old == new:
            continue
        category = 'added' if old is None else 'missing' if new is None else 'changed'
        counts[category] += 1
        if len(samples) < limit:
            samples.append({'category': category, 'root': key[0],
                'path': key[1][:path_limit], 'path_truncated': len(key[1]) > path_limit,
                'path_sha256': fingerprint(key[1])['sha256'],
                'changed_fields': [field for field in fields if old is not None and new is not None
                                   and old[field] != new[field]],
                'expected': metadata(old), 'observed': metadata(new)})
    total = sum(counts.values())
    detail = {'schema': 'climax.target-inventory-mismatch/1',
              'expected_entries': len(expected), 'observed_entries': len(observed),
              'counts': counts, 'order_only': total == 0,
              'sample_limit': limit, 'omitted': total - len(samples), 'samples': samples}
    error = ValueError('target_toolchain_changed')
    # Keep type, args and str stable for callers. Python 3.11+ also displays
    # these notes in the uncaught build traceback; older Python retains them.
    error.__notes__ = ['Native toolchain inventory differs from the approved lock; '
        'build rejected. Do not replace the lock or accept drift to bypass this check.\n'
        + json.dumps(detail, sort_keys=True, separators=(',', ':'), ensure_ascii=True)]
    raise error


def verify(lock, roots, source, *, runtime_lock=None, scratch=None, probe=True):
    validate_lock(lock, roots)
    require_host(lock['target'])
    need(file_digest(Path(source)/'tools/climax/sqlite.json') == lock['sqlite_source_sha256'], 'target_sqlite_source_changed')
    if runtime_lock is not None:
        need(file_digest(runtime_lock) == lock['runtime_lock_sha256'], 'target_runtime_lock_changed')
    require_inventory(lock['files'], inventory(lock['trees'], lock['tools'], roots,
                      lock['search_directories'], lock['system_files'], host=lock['host']))
    need(file_digest(Path(roots['node'])/'bin/node') == target(lock['target'])['node_image_sha256'],
         'target_toolchain_version')
    need(host_measurement(lock['tools'], roots) == lock['host'], 'target_host_changed')
    need(command([Path(roots['rust'])/'bin/rustc','--version'],roots).startswith('rustc '+lock['rust_version']+' ')
         and ('host: '+target(lock['target'])['rust_target']) in command([Path(roots['rust'])/'bin/rustc','-vV'],roots).splitlines()
         and command([Path(roots['node'])/'bin/node','--version'],roots) == 'v'+lock['node_version'], 'target_toolchain_version')
    if probe:
        need(scratch is not None, 'target_probe_scratch')
        need(sqlite_measurement(source, roots, lock['tools'], scratch) == lock['sqlite'], 'target_sqlite_changed')
    return lock


def capture(spec, roots, source, runtime_lock, archive_cache, scratch):
    required = {'target','tools','trees','search_directories','system_files','official_archives'}
    need(set(spec) in [required, required | {'cargo_jobs'}], 'target_capture_spec')
    spec = {'cargo_jobs': 1, **spec}
    selected = target(spec['target']); require_host(spec['target'])
    need(set(spec['tools']) == TOOLS, 'target_tools')
    validate_archives(spec['official_archives'], archive_cache)
    runtime_raw = Path(runtime_lock).read_bytes(); runtime = json.loads(runtime_raw)
    need(digest(runtime_raw) == selected['runtime_inputs']['sha256'] and runtime['target'] == spec['target'], 'target_runtime_lock_changed')
    historical = json.loads((Path(source)/'tools/climax/sqlite.json').read_bytes())
    need(any(row['family']=='node' and row['url']==runtime['node']['url'] and row['sha256']==runtime['node']['sha256'] for row in spec['official_archives'])
         and any(row['family']=='sqlite' and row['sha256']==historical['archive_sha256'] for row in spec['official_archives']), 'target_official_version')
    need(file_digest(Path(roots['node'])/'bin/node') == selected['node_image_sha256'], 'target_toolchain_version')
    host = host_measurement(spec['tools'], roots)
    files = inventory(spec['trees'], spec['tools'], roots, spec['search_directories'], spec['system_files'], host=host)
    require_system_closure(host, spec['trees'], spec['search_directories'], spec['system_files'], spec['tools'], roots, files)
    lock = {'schema': SCHEMA, 'qualification': 'candidate_inputs_only', 'registry_sha256': REGISTRY_SHA256,
            'runtime_lock_sha256': digest(runtime_raw), 'sqlite_source_sha256': file_digest(Path(source)/'tools/climax/sqlite.json'),
            'rust_version': '1.98.1', 'node_version': runtime['node']['version'], **spec, 'host': host,
            'sqlite': sqlite_measurement(source, roots, spec['tools'], scratch),
            'files': files}
    verify(lock, roots, source, runtime_lock=runtime_lock, scratch=scratch)
    return lock


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['capture','verify'])
    for name in ['source','toolchain-roots','runtime-lock','scratch']:
        parser.add_argument('--'+name, type=Path, required=True)
    parser.add_argument('--input', type=Path, required=True, help='Reviewed capture spec or existing exact lock')
    parser.add_argument('--input-sha256', required=True)
    parser.add_argument('--archive-cache', type=Path)
    parser.add_argument('--out', type=Path)
    args = parser.parse_args()
    raw = args.input.read_bytes(); need(digest(raw)==args.input_sha256, 'target_input_identity')
    roots = json.loads(args.toolchain_roots.read_bytes()); value = json.loads(raw)
    if args.action == 'capture':
        need(args.archive_cache is not None and args.out is not None and not args.out.exists(), 'target_capture_output')
        value = capture(value,roots,args.source,args.runtime_lock,args.archive_cache,args.scratch)
        with args.out.open('xb') as output: output.write(canonical(value))
    else:
        verify(value,roots,args.source,runtime_lock=args.runtime_lock,scratch=args.scratch)
    print(json.dumps({'schema':SCHEMA,'target':value['target'],'sha256':digest(canonical(value)),
                      'files':len(value['files']),'qualification':'candidate_inputs_only'}))


if __name__ == '__main__':
    main()
