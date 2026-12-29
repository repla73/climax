"""Fixed verified-source modules included in the private application wheel."""
import hashlib
import json
from pathlib import Path

FILES = ('provision.py', 'store.py', 'canonical.py')
PLATFORM_FILES = {'platform_contract.py': 'tools/climax/production/platform_contract.py',
                  'linux-targets.json': 'schemas/climax/v1/linux-targets.json'}


def prepare(source):
    source = Path(source)
    destination = source / 'src/arch_gpt/_climax_verity'
    if destination.exists():
        raise ValueError('private_module_destination_exists')
    # Check the entire fixed closure before emitting any generated package.
    inputs = []
    for name in FILES:
        path = source / 'tools/climax/verity' / name
        if not path.is_file() or path.is_symlink():
            raise ValueError('private_module_source_missing:' + name)
        inputs.append((name, path.read_bytes()))
    for name, relative in PLATFORM_FILES.items():
        path = source / relative
        if not path.is_file() or path.is_symlink():
            raise ValueError('private_module_source_missing:' + name)
        inputs.append((name, path.read_bytes()))
    destination.mkdir(mode=0o700)
    (destination / '__init__.py').write_text('"""CLImax material management."""\n')
    rows = []
    for name, raw in inputs:
        (destination / name).write_bytes(raw)
        rows.append({'input': PLATFORM_FILES.get(name, 'tools/climax/verity/' + name), 'output': 'src/arch_gpt/_climax_verity/' + name,
                     'sha256': hashlib.sha256(raw).hexdigest()})
    return {'schema': 'climax.private-wheel-modules/1', 'files': rows,
            'initializer_sha256': hashlib.sha256((destination / '__init__.py').read_bytes()).hexdigest()}


if __name__ == '__main__':
    import sys
    if len(sys.argv) != 2:
        raise SystemExit('source directory required')
    print(json.dumps(prepare(Path(sys.argv[1])), sort_keys=True, separators=(',', ':')))
