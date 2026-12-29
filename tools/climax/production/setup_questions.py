"""Pure guided setup input/review adapter; no account, file or native effects.

The lifecycle controller owns validation against real native policy, measurement,
identities, request/retry IDs and publication. These helpers collect ordinary
choices and explicit consent to a controller-validated review. They do not make
an input trustworthy, derive permissions, or create an approval record.
"""
from __future__ import annotations

from copy import deepcopy
from fractions import Fraction
import hmac
from pathlib import PurePosixPath
import re
import unicodedata


SCHEMA = 'climax.setup-choices/1'
FIELDS = frozenset(('schema', 'operator', 'display_name', 'purpose', 'local_execution',
                   'material_capacity_bytes', 'executables', 'shell_name', 'allow_workspace_write',
                   'timeout_ms', 'cpu_ms', 'memory_bytes', 'pids', 'open_files', 'disk_bytes', 'output_bytes',
                   'authorization_duration_ms'))
CURRENT_SCHEMA = 'climax.setup-choices/2'
CURRENT_FIELDS = (FIELDS - {'authorization_duration_ms'}) | {'authorization_lifetime'}
EXPLICIT_SCHEMA = 'climax.setup-choices/3'
EXPLICIT_FIELDS = CURRENT_FIELDS | {'idle_transport'}
MAX_INTEGER = 9007199254740991
NAME = re.compile(r'[a-z0-9][a-z0-9_-]{0,63}\Z')
LOGIN = re.compile(r'[a-z][a-z0-9_-]{0,31}\Z')
NUMBER = re.compile(r'([0-9]+(?:\.[0-9]+)?)\s*([A-Za-z]*)\Z')
BYTE_UNITS = {'': 1, 'b': 1, 'kib': 1024, 'mib': 1024**2, 'gib': 1024**3}
TIME_UNITS = {'': 1, 'ms': 1, 's': 1000, 'm': 60000, 'h': 3600000, 'd': 86400000}


class SetupInputError(ValueError):
    """A supplied choice or review has invalid syntax; no effects occurred."""


class PortableInputError(SetupInputError):
    """A fixed diagnostic code that cannot contain values from the import."""


class SetupCancelled(Exception):
    """The person declined, interrupted or supplied no required approval."""


def _need(condition, message):
    if not condition:
        raise SetupInputError(message)


def _text(value, label, limit=256):
    _need(isinstance(value, str) and 0 < len(value) <= limit and value == value.strip(),
          f'{label} must be nonempty text without surrounding whitespace.')
    _need(not any(unicodedata.category(c) in ('Cc', 'Cf', 'Cs') for c in value),
          f'{label} cannot contain control or hidden formatting characters.')
    return value


def _path(value, label):
    value = _text(value, label, 4096)
    path = PurePosixPath(value)
    _need(path.is_absolute() and str(path) == value and '..' not in path.parts
          and not value.startswith('//'), f'{label} must be an explicit absolute path without dot components.')
    return value


def _integer(value, label):
    _need(type(value) is int and 1 <= value <= MAX_INTEGER,
          f'{label} must be a positive whole number no greater than {MAX_INTEGER}.')
    return value


def _executables(value):
    _need(isinstance(value, list) and 1 <= len(value) <= 32, 'Choose between 1 and 32 executable files.')
    result, names = [], set()
    for row in value:
        _need(isinstance(row, dict) and set(row) == {'name', 'path', 'role'}, 'Each executable needs a name, path and role.')
        name = row['name']
        _need(isinstance(name, str) and NAME.fullmatch(name) is not None, 'Executable names use lowercase letters, digits, underscores or hyphens (up to 64 characters).')
        _need(name not in names, 'Executable names must be unique.')
        names.add(name)
        _need(row['role'] in ('executable', 'interpreter'), 'Executable role must be executable or interpreter.')
        result.append({'name': name, 'path': _path(row['path'], 'Executable path'), 'role': row['role']})
    return result


def validate_choices(value):
    """Validate only typed input syntax and return a detached plain dict.

    No filesystem, UID, kernel, native ceiling or permission claim is made here.
    The controller must revalidate those facts before effects or consent.
    """
    _need(isinstance(value, dict) and ((value.get('schema') == SCHEMA and set(value) == FIELDS)
          or (value.get('schema') == CURRENT_SCHEMA and set(value) == CURRENT_FIELDS)
          or (value.get('schema') == EXPLICIT_SCHEMA and set(value) == EXPLICIT_FIELDS)),
          'Setup choices have missing or unsupported fields.')
    _need(isinstance(value['operator'], str) and LOGIN.fullmatch(value['operator']) is not None,
          'Operator must be an existing login name using lowercase letters, digits, underscores or hyphens.')
    _text(value['display_name'], 'Display name')
    _need(value['purpose'] in ('production', 'qualification'), 'Purpose must be production or qualification.')
    for key in ('local_execution', 'allow_workspace_write'):
        _need(type(value[key]) is bool, f'{key} must be true or false.')
    rows = _executables(value['executables'])
    _need(isinstance(value['shell_name'], str) and value['shell_name'] in {r['name'] for r in rows if r['role'] == 'interpreter'},
          'Shell must name a selected file with the interpreter role.')
    for key in ('material_capacity_bytes', 'timeout_ms', 'cpu_ms', 'memory_bytes', 'pids', 'open_files', 'disk_bytes', 'output_bytes'):
        _integer(value[key], key)
    lifetime_choice(value)
    if value['schema'] == EXPLICIT_SCHEMA:
        _need(value['idle_transport'] in ('v2', 'legacy'), 'Choose v2 or legacy transport.')
    return deepcopy(value)


def validate_runtime_limits(choices):
    """Limits of the shipped supervisor and the separate Linux workload launcher."""
    for name, label, low, high in (
        ('timeout_ms', 'Elapsed time (ms)', 1, 10000),
        ('cpu_ms', 'CPU time (ms)', 1, 10000),
        ('memory_bytes', 'Address space per process (bytes)', 16777216, 536870912),
        ('pids', 'Tasks including threads', 1, 4096),
        ('open_files', 'Open files per process', 16, 256),
        ('disk_bytes', 'Individual file size (bytes)', 1, 16777216),
        ('output_bytes', 'Output per stream (bytes)', 1, 65536),
    ):
        _need(low <= choices[name] <= high, f'{label} must be between {low} and {high}.')


def lifetime_choice(value):
    """Input duration is not an expiry. The plan freezes its absolute meaning."""
    if 'authorization_duration_ms' in value:
        return {'kind': 'duration', 'duration_ms': _integer(value['authorization_duration_ms'], 'Authorization duration')}
    lifetime = value.get('authorization_lifetime')
    _need(isinstance(lifetime, dict), 'Choose until revoked or a finite authorization duration.')
    if lifetime == {'kind': 'until_revoked'}:
        return deepcopy(lifetime)
    _need(set(lifetime) == {'kind', 'duration_ms'} and lifetime['kind'] == 'duration', 'Unsupported authorization lifetime.')
    _integer(lifetime['duration_ms'], 'Authorization duration')
    return deepcopy(lifetime)


def profile_validity(choices, created_ms):
    selected = lifetime_choice(choices)
    if selected['kind'] == 'until_revoked':
        return selected
    expires = created_ms + selected['duration_ms']
    _integer(expires, 'Authorization expiry')
    return {'kind': 'expires_at', 'expires_ms': expires}


def _answer(input_fn, prompt):
    try:
        answer = input_fn(prompt)
    except (EOFError, KeyboardInterrupt) as exc:
        raise SetupCancelled('Setup paused without approving new effects.') from exc
    _need(isinstance(answer, str), 'Input must be text.')
    return answer.strip()


def _ask(input_fn, output_fn, prompt, parse, default=None):
    suffix = f' [{default}]' if default is not None else ''
    while True:
        value = _answer(input_fn, prompt + suffix + ': ')
        if not value and default is not None:
            value = str(default)
        try:
            return parse(value)
        except SetupInputError as exc:
            output_fn(str(exc))


def _boolean(value):
    if value.lower() in ('y', 'yes'):
        return True
    if value.lower() in ('n', 'no'):
        return False
    raise SetupInputError('Please answer yes or no.')


def _quantity(value, units, label):
    _need(isinstance(value, str) and len(value) <= 64, f'{label} is too long.')
    match = NUMBER.fullmatch(value)
    _need(match is not None and match[2].lower() in units, f'Enter {label} with a supported unit.')
    number = Fraction(match[1]) * units[match[2].lower()]
    _need(number.denominator == 1 and 1 <= number <= MAX_INTEGER,
          f'{label} must be a positive whole quantity.')
    return int(number)


def _quantity_default(value, units):
    if value is None:
        return None
    _integer(value, 'Default limit')
    for unit, multiplier in reversed(tuple(units.items())):
        if unit and value % multiplier == 0:
            return str(value // multiplier) + unit
    return str(value)


def _collect_executables(default, input_fn, output_fn):
    if default is not None:
        default = _executables(default)
        output_fn('Selected executable files (measurement and permission review follow):')
        for row in default:
            output_fn(f"  {row['name']}: {row['path']} ({row['role']})")
        if _ask(input_fn, output_fn, 'Keep these executable files? yes/no', _boolean, 'yes'):
            return deepcopy(default)
    output_fn('Choose explicit executable files. Their bytes and custody will be checked before use.')
    result = []
    while len(result) < 32:
        name = _answer(input_fn, 'Executable name (blank when finished): ')
        if not name:
            if result:
                return result
            output_fn('At least one executable file is required.')
            continue
        if not NAME.fullmatch(name) or name in {row['name'] for row in result}:
            output_fn('Use a unique lowercase executable name, up to 64 letters/digits/underscores/hyphens.')
            continue
        path = _ask(input_fn, output_fn, 'Absolute executable path', lambda v: _path(v, 'Executable path'))
        def role(v):
            _need(v in ('executable', 'interpreter'), 'Choose executable or interpreter.')
            return v
        selected_role = _ask(input_fn, output_fn, 'Role (executable/interpreter)', role, 'executable')
        result.append({'name': name, 'path': path, 'role': selected_role})
    output_fn('The executable selection is limited to 32 files.')
    return result


def _validate_defaults(base):
    # Defaults may be displayed before their prompt is parsed. Validate them
    # first so malformed data cannot inject terminal controls or coerce a bool.
    _need(isinstance(base, dict) and not (set(base) - (FIELDS | CURRENT_FIELDS | EXPLICIT_FIELDS)), 'Unsupported setup defaults.')
    if 'schema' in base:
        _need(base['schema'] in (SCHEMA, CURRENT_SCHEMA, EXPLICIT_SCHEMA), 'Unsupported setup choices schema.')
    if 'authorization_lifetime' in base:
        _need('authorization_duration_ms' not in base, 'Choose one authorization lifetime.')
        lifetime_choice(base)
    if 'idle_transport' in base:
        _need(base['idle_transport'] in ('v2', 'legacy'), 'Invalid online transport choice.')
    if 'operator' in base:
        _need(isinstance(base['operator'], str) and LOGIN.fullmatch(base['operator']) is not None, 'Invalid operator default.')
    if 'display_name' in base:
        _text(base['display_name'], 'Display name')
    if 'purpose' in base:
        _need(base['purpose'] in ('production', 'qualification'), 'Invalid purpose default.')
    for key in ('local_execution', 'allow_workspace_write'):
        if key in base:
            _need(type(base[key]) is bool, f'{key} must be true or false.')
    if 'executables' in base:
        _executables(base['executables'])
    if 'shell_name' in base:
        _need(isinstance(base['shell_name'], str) and NAME.fullmatch(base['shell_name']) is not None, 'Invalid shell name default.')
    for key in ('material_capacity_bytes', 'timeout_ms', 'cpu_ms', 'memory_bytes', 'pids', 'open_files', 'disk_bytes', 'output_bytes', 'authorization_duration_ms'):
        if key in base:
            _integer(base[key], key)


def collect_setup(existing=None, *, input_fn=input, output_fn=print, interactive=True):
    """Collect ordinary selections without generating identities or touching state.

    ``existing`` supplies controller-selected defaults. Noninteractive callers
    must provide a complete valid selection; no prompt or implicit approval runs.
    This function itself never authorizes the choices it returns.
    """
    _need(type(interactive) is bool, 'Interactive mode must be true or false.')
    base = {} if existing is None else deepcopy(existing)
    _validate_defaults(base)
    if not interactive:
        return validate_choices(base)
    if 'schema' in base:
        _need(base['schema'] in (SCHEMA, CURRENT_SCHEMA, EXPLICIT_SCHEMA), 'Unsupported setup choices schema.')
    result = {'schema': EXPLICIT_SCHEMA}
    def transport(value):
        _need(value in ('v2', 'legacy'), 'Choose v2 or legacy.')
        return value
    output_fn('V2 requires compatible broker and Authority peers; legacy can grow the broker WAL. No automatic fallback occurs.')
    result['idle_transport'] = _ask(input_fn, output_fn, 'Online transport (v2/legacy)', transport)
    def login(value):
        _need(LOGIN.fullmatch(value) is not None, 'Enter an existing lowercase login name (up to 32 characters).')
        return value
    result['operator'] = _ask(input_fn, output_fn, 'Existing operator login', login, base.get('operator'))
    result['display_name'] = _ask(input_fn, output_fn, 'Your display name', lambda v: _text(v, 'Display name'), base.get('display_name'))
    def purpose(value):
        _need(value in ('production', 'qualification'), 'Choose production or qualification.')
        return value
    result['purpose'] = _ask(input_fn, output_fn, 'Installation purpose', purpose, base.get('purpose', 'production'))
    result['local_execution'] = _ask(input_fn, output_fn, 'Set up local command execution? yes/no', _boolean,
                                      'yes' if base.get('local_execution', False) else 'no')
    result['material_capacity_bytes'] = _ask(input_fn, output_fn, 'Sealed executable volume capacity (bytes, MiB, GiB)',
                                                lambda v: _quantity(v, BYTE_UNITS, 'volume capacity'),
                                                _quantity_default(base.get('material_capacity_bytes'), BYTE_UNITS))
    result['executables'] = _collect_executables(base.get('executables'), input_fn, output_fn)
    names = {row['name'] for row in result['executables'] if row['role'] == 'interpreter'}
    _need(names, 'Select at least one file with the interpreter role for shell commands.')
    def shell(value):
        _need(value in names, 'Choose the name of a selected interpreter.')
        return value
    result['shell_name'] = _ask(input_fn, output_fn, 'Shell interpreter name', shell, base.get('shell_name'))
    result['allow_workspace_write'] = _ask(input_fn, output_fn, 'Allow writes inside the workload workspace? yes/no', _boolean,
                                              'yes' if base.get('allow_workspace_write', False) else 'no')
    for key, prompt, units in (
        ('timeout_ms', 'Maximum elapsed execution time (ms, s, m, h)', TIME_UNITS),
        ('cpu_ms', 'Maximum CPU time per process (ms or s, rounded up to seconds)', TIME_UNITS),
        ('memory_bytes', 'Maximum address space per process (bytes, KiB, MiB)', BYTE_UNITS),
        ('pids', 'Maximum tasks including threads', {'': 1}),
        ('open_files', 'Maximum open files per process', {'': 1}),
        ('disk_bytes', 'Maximum individual file size (bytes, KiB, MiB, GiB)', BYTE_UNITS),
        ('output_bytes', 'Maximum output per stream (bytes, KiB, MiB, GiB)', BYTE_UNITS),
    ):
        result[key] = _ask(input_fn, output_fn, prompt,
                           lambda v, u=units, label=prompt: _quantity(v, u, label),
                           _quantity_default(base.get(key), units))
    lifetime = lifetime_choice(base) if 'authorization_lifetime' in base or 'authorization_duration_ms' in base else {'kind': 'until_revoked'}
    default = 'until revoked' if lifetime['kind'] == 'until_revoked' else _quantity_default(lifetime['duration_ms'], TIME_UNITS)
    def parse_lifetime(value):
        if value.lower() in ('until revoked', 'until_revoked', 'until i revoke it'):
            return {'kind': 'until_revoked'}
        return {'kind': 'duration', 'duration_ms': _quantity(value, TIME_UNITS, 'authorization duration')}
    result['authorization_lifetime'] = _ask(input_fn, output_fn,
        'Authorization lifetime (until revoked, or duration such as 24h)', parse_lifetime, default)
    return validate_choices(result)


def validate_review(review):
    """Validate the complete presentation before emitting any text."""
    _need(isinstance(review, dict) and set(review) == {'title', 'summary', 'consequences', 'approval_token'},
          'Review has missing or unsupported fields.')
    _text(review['title'], 'Review title', 200)
    for key in ('summary', 'consequences'):
        _need(isinstance(review[key], list) and 1 <= len(review[key]) <= 64, 'Review needs bounded summaries and consequences.')
        for line in review[key]:
            _text(line, 'Review line', 4096)
    token = review['approval_token']
    _need(isinstance(token, str) and re.fullmatch(r'[A-Za-z0-9._:-]{1,256}', token) is not None,
          'Invalid review approval token.')
    return token


def confirm_review(review, *, input_fn=input, output_fn=print, interactive=True, approval=None):
    """Return the exact controller token only after explicit matching approval.

    Tokens are intentionally omitted from normal presentation. The controller
    must bind the returned token to the exact immutable reviewed facts and record
    its approval before effects. A default answer, EOF or noninteractive invocation
    without an explicit advanced token never approves anything.
    """
    token = validate_review(review)
    _need(type(interactive) is bool, 'Interactive mode must be true or false.')
    if approval is not None:
        _need(isinstance(approval, str) and approval.isascii() and hmac.compare_digest(approval, token),
              'The approval does not match this review. Review the current changes again.')
        return token
    if not interactive:
        raise SetupCancelled('This review needs explicit approval before setup can continue.')
    output_fn(review['title'])
    for line in review['summary']:
        output_fn('  ' + line)
    output_fn('If you approve:')
    for line in review['consequences']:
        output_fn('  ' + line)
    answer = _answer(input_fn, 'Apply these changes? [y/N]: ')
    if answer.lower() not in ('y', 'yes'):
        raise SetupCancelled('Setup paused. No approval was recorded.')
    return token
