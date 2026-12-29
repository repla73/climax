"""Bounded Climax canonical JSON used by the packaged material manager.

This is the M01 canonical serializer, kept byte-equivalent to the conformance
oracle without importing test paths or accepting a caller-selected module.
"""
import json

MAX_BYTES = 1048576
MAX_DEPTH = 32
MAX_NODES = 16384
MAX_STRING_BYTES = 262144
SAFE_INTEGER = 9007199254740991
DOMAIN = b'Climax\0'

class Rejected(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)

def require(ok, code='binding_mismatch'):
    if not ok:
        raise Rejected(code)

def _walk(value, depth=0, counter=None):
    if counter is None:
        counter = [0]
    counter[0] += 1
    require(depth <= MAX_DEPTH and counter[0] <= MAX_NODES, 'bounds_exceeded')
    if isinstance(value, str):
        require(not any(0xD800 <= ord(c) <= 0xDFFF for c in value), 'unicode_invalid')
        require(len(value.encode('utf-8')) <= MAX_STRING_BYTES, 'bounds_exceeded')
    elif isinstance(value, dict):
        require(len(value) <= 128, 'bounds_exceeded')
        for key, child in value.items():
            require(isinstance(key, str) and key.isascii(), 'canonical_mismatch')
            _walk(key, depth + 1, counter)
            _walk(child, depth + 1, counter)
    elif isinstance(value, list):
        require(len(value) <= 1024, 'bounds_exceeded')
        for child in value:
            _walk(child, depth + 1, counter)
    elif value is None or type(value) is bool:
        pass
    elif type(value) is int:
        require(abs(value) <= SAFE_INTEGER, 'number_forbidden')
    else:
        raise Rejected('number_forbidden' if isinstance(value, float) else 'schema_invalid')

def canonical(value):
    _walk(value)
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('utf-8')
    require(len(raw) <= MAX_BYTES, 'bounds_exceeded')
    return raw

