"""M01-compatible canonical subset and closed worker-field validators."""
from __future__ import annotations
import json
import re
from typing import Any

MAX_FRAME_BYTES = 1_048_576
MAX_DEPTH = 32
MAX_NODES = 16_384
MAX_STRING_BYTES = 262_144
MAX_OBJECT_KEYS = 128
MAX_ARRAY_ITEMS = 1024
MAX_CAPABILITIES = 64
MAX_ARGUMENT_BYTES = 262_144
MAX_RESULT_BYTES = 65_536
MAX_ERROR_CHARS = 1_000
SAFE_INTEGER = 9_007_199_254_740_991
MAX_CREDENTIAL_REF_CHARS = 256
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")

class WorkerProtocolError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message[:MAX_ERROR_CHARS]
        super().__init__(f"{code}: {self.message}")

def require(ok: bool, code: str, message: str) -> None:
    if not ok:
        raise WorkerProtocolError(code, message)

def _walk(value: Any, depth: int = 0, counter: list[int] | None = None) -> None:
    if counter is None:
        counter = [0]
    counter[0] += 1
    require(depth <= MAX_DEPTH and counter[0] <= MAX_NODES, "bounds_exceeded", "canonical value exceeds structural bounds")
    if isinstance(value, str):
        require(not any(0xD800 <= ord(c) <= 0xDFFF for c in value), "unicode_invalid", "unpaired Unicode surrogate")
        require(len(value.encode("utf-8")) <= MAX_STRING_BYTES, "bounds_exceeded", "string exceeds canonical bound")
    elif isinstance(value, dict):
        require(len(value) <= MAX_OBJECT_KEYS, "bounds_exceeded", "object exceeds canonical key bound")
        for key, child in value.items():
            require(isinstance(key, str) and key.isascii(), "canonical_mismatch", "object keys must be ASCII strings")
            _walk(key, depth + 1, counter)
            _walk(child, depth + 1, counter)
    elif isinstance(value, list):
        require(len(value) <= MAX_ARRAY_ITEMS, "bounds_exceeded", "array exceeds canonical item bound")
        for child in value:
            _walk(child, depth + 1, counter)
    elif value is None or type(value) is bool:
        return
    elif type(value) is int:
        require(abs(value) <= SAFE_INTEGER, "number_forbidden", "integer exceeds canonical safe range")
    else:
        raise WorkerProtocolError("number_forbidden" if isinstance(value, float) else "schema_invalid", "unsupported canonical value")

def canonical_bytes(value: Any) -> bytes:
    _walk(value)
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    require(len(raw) <= MAX_FRAME_BYTES, "bounds_exceeded", "canonical frame exceeds the byte limit")
    return raw

def parse_canonical(raw: bytes) -> Any:
    require(type(raw) is bytes, "schema_invalid", "frame must be bytes")
    require(0 < len(raw) <= MAX_FRAME_BYTES, "frame_bounds", "frame length is out of bounds")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeError as exc:
        raise WorkerProtocolError("unicode_invalid", "frame is not valid UTF-8") from exc
    depth = 0
    quoted = escaped = False
    for char in text:
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char in "[{":
            depth += 1
            require(depth <= MAX_DEPTH + 1, "bounds_exceeded", "JSON nesting exceeds canonical bound")
        elif char in "]}":
            depth -= 1
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, value in items:
            require(key not in out, "duplicate_key", "duplicate JSON member")
            out[key] = value
        return out
    def integer(token: str) -> int:
        require(token != "-0" and len(token) <= 17, "number_forbidden", "non-canonical integer")
        value = int(token)
        require(abs(value) <= SAFE_INTEGER, "number_forbidden", "integer exceeds safe range")
        return value
    def no_number(_token: str) -> Any:
        raise WorkerProtocolError("number_forbidden", "floating-point values are forbidden")
    try:
        value = json.loads(text, object_pairs_hook=pairs, parse_int=integer, parse_float=no_number, parse_constant=no_number)
    except WorkerProtocolError:
        raise
    except (ValueError, RecursionError) as exc:
        raise WorkerProtocolError("json_invalid", "invalid JSON frame") from exc
    _walk(value)
    require(canonical_bytes(value) == raw, "canonical_mismatch", "frame is not canonical JSON")
    return value

def exact_object(value: Any, fields: set[str], context: str) -> dict[str, Any]:
    require(isinstance(value, dict) and set(value) == fields, "schema_invalid", f"{context} has unknown or missing fields")
    return value

def identifier(value: Any, name: str) -> str:
    require(isinstance(value, str) and bool(_ID.fullmatch(value)), "schema_invalid", f"{name} is invalid")
    return value

def credential_ref(value: Any) -> str:
    require(isinstance(value, str) and 1 <= len(value) <= MAX_CREDENTIAL_REF_CHARS and value.isascii(), "schema_invalid", "credential_ref is invalid")
    require(all(0x21 <= ord(char) <= 0x7E for char in value), "schema_invalid", "credential_ref must use visible ASCII only")
    return value

def capabilities(value: Any, *, allow_empty: bool) -> tuple[str, ...]:
    require(isinstance(value, list) and (allow_empty or value) and len(value) <= MAX_CAPABILITIES, "schema_invalid", "capabilities are invalid")
    caps = tuple(identifier(item, "capability") for item in value)
    require(len(set(caps)) == len(caps) and list(caps) == sorted(caps, key=lambda x: x.encode("utf-8")), "canonical_mismatch", "capabilities must be sorted and unique")
    return caps
