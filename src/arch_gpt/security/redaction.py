"""Deterministic CLImax native-text redaction contract v1."""
from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

REDACTION_CONTRACT_ID = "arch_gpt_native_text_redaction_v1"
REPLACEMENT = "[REDACTED]"

SENSITIVE_KEY_NAMES = frozenset(
    {
        "authorization",
        "cookie",
        "set-cookie",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "password",
        "secret",
        "client_secret",
        "api_key",
        "apikey",
        "private_key",
        "credential",
        "credentials",
    }
)

_AUTH_SCHEME_RE = re.compile(
    r"(?ix)"
    r"(?P<prefix>(?:^|[\s,{;])(?P<keyquote>[\"']?)authorization(?P=keyquote)"
    r"\s*[:=]\s*(?P<valuequote>[\"']?)(?:bearer|basic)\s+)"
    r"(?P<value>[^\s,;&}\]\r\n\"']+)"
    r"(?P=valuequote)"
)
_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN(?: [A-Z0-9]+)? PRIVATE KEY-----.*?(?:-----END(?: [A-Z0-9]+)? PRIVATE KEY-----|$)",
    re.IGNORECASE | re.DOTALL,
)
_ASSIGNMENT_KEY_NAMES = SENSITIVE_KEY_NAMES - {"authorization"}
_KEY_ASSIGN_RE = re.compile(
    r"(?ix)"
    r"(?P<prefix>(?:^|[\s,{;])(?P<quote>[\"']?)(?P<key>"
    + "|".join(re.escape(name) for name in sorted(_ASSIGNMENT_KEY_NAMES, key=len, reverse=True))
    + r")(?P=quote)\s*(?P<sep>[:=])\s*)"
    r"(?P<value>\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s,;&}\]\r\n]+)",
)
_AUTH_GENERIC_RE = re.compile(
    r"(?ix)"
    r"(?P<prefix>(?:^|[\s,{;])(?P<keyquote>[\"']?)authorization(?P=keyquote)\s*[:=]\s*)"
    r"(?!(?:[\"']?)(?:bearer|basic)\b)"
    r"(?P<value>\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s,;&}\]\r\n]+)"
)
_URL_PARAM_RE = re.compile(
    r"(?i)(?P<prefix>[?&#])(?P<key>"
    + "|".join(re.escape(name) for name in sorted(SENSITIVE_KEY_NAMES, key=len, reverse=True))
    + r")=(?P<value>[^&#\s]*)"
)
# A genuinely quoted full native key is bounded by its opening quote. This is
# distinct from an unquoted Gateway logger token that merely contains a quote as
# opaque Matrix peer/thread data.
_QUOTED_NATIVE_SESSION_KEY_RE = re.compile(
    r'(?P<double>"agent:[A-Za-z0-9._-]+:[^"\r\n]+")|'
    r"(?P<single>'agent:[A-Za-z0-9._-]+:[^'\r\n]+')"
)
# OpenClaw native session keys are routing-bearing identifiers. For unquoted
# logger text, the exact bound source uses whitespace/end-of-line as the metadata
# boundary. Any later punctuation, including embedded single/double quotes, is
# opaque route data and must be consumed with the same token.
_NATIVE_SESSION_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9._\"'-])agent:"
    r"[A-Za-z0-9._-]+:"
    r"[^\s\r\n]+"
)
_SESSION_IDENTIFIER_PREFIX_RE = re.compile(
    r"(?i)session(?:_|-)?(?:id|key)\s*[:=]\s*(?P<quote>[\"']?)$"
)
# Gateway WS logging emits parseAgentSessionKey(sessionKey).rest as metadata
# token ``session=<rest>`` and joins metadata tokens with whitespace. A quote
# bounds the value only when it is the first value character after assignment
# whitespace. Otherwise an embedded quote is opaque route data and the unquoted
# value continues through whitespace/end-of-line. Benign non-colon values such
# as ``session=summary`` remain visible.
_NATIVE_SESSION_REST_ASSIGN_RE = re.compile(
    r"(?ix)"
    r"(?P<prefix>(?:^|[\s,{;])(?P<keyquote>[\"']?)session(?P=keyquote)\s*[:=]\s*)"
    r"(?P<value>\"[^\"\r\n]*:[^\"\r\n]*\"|'[^'\r\n]*:[^'\r\n]*'|"
    r"(?![\"'])[^\s\r\n]*:[^\s\r\n]*)"
)
_HOST_ABSOLUTE_PATH_RE = re.compile(
    r"(?P<prefix>(?:^|[\s=:(,\[{\"']))"
    r"(?P<path>/(?!/)[^\s,;)\]}\>\"']+)"
)


class RedactionError(RuntimeError):
    """Redaction could not complete; caller must fail the whole operation closed."""


def _replace_assignment(match: re.Match[str]) -> str:
    value = match.group("value")
    if value.startswith('"') and value.endswith('"'):
        replacement = f'"{REPLACEMENT}"'
    elif value.startswith("'") and value.endswith("'"):
        replacement = f"'{REPLACEMENT}'"
    else:
        replacement = REPLACEMENT
    return f"{match.group('prefix')}{replacement}"


def _replace_authorization_scheme(match: re.Match[str]) -> str:
    quote = match.group("valuequote")
    return f"{match.group('prefix')}{REPLACEMENT}{quote}"


def _replace_url_param(match: re.Match[str]) -> str:
    return f"{match.group('prefix')}{match.group('key')}={REPLACEMENT}"


def _replace_quoted_native_session_key(match: re.Match[str]) -> str:
    value = match.group(0)
    return f"{value[0]}{REPLACEMENT}{value[-1]}"


def _replace_native_session_key(match: re.Match[str]) -> str:
    prefix = match.string[max(0, match.start() - 64) : match.start()]
    assignment = _SESSION_IDENTIFIER_PREFIX_RE.search(prefix)
    if assignment is not None and not assignment.group("quote"):
        return f'"{REPLACEMENT}"'
    return REPLACEMENT


def _replace_host_absolute_path(match: re.Match[str]) -> str:
    return f"{match.group('prefix')}{REPLACEMENT}"


def redact_native_text(value: str) -> str:
    """Apply ``arch_gpt_native_text_redaction_v1`` to one free-text string."""
    if not isinstance(value, str):
        raise RedactionError("redaction input must be text")
    try:
        redacted = _PEM_PRIVATE_KEY_RE.sub(REPLACEMENT, value)
        redacted = _AUTH_SCHEME_RE.sub(_replace_authorization_scheme, redacted)
        redacted = _AUTH_GENERIC_RE.sub(_replace_assignment, redacted)
        redacted = _KEY_ASSIGN_RE.sub(_replace_assignment, redacted)
        redacted = _URL_PARAM_RE.sub(_replace_url_param, redacted)
        redacted = _QUOTED_NATIVE_SESSION_KEY_RE.sub(_replace_quoted_native_session_key, redacted)
        redacted = _NATIVE_SESSION_KEY_RE.sub(_replace_native_session_key, redacted)
        redacted = _NATIVE_SESSION_REST_ASSIGN_RE.sub(_replace_assignment, redacted)
        redacted = _HOST_ABSOLUTE_PATH_RE.sub(_replace_host_absolute_path, redacted)
        return redacted
    except Exception as exc:
        raise RedactionError("native text redaction failed") from exc


def redact_sensitive_structure(value: Any) -> Any:
    """Recursively redact exact sensitive mapping keys and all string leaves."""
    try:
        if isinstance(value, Mapping):
            result: dict[str, Any] = {}
            for raw_key, child in value.items():
                key = str(raw_key)
                if key.lower() in SENSITIVE_KEY_NAMES:
                    result[key] = REPLACEMENT
                else:
                    result[key] = redact_sensitive_structure(child)
            return result
        if isinstance(value, list):
            return [redact_sensitive_structure(item) for item in value]
        if isinstance(value, tuple):
            return tuple(redact_sensitive_structure(item) for item in value)
        if isinstance(value, str):
            return redact_native_text(value)
        return value
    except RedactionError:
        raise
    except Exception as exc:
        raise RedactionError("structured redaction failed") from exc


__all__ = [
    "REDACTION_CONTRACT_ID",
    "REPLACEMENT",
    "RedactionError",
    "SENSITIVE_KEY_NAMES",
    "redact_native_text",
    "redact_sensitive_structure",
]
