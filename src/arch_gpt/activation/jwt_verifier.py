"""Offline, operator-pinned JWKS verification for live P1-06A access tokens."""
from __future__ import annotations

import json
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import jwt
from jwt import InvalidTokenError, PyJWK

from arch_gpt.security.auth import TokenValidationError, TokenVerifierUnavailable, VerifiedAccessToken

MAX_JWKS_BYTES = 262_144
MAX_TOKEN_BYTES = 16_384


class StaticJwksJwtVerifier:
    """Verify RS256 JWTs from one local, operator-updated JWKS file."""

    def __init__(self, jwks_path: Path) -> None:
        self._keys = _load_jwks(jwks_path)

    def verify(self, token: str) -> VerifiedAccessToken:
        if not isinstance(token, str) or not token or len(token.encode("utf-8")) > MAX_TOKEN_BYTES or any(char.isspace() for char in token):
            raise TokenValidationError("access token is malformed")
        try:
            header = jwt.get_unverified_header(token)
        except Exception as exc:
            raise TokenValidationError("JWT header is invalid") from exc
        if not isinstance(header, dict) or len(header) > 16 or any(not isinstance(key, str) or len(key) > 128 for key in header):
            raise TokenValidationError("JWT header exceeds structural bounds")
        if header.get("alg") != "RS256" or header.get("typ") not in {None, "JWT", "at+jwt"}:
            raise TokenValidationError("JWT algorithm or type is not approved")
        kid = header.get("kid")
        if not isinstance(kid, str) or not kid or len(kid) > 128:
            raise TokenValidationError("JWT kid is missing or invalid")
        key = self._keys.get(kid)
        if key is None:
            raise TokenValidationError("JWT kid is not pinned")
        try:
            claims = jwt.decode(
                token,
                key=key,
                algorithms=["RS256"],
                options={"verify_aud": False, "verify_iss": False, "verify_exp": False, "verify_nbf": False, "require": ["iss", "sub", "aud", "exp"]},
            )
        except InvalidTokenError as exc:
            raise TokenValidationError("JWT signature or claims are invalid") from exc
        except Exception as exc:
            raise TokenVerifierUnavailable("JWT verification backend failed") from exc
        if not isinstance(claims, dict) or len(claims) > 128 or any(not isinstance(key, str) or not key or len(key) > 128 for key in claims):
            raise TokenValidationError("JWT claims exceed structural bounds")
        issuer = _required_string(claims, "iss")
        subject = _required_string(claims, "sub")
        audiences = _audiences(claims.get("aud"))
        scopes = _scopes(claims)
        expires_at = _timestamp(claims.get("exp"), "exp")
        not_before = _timestamp(claims.get("nbf"), "nbf") if claims.get("nbf") is not None else None
        token_id = _optional_string(claims, "jti", maximum=256)
        client_id = _optional_string(claims, "client_id", maximum=2_048)
        authorized_party = _optional_string(claims, "azp", maximum=2_048)
        return VerifiedAccessToken(
            issuer,
            subject,
            audiences,
            scopes,
            expires_at,
            not_before,
            token_id,
            client_id,
            authorized_party,
        )


def _load_jwks(path: Path) -> dict[str, Any]:
    if not path.is_absolute():
        raise ValueError("JWKS path must be absolute")
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise ValueError("JWKS file is missing") from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode) or metadata.st_size > MAX_JWKS_BYTES or metadata.st_mode & 0o022:
        raise ValueError("JWKS file must be a bounded non-symlink file that is not group/world writable")
    def pairs(items: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in items:
            if key in result:
                raise ValueError(f"duplicate JWKS member: {key}")
            result[key] = value
        return result
    try:
        payload = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=pairs)
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError("JWKS file is invalid") from exc
    if not isinstance(payload, dict) or set(payload) != {"keys"}:
        raise ValueError("JWKS root fields are not exact")
    raw_keys = payload.get("keys")
    if not isinstance(raw_keys, list) or not 1 <= len(raw_keys) <= 32:
        raise ValueError("JWKS must contain between 1 and 32 keys")
    keys: dict[str, Any] = {}
    for item in raw_keys:
        if not isinstance(item, dict):
            raise ValueError("JWKS key must be an object")
        allowed = {"kty", "kid", "use", "alg", "n", "e", "key_ops", "x5c", "x5t", "x5t#S256"}
        if set(item) - allowed:
            raise ValueError("JWKS key contains unsupported members")
        if item.get("kty") != "RSA" or item.get("alg") not in {None, "RS256"} or item.get("use") not in {None, "sig"}:
            raise ValueError("JWKS key type, algorithm, or use is not approved")
        kid = item.get("kid")
        if not isinstance(kid, str) or not kid or len(kid) > 128 or kid in keys:
            raise ValueError("JWKS kid is invalid or duplicated")
        try:
            keys[kid] = PyJWK.from_dict(item, algorithm="RS256").key
        except Exception as exc:
            raise ValueError("JWKS RSA key is invalid") from exc
    return keys


def _required_string(claims: dict[str, object], key: str) -> str:
    value = claims.get(key)
    if not isinstance(value, str) or not value or len(value) > 2_048:
        raise TokenValidationError(f"JWT {key} is invalid")
    return value


def _optional_string(claims: dict[str, object], key: str, *, maximum: int) -> str | None:
    value = claims.get(key)
    if value is None:
        return None
    if not isinstance(value, str) or not value or len(value) > maximum:
        raise TokenValidationError(f"JWT {key} is invalid")
    return value


def _audiences(value: object) -> frozenset[str]:
    values = [value] if isinstance(value, str) else value
    if not isinstance(values, list) or not values or len(values) > 16 or any(not isinstance(item, str) or not item or len(item) > 2_048 for item in values):
        raise TokenValidationError("JWT aud is invalid")
    return frozenset(values)


def _scopes(claims: dict[str, object]) -> frozenset[str]:
    observed: set[str] = set()
    scope = claims.get("scope")
    if scope is not None:
        if not isinstance(scope, str):
            raise TokenValidationError("JWT scope is invalid")
        observed.update(item for item in scope.split(" ") if item)
    scp = claims.get("scp")
    if scp is not None:
        if not isinstance(scp, list) or any(not isinstance(item, str) or not item for item in scp):
            raise TokenValidationError("JWT scp is invalid")
        observed.update(scp)
    if len(observed) > 64 or any(len(item) > 256 for item in observed):
        raise TokenValidationError("JWT scopes exceed bounds")
    return frozenset(observed)


def _timestamp(value: object, field: str) -> datetime:
    if not isinstance(value, (int, float)) or isinstance(value, bool) or value < 0 or value > 253_402_300_799:
        raise TokenValidationError(f"JWT {field} is invalid")
    return datetime.fromtimestamp(value, tz=timezone.utc)


__all__ = ["StaticJwksJwtVerifier"]
