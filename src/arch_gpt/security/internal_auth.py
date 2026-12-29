"""Process-local capability bridge between P1-05 and the inner P1-04 app."""
from __future__ import annotations

import hmac
import secrets
from collections.abc import Mapping
from typing import Any, Callable

INTERNAL_AUTHORIZATION_HEADER = "x-arch-gpt-internal-authorization"


class InternalAuthorizationBridge:
    """Replace the external Bearer token with one process-local capability.

    The corresponding P1-04 ``McpHttpApplication`` must use ``authorize`` as its
    authorizer. The wrapper rejects caller-supplied internal capability headers,
    strips the external Authorization header, and adds this capability only to
    the in-process downstream ASGI scope.
    """

    def __init__(self, *, token_factory: Callable[[], str] | None = None) -> None:
        token = (token_factory or (lambda: secrets.token_urlsafe(48)))()
        if not isinstance(token, str) or len(token) < 32 or any(char.isspace() for char in token):
            raise ValueError("internal authorization token must be at least 32 non-whitespace characters")
        self._token = token

    def authorize(self, headers: Mapping[str, str]) -> bool:
        candidate = headers.get(INTERNAL_AUTHORIZATION_HEADER, "")
        return hmac.compare_digest(candidate, self._token)

    def downstream_scope(self, scope: Mapping[str, Any]) -> dict[str, Any]:
        copied = dict(scope)
        filtered: list[tuple[bytes, bytes]] = []
        for raw_key, raw_value in scope.get("headers", []):
            key = raw_key.decode("latin-1").lower()
            if key in {"authorization", INTERNAL_AUTHORIZATION_HEADER}:
                continue
            filtered.append((raw_key, raw_value))
        filtered.append((INTERNAL_AUTHORIZATION_HEADER.encode("ascii"), self._token.encode("ascii")))
        copied["headers"] = filtered
        return copied


__all__ = ["INTERNAL_AUTHORIZATION_HEADER", "InternalAuthorizationBridge"]
