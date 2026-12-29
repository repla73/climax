"""P1-05 undeployed authentication, audit, limits and private-connectivity controls."""

from .audit import AuditError, AuditEvent, AuditRecord, HashChainAuditLog, JsonlAuditAppender
from .auth import (
    AccessTokenVerifier,
    AuthorizationDecision,
    EXECUTE_SCOPE,
    READ_SCOPE,
    OAuthResourceAuthorizer,
    ResourceServerConfig,
    TokenVerifierUnavailable,
    VerifiedAccessToken,
)
from .http import ProtectedMcpHttpApplication
from .internal_auth import INTERNAL_AUTHORIZATION_HEADER, InternalAuthorizationBridge
from .profile import SecurityProfile, SecurityProfileError
from .rate_limit import FixedWindowRateLimiter, RateLimitDecision
from .session import (
    ExpiringSessionStore,
    SessionCapacityError,
    SessionPrincipalError,
    SessionSnapshot,
    SessionTransaction,
    SessionTransactionError,
)

__all__ = [
    "AccessTokenVerifier",
    "AuditError",
    "AuditEvent",
    "AuditRecord",
    "AuthorizationDecision",
    "EXECUTE_SCOPE",
    "ExpiringSessionStore",
    "FixedWindowRateLimiter",
    "HashChainAuditLog",
    "INTERNAL_AUTHORIZATION_HEADER",
    "InternalAuthorizationBridge",
    "JsonlAuditAppender",
    "OAuthResourceAuthorizer",
    "ProtectedMcpHttpApplication",
    "READ_SCOPE",
    "RateLimitDecision",
    "ResourceServerConfig",
    "SecurityProfile",
    "SecurityProfileError",
    "SessionCapacityError",
    "SessionPrincipalError",
    "SessionSnapshot",
    "SessionTransaction",
    "SessionTransactionError",
    "TokenVerifierUnavailable",
    "VerifiedAccessToken",
]
