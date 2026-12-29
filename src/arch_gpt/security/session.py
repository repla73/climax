"""Bounded principal-bound idle-expiring MCP session storage for P1-05."""
from __future__ import annotations

from collections.abc import Iterator, MutableMapping
from contextlib import contextmanager
from contextvars import ContextVar
from copy import deepcopy
from dataclasses import dataclass
from threading import RLock
from time import monotonic
from typing import Any, Callable


class SessionCapacityError(RuntimeError):
    """Raised when a new session would exceed the reviewed capacity."""


class SessionPrincipalError(RuntimeError):
    """Raised when the store is used outside an authenticated principal scope."""


class SessionTransactionError(RuntimeError):
    """Raised when one principal nests or reuses a session transaction."""


@dataclass(frozen=True, slots=True)
class SessionSnapshot:
    """Exact session value, idle timestamp, and owner used for rollback."""

    value: Any
    touched_at: float
    owner: str


class SessionTransaction:
    """Bounded principal-scoped request journal for exact session rollback."""

    def __init__(self, store: "ExpiringSessionStore", principal: str) -> None:
        self._store = store
        self.principal = principal
        self._snapshots: dict[str, tuple[Any, float, str] | None] = {}
        self._active = True

    @property
    def active(self) -> bool:
        return self._active

    @property
    def touched_keys(self) -> tuple[str, ...]:
        return tuple(self._snapshots)

    def commit(self) -> None:
        with self._store._lock:
            self._require_active()
            self._finish()

    def rollback(self) -> None:
        with self._store._lock:
            self._require_active()
            for key, snapshot in reversed(tuple(self._snapshots.items())):
                current = self._store._items.get(key)
                if current is not None and current[2] != self.principal:
                    raise SessionTransactionError("session ownership changed during transaction")
                if snapshot is None:
                    self._store._items.pop(key, None)
                else:
                    value, touched_at, owner = snapshot
                    if owner != self.principal:
                        raise SessionTransactionError("transaction snapshot owner drifted")
                    self._store._items[key] = (deepcopy(value), touched_at, owner)
            self._finish()

    def _remember(self, key: str, raw: tuple[Any, float, str] | None) -> None:
        if not self._active:
            raise SessionTransactionError("session transaction is closed")
        if raw is not None and raw[2] != self.principal:
            raise SessionTransactionError("transaction cannot journal another principal")
        if key not in self._snapshots:
            if raw is None:
                self._snapshots[key] = None
            else:
                value, touched_at, owner = raw
                self._snapshots[key] = (deepcopy(value), touched_at, owner)

    def _require_active(self) -> None:
        if not self._active or self._store._transaction_owners.get(self.principal) is not self:
            raise SessionTransactionError("session transaction is closed or no longer owned")

    def _finish(self) -> None:
        self._active = False
        self._snapshots.clear()
        if self._store._transaction_owners.get(self.principal) is self:
            del self._store._transaction_owners[self.principal]


class ExpiringSessionStore(MutableMapping[str, Any]):
    """Thread-safe session store with principal binding, capacity, TTL, and rollback.

    Independent principals may hold request transactions concurrently. One
    principal may have at most one active transaction, preventing rollback from
    racing another request for the same principal while removing the former
    process-global transaction bottleneck.
    """

    def __init__(
        self,
        maximum_sessions: int,
        idle_ttl_seconds: int,
        *,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if not 1 <= maximum_sessions <= 100_000:
            raise ValueError("maximum_sessions must be between 1 and 100000")
        if not 1 <= idle_ttl_seconds <= 86_400:
            raise ValueError("idle_ttl_seconds must be between 1 and 86400")
        self.maximum_sessions = maximum_sessions
        self.idle_ttl_seconds = idle_ttl_seconds
        self._clock = clock or monotonic
        self._items: dict[str, tuple[Any, float, str]] = {}
        self._principal: ContextVar[str | None] = ContextVar("arch_gpt_session_principal", default=None)
        self._transaction: ContextVar[SessionTransaction | None] = ContextVar("arch_gpt_session_transaction", default=None)
        self._transaction_owners: dict[str, SessionTransaction] = {}
        self._lock = RLock()

    @contextmanager
    def principal_scope(self, principal_id: str):
        if not isinstance(principal_id, str) or not principal_id.startswith("principal:") or len(principal_id) != 74:
            raise SessionPrincipalError("a redacted principal identifier is required")
        token = self._principal.set(principal_id)
        try:
            yield self
        finally:
            self._principal.reset(token)

    @contextmanager
    def transaction(self):
        """Start one fail-closed transaction for the current principal."""

        principal = self._current_principal()
        with self._lock:
            if self._transaction.get() is not None or principal in self._transaction_owners:
                raise SessionTransactionError("another session transaction is active for this principal")
            transaction = SessionTransaction(self, principal)
            self._transaction_owners[principal] = transaction
            token = self._transaction.set(transaction)
        try:
            yield transaction
        finally:
            try:
                if transaction.active:
                    transaction.rollback()
            finally:
                self._transaction.reset(token)

    def capture(self, key: str) -> SessionSnapshot:
        """Capture exact owner-local state without refreshing its idle TTL."""
        principal = self._current_principal()
        with self._lock:
            now = float(self._clock())
            self._purge(now, principal=principal)
            value, touched, owner = self._items[key]
            if owner != principal:
                raise KeyError(key)
            return SessionSnapshot(deepcopy(value), touched, owner)

    def restore(self, key: str, snapshot: SessionSnapshot) -> None:
        """Restore exact owner-local state."""
        principal = self._current_principal()
        if not isinstance(snapshot, SessionSnapshot):
            raise TypeError("snapshot must be a SessionSnapshot")
        if snapshot.owner != principal:
            raise SessionPrincipalError("snapshot owner does not match the authenticated principal")
        with self._lock:
            existing = self._items.get(key)
            if existing is not None and existing[2] != principal:
                raise KeyError(key)
            self._remember(key, existing)
            self._items[key] = (deepcopy(snapshot.value), snapshot.touched_at, snapshot.owner)

    def __getitem__(self, key: str) -> Any:
        principal = self._current_principal()
        with self._lock:
            now = float(self._clock())
            self._purge(now, principal=principal)
            raw = self._items[key]
            value, _, owner = raw
            if owner != principal:
                raise KeyError(key)
            self._remember(key, raw)
            self._items[key] = (value, now, owner)
            return value

    def __setitem__(self, key: str, value: Any) -> None:
        principal = self._current_principal()
        if not isinstance(key, str) or not key:
            raise ValueError("session key must be a non-empty string")
        with self._lock:
            now = float(self._clock())
            self._purge(now, principal=principal)
            self._purge_unowned(now)
            existing = self._items.get(key)
            if existing is not None and existing[2] != principal:
                raise KeyError(key)
            if existing is None and len(self._items) >= self.maximum_sessions:
                raise SessionCapacityError("MCP session capacity reached")
            self._remember(key, existing)
            self._items[key] = (value, now, principal)

    def __delitem__(self, key: str) -> None:
        principal = self._current_principal()
        with self._lock:
            now = float(self._clock())
            self._purge(now, principal=principal)
            raw = self._items[key]
            _, _, owner = raw
            if owner != principal:
                raise KeyError(key)
            self._remember(key, raw)
            del self._items[key]

    def __iter__(self) -> Iterator[str]:
        principal = self._current_principal()
        with self._lock:
            self._purge(float(self._clock()), principal=principal)
            return iter(tuple(key for key, (_, _, owner) in self._items.items() if owner == principal))

    def __len__(self) -> int:
        with self._lock:
            self._purge_unowned(float(self._clock()))
            return len(self._items)

    def _current_principal(self) -> str:
        principal = self._principal.get()
        if principal is None:
            raise SessionPrincipalError("session store access requires an authenticated principal scope")
        return principal

    def _remember(self, key: str, raw: tuple[Any, float, str] | None) -> None:
        transaction = self._transaction.get()
        if transaction is None:
            return
        if self._transaction_owners.get(transaction.principal) is not transaction:
            raise SessionTransactionError("session transaction is no longer owned")
        principal = self._current_principal()
        if transaction.principal != principal:
            raise SessionTransactionError("session transaction principal mismatch")
        transaction._remember(key, raw)

    def _purge(self, now: float, *, principal: str) -> None:
        expired = [
            key
            for key, (_, touched, owner) in self._items.items()
            if owner == principal and now - touched >= self.idle_ttl_seconds
        ]
        for key in expired:
            self._remember(key, self._items[key])
            del self._items[key]

    def _purge_unowned(self, now: float) -> None:
        """Purge only principals that do not have an active rollback journal."""
        expired = [
            key
            for key, (_, touched, owner) in self._items.items()
            if owner not in self._transaction_owners and now - touched >= self.idle_ttl_seconds
        ]
        for key in expired:
            del self._items[key]


__all__ = [
    "ExpiringSessionStore",
    "SessionCapacityError",
    "SessionPrincipalError",
    "SessionSnapshot",
    "SessionTransaction",
    "SessionTransactionError",
]
