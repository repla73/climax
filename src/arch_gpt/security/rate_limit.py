"""Deterministic per-principal request limiting for the read-only MCP."""
from __future__ import annotations

from dataclasses import dataclass
from threading import Lock
from time import monotonic
from typing import Callable


@dataclass(frozen=True, slots=True)
class RateLimitDecision:
    allowed: bool
    remaining: int
    retry_after_seconds: int


class FixedWindowRateLimiter:
    """In-memory fixed-window limiter used before any MCP request is processed."""

    def __init__(
        self,
        requests_per_window: int,
        window_seconds: int,
        *,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if not 1 <= requests_per_window <= 10_000:
            raise ValueError("requests_per_window must be between 1 and 10000")
        if not 1 <= window_seconds <= 3_600:
            raise ValueError("window_seconds must be between 1 and 3600")
        self.requests_per_window = requests_per_window
        self.window_seconds = window_seconds
        self._clock = clock or monotonic
        self._windows: dict[str, tuple[float, int]] = {}
        self._lock = Lock()

    def consume(self, principal_id: str) -> RateLimitDecision:
        if not principal_id:
            raise ValueError("principal_id is required")
        now = float(self._clock())
        with self._lock:
            start, count = self._windows.get(principal_id, (now, 0))
            elapsed = max(0.0, now - start)
            if elapsed >= self.window_seconds:
                start, count = now, 0
                elapsed = 0.0
            if count >= self.requests_per_window:
                retry = max(1, int(self.window_seconds - elapsed + 0.999999))
                return RateLimitDecision(False, 0, retry)
            count += 1
            self._windows[principal_id] = (start, count)
            return RateLimitDecision(True, self.requests_per_window - count, 0)


__all__ = ["FixedWindowRateLimiter", "RateLimitDecision"]
