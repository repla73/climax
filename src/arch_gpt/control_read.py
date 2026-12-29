"""Transport-neutral, partial native Climax reads; never an authority store.

This process can observe its host and process identity. It cannot infer project
binding, broker enrollment/generation, operations or fleet state from those facts.
"""
from __future__ import annotations

import json
import os
import re
import socket
from collections.abc import Callable, Iterable
from dataclasses import dataclass

CONTROL_READ_SCHEMA = "climax.control-read/1"
MAX_PROJECTION_BYTES = 16_384
MAX_OPTIONAL_COMPONENTS = 16
READ_VIEWS = frozenset({"health", "inventory", "state"})
_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}")
_STATUSES = frozenset({"disabled", "starting", "ready", "unavailable"})


class NativeReadError(ValueError):
    """Only fixed public error codes cross a carrier boundary."""

    def __init__(self, code: str = "native_source_unavailable") -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True, slots=True)
class RuntimeObservation:
    hostname: str
    pid: int
    uid: int


class LocalRuntimeSource:
    """Observe only host-native identity for the current read process.

    No runtime asset, transport profile, environment, credential, backend socket
    or authority store is opened. Project and profile bindings are not observed.
    """

    def __init__(self, *, hostname_provider: Callable[[], str] = socket.gethostname) -> None:
        self._hostname = hostname_provider

    def __call__(self) -> RuntimeObservation:
        return RuntimeObservation(self._hostname(), os.getpid(), os.getuid())


@dataclass(frozen=True, slots=True)
class OptionalComponent:
    id: str
    # Must be an in-memory observation, not a blocking backend RPC.
    observe: Callable[[], str]

    def projection(self) -> dict[str, object]:
        try:
            status = self.observe()
            if not isinstance(status, str) or status not in _STATUSES:
                status = "unavailable"
        except Exception:
            status = "unavailable"
        return {"id": self.id, "required": False, "status": status, "basis": "adapter_readiness"}


class NativeControlRead:
    """One bounded read contract callable behind any authenticated carrier.

    Liveness/readiness here refer only to native control reads, never execution
    admission. Carrier authentication is deliberately outside this class.
    """

    def __init__(
        self, source: Callable[[], RuntimeObservation], *, expected_host: str,
        optional_components: Iterable[OptionalComponent] = (),
    ) -> None:
        if not isinstance(expected_host, str) or _LABEL.fullmatch(expected_host) is None:
            raise ValueError("invalid expected host")
        components = tuple(optional_components)
        ids = [item.id for item in components]
        if (
            len(components) > MAX_OPTIONAL_COMPONENTS or len(set(ids)) != len(ids)
            or any(not isinstance(i, str) or _LABEL.fullmatch(i) is None for i in ids)
            or set(ids) & {"native_read", "runtime_profile"}
        ):
            raise ValueError("invalid optional component set")
        self._source = source
        self._expected_host = expected_host
        self._components = tuple(sorted(components, key=lambda item: item.id))

    def read(self, view: str) -> dict[str, object]:
        if not isinstance(view, str) or view not in READ_VIEWS:
            raise NativeReadError("unsupported_read")
        try:
            observed = self._source()
            if not isinstance(observed, RuntimeObservation):
                raise ValueError("invalid observation")
            if not isinstance(observed.hostname, str) or _LABEL.fullmatch(observed.hostname) is None:
                raise ValueError("invalid observed label")
            for value, minimum in ((observed.pid, 1), (observed.uid, 0)):
                if type(value) is not int or not minimum <= value <= 2**32 - 1:
                    raise ValueError("invalid process identity")
        except Exception as exc:
            raise NativeReadError() from exc
        if observed.hostname != self._expected_host:
            raise NativeReadError("target_identity_mismatch")
        components = [
            {"id": "native_read", "required": True, "status": "ready", "basis": "current_process"},
            *(item.projection() for item in self._components),
        ]
        process = {"component": "native_read", "pid": observed.pid, "uid": observed.uid}
        if view == "health":
            result = {
                "live": True, "ready": True, "readiness_scope": "native_control_reads",
                "degraded": any(item["status"] in {"starting", "unavailable"} for item in components),
                "execution_readiness": "not_observed",
            }
        elif view == "inventory":
            result = {
                "coverage": "local_process_only", "processes": [process],
                "runtime_profile_id": None, "fleet": "not_observed",
            }
        else:
            result = {
                "native_read": {"status": "serving", **process},
                "operations": "not_observed", "receipts": "not_observed",
                "coordinator": "not_observed",
            }
        projection = {
            "schema": CONTROL_READ_SCHEMA, "authority": "read_projection_only", "view": view,
            "partial": True,
            "identity": {
                "hostname": observed.hostname, "project_id": None,
                "repository": None, "basis": "local_host_only",
                "canonical_identity": "not_observed", "host_ref": None, "host_generation": None,
            },
            "components": components, "result": result,
        }
        if len(json.dumps(projection, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()) > MAX_PROJECTION_BYTES:
            raise NativeReadError("projection_limit")
        return projection
