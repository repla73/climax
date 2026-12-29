from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import time
from dataclasses import dataclass
from functools import wraps
from pathlib import Path
from typing import Any

from .errors import ErrorCode, KernelError
from .model import EffectClass, OperationState, ProcessPlan


def _serialized(method):
    @wraps(method)
    def wrapped(self, *args, **kwargs):
        with self._lock:
            return method(self, *args, **kwargs)
    return wrapped


SCHEMA = """
CREATE TABLE IF NOT EXISTS operations (
 operation_id TEXT PRIMARY KEY,
 plan_digest TEXT NOT NULL,
 correlation_id TEXT NOT NULL,
 capability_id TEXT NOT NULL,
 capability_schema_version INTEGER NOT NULL,
 plan_json TEXT NOT NULL,
 contract_version INTEGER NOT NULL,
 driver_id TEXT NOT NULL,
 backend_version TEXT NOT NULL,
 containment_mode TEXT NOT NULL,
 network_mode TEXT NOT NULL,
 workspace_ref TEXT NOT NULL,
 workspace_generation INTEGER NOT NULL,
 effect_class TEXT NOT NULL,
 replay_class TEXT NOT NULL,
 lock_domain_id TEXT NOT NULL,
 fencing_generation INTEGER NOT NULL,
 state TEXT NOT NULL,
 effect_started INTEGER NOT NULL DEFAULT 0,
 containment_identity TEXT,
 result_json TEXT,
 cleanup_state TEXT,
 created_at_ns INTEGER NOT NULL,
 effect_started_at_ns INTEGER,
 terminal_at_ns INTEGER
);
CREATE TABLE IF NOT EXISTS lock_domains (
 lock_domain_id TEXT PRIMARY KEY,
 fencing_generation INTEGER NOT NULL,
 active_operation_id TEXT,
 quarantined INTEGER NOT NULL DEFAULT 0,
 quarantine_reason TEXT
);
CREATE TABLE IF NOT EXISTS operation_lock_domains (
 operation_id TEXT NOT NULL,
 lock_domain_id TEXT NOT NULL,
 fencing_generation INTEGER NOT NULL,
 PRIMARY KEY(operation_id, lock_domain_id)
);
CREATE INDEX IF NOT EXISTS operation_lock_domains_by_domain
 ON operation_lock_domains(lock_domain_id, operation_id);
CREATE TABLE IF NOT EXISTS request_audit (
 seq INTEGER PRIMARY KEY AUTOINCREMENT,
 prev_hash TEXT NOT NULL,
 event_hash TEXT NOT NULL,
 event_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS operation_audit (
 seq INTEGER PRIMARY KEY AUTOINCREMENT,
 prev_hash TEXT NOT NULL,
 event_hash TEXT NOT NULL,
 event_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_chain_state (
 record_class TEXT PRIMARY KEY,
 last_seq INTEGER NOT NULL,
 last_hash TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS request_audit_no_update BEFORE UPDATE ON request_audit BEGIN SELECT RAISE(ABORT,'append only'); END;
CREATE TRIGGER IF NOT EXISTS request_audit_no_delete BEFORE DELETE ON request_audit BEGIN SELECT RAISE(ABORT,'append only'); END;
CREATE TRIGGER IF NOT EXISTS operation_audit_no_update BEFORE UPDATE ON operation_audit BEGIN SELECT RAISE(ABORT,'append only'); END;
CREATE TRIGGER IF NOT EXISTS operation_audit_no_delete BEFORE DELETE ON operation_audit BEGIN SELECT RAISE(ABORT,'append only'); END;
CREATE TABLE IF NOT EXISTS climax_principals (
 principal_id TEXT PRIMARY KEY,
 issuer TEXT NOT NULL,
 subject_digest TEXT NOT NULL,
 authority_epoch INTEGER NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('active','revoked'))
);
CREATE TABLE IF NOT EXISTS climax_ingresses (
 ingress_id TEXT PRIMARY KEY,
 resource_uri TEXT NOT NULL,
 required_scope TEXT NOT NULL,
 client_claim_kind TEXT NOT NULL CHECK(client_claim_kind IN ('azp','client_id')),
 authority_epoch INTEGER NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('active','revoked'))
);
CREATE TABLE IF NOT EXISTS climax_connectors (
 connector_id TEXT PRIMARY KEY,
 issuer TEXT NOT NULL,
 client_claim_kind TEXT NOT NULL CHECK(client_claim_kind IN ('azp','client_id')),
 client_claim_digest TEXT NOT NULL,
 ingress_id TEXT NOT NULL,
 authority_epoch INTEGER NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('active','revoked')),
 FOREIGN KEY(ingress_id) REFERENCES climax_ingresses(ingress_id),
 UNIQUE(issuer,client_claim_kind,client_claim_digest,ingress_id)
);
CREATE TABLE IF NOT EXISTS climax_capability_grants (
 principal_id TEXT NOT NULL,
 capability_id TEXT NOT NULL,
 capability_schema_version INTEGER NOT NULL,
 policy_digest TEXT NOT NULL,
 authority_epoch INTEGER NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('active','revoked')),
 PRIMARY KEY(principal_id,capability_id,capability_schema_version),
 FOREIGN KEY(principal_id) REFERENCES climax_principals(principal_id)
);
CREATE TABLE IF NOT EXISTS climax_workspaces (
 workspace_id TEXT PRIMARY KEY,
 workspace_ref TEXT NOT NULL,
 generation INTEGER NOT NULL,
 owner_principal_id TEXT NOT NULL,
 authority_epoch INTEGER NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('active','revoked')),
 FOREIGN KEY(owner_principal_id) REFERENCES climax_principals(principal_id),
 UNIQUE(workspace_ref,generation)
);
CREATE TABLE IF NOT EXISTS climax_execution_requests (
 operation_id TEXT PRIMARY KEY,
 principal_id TEXT NOT NULL,
 connector_id TEXT NOT NULL,
 ingress_id TEXT NOT NULL,
 resource_audience TEXT NOT NULL,
 workspace_id TEXT NOT NULL,
 workspace_ref TEXT NOT NULL,
 workspace_generation INTEGER NOT NULL,
 capability_id TEXT NOT NULL,
 capability_schema_version INTEGER NOT NULL,
 policy_id TEXT NOT NULL,
 policy_digest TEXT NOT NULL,
 effect_class TEXT NOT NULL CHECK(effect_class IN ('read_only','state_changing')),
 replay_class TEXT NOT NULL CHECK(replay_class IN ('replay_never','replay_safe_proven')),
 principal_epoch INTEGER NOT NULL,
 connector_epoch INTEGER NOT NULL,
 ingress_epoch INTEGER NOT NULL,
 workspace_epoch INTEGER NOT NULL,
 capability_epoch INTEGER NOT NULL,
 idempotency_key TEXT NOT NULL,
 request_digest TEXT NOT NULL,
 correlation_id TEXT NOT NULL,
 parameters_json TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('admitted','dispatching','kernel_observed','pre_t0_failed','cancelled_pre_t0')),
 created_at_ns INTEGER NOT NULL,
 FOREIGN KEY(principal_id) REFERENCES climax_principals(principal_id),
 FOREIGN KEY(connector_id) REFERENCES climax_connectors(connector_id),
 FOREIGN KEY(ingress_id) REFERENCES climax_ingresses(ingress_id),
 FOREIGN KEY(workspace_id) REFERENCES climax_workspaces(workspace_id),
 UNIQUE(principal_id,idempotency_key)
);
CREATE INDEX IF NOT EXISTS climax_execution_requests_owner
 ON climax_execution_requests(principal_id,operation_id);
CREATE TABLE IF NOT EXISTS climax_execution_audit (
 seq INTEGER PRIMARY KEY AUTOINCREMENT,
 prev_hash TEXT NOT NULL,
 event_hash TEXT NOT NULL,
 event_json TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS climax_execution_audit_no_update BEFORE UPDATE ON climax_execution_audit BEGIN SELECT RAISE(ABORT,'append only'); END;
CREATE TRIGGER IF NOT EXISTS climax_execution_audit_no_delete BEFORE DELETE ON climax_execution_audit BEGIN SELECT RAISE(ABORT,'append only'); END;
"""


@dataclass(frozen=True, slots=True)
class Reservation:
    operation_id: str
    existing: bool
    fencing_generation: int
    lock_domain_id: str
    lock_domain_ids: tuple[str, ...] = ()


def _open_fence_connection(path: Path) -> sqlite3.Connection:
    db = sqlite3.connect(path, isolation_level=None, timeout=10.0)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("PRAGMA synchronous=FULL")
    return db


def _canonical_lock_domains(
    workspace_ref: str, workspace_generation: int, aliases: tuple[str, ...] | list[str]
) -> tuple[str, ...]:
    workspace = "workspace:" + json.dumps(
        [workspace_ref, int(workspace_generation)],
        ensure_ascii=False,
        separators=(",", ":"),
    )
    normalized: list[str] = []
    for key in aliases:
        if not isinstance(key, str) or not key or "\x00" in key:
            raise ValueError("invalid shared mutable-resource lock alias")
        normalized.append(key)
    shared = tuple(
        "shared:" + json.dumps(key, ensure_ascii=False, separators=(",", ":"))
        for key in sorted(set(normalized))
    )
    return (workspace, *shared)


def _expected_lock_domains(row: sqlite3.Row) -> tuple[str, ...]:
    try:
        payload = json.loads(row["plan_json"])
        aliases = payload.get("shared_resource_lock_keys", ())
        if not isinstance(aliases, list):
            raise ValueError("invalid stored lock alias set")
        return _canonical_lock_domains(
            str(row["workspace_ref"]), int(row["workspace_generation"]), aliases
        )
    except (json.JSONDecodeError, TypeError, ValueError):
        return ()


def _authority_rows(
    db: sqlite3.Connection, row: sqlite3.Row
) -> tuple[tuple[str, int], ...]:
    rows = db.execute(
        """SELECT lock_domain_id,fencing_generation
           FROM operation_lock_domains
           WHERE operation_id=?
           ORDER BY lock_domain_id""",
        (row["operation_id"],),
    ).fetchall()
    if rows:
        return tuple(
            (str(item["lock_domain_id"]), int(item["fencing_generation"]))
            for item in rows
        )
    if row["effect_class"] == EffectClass.STATE_CHANGING.value:
        return ((str(row["lock_domain_id"]), int(row["fencing_generation"])),)
    return ()


def _writer_authority_exact(db: sqlite3.Connection, row: sqlite3.Row) -> bool:
    expected = _expected_lock_domains(row)
    authority = _authority_rows(db, row)
    if not expected or len(authority) != len(expected):
        return False
    by_domain = {domain: generation for domain, generation in authority}
    if set(by_domain) != set(expected):
        return False
    for lock_domain_id in expected:
        generation = by_domain[lock_domain_id]
        lock = db.execute(
            """SELECT active_operation_id,fencing_generation,quarantined
               FROM lock_domains WHERE lock_domain_id=?""",
            (lock_domain_id,),
        ).fetchone()
        if (
            lock is None
            or lock["active_operation_id"] != row["operation_id"]
            or int(lock["fencing_generation"]) != generation
            or lock["quarantined"]
        ):
            return False
    return True


def _public_authority_exact(db: sqlite3.Connection, row: sqlite3.Row) -> bool:
    """Recheck a public execution operation's complete admitted authority snapshot."""
    request = db.execute(
        "SELECT * FROM climax_execution_requests WHERE operation_id=?",
        (row["operation_id"],),
    ).fetchone()
    if request is None:
        # Historical/internal PI-N3 operations are outside the public execution plane.
        return True
    if request["state"] not in ("dispatching", "kernel_observed"):
        return False
    principal = db.execute(
        "SELECT authority_epoch,status FROM climax_principals WHERE principal_id=?",
        (request["principal_id"],),
    ).fetchone()
    connector = db.execute(
        "SELECT authority_epoch,status,ingress_id FROM climax_connectors WHERE connector_id=?",
        (request["connector_id"],),
    ).fetchone()
    ingress = db.execute(
        "SELECT authority_epoch,status,resource_uri,required_scope FROM climax_ingresses WHERE ingress_id=?",
        (request["ingress_id"],),
    ).fetchone()
    workspace = db.execute(
        """SELECT authority_epoch,status,owner_principal_id,generation,workspace_ref
           FROM climax_workspaces WHERE workspace_id=?""",
        (request["workspace_id"],),
    ).fetchone()
    grant = db.execute(
        """SELECT authority_epoch,status,policy_digest FROM climax_capability_grants
           WHERE principal_id=? AND capability_id=? AND capability_schema_version=?""",
        (
            request["principal_id"],
            request["capability_id"],
            request["capability_schema_version"],
        ),
    ).fetchone()
    return bool(
        principal is not None
        and connector is not None
        and ingress is not None
        and workspace is not None
        and grant is not None
        and principal["status"] == "active"
        and connector["status"] == "active"
        and ingress["status"] == "active"
        and workspace["status"] == "active"
        and grant["status"] == "active"
        and int(principal["authority_epoch"]) == int(request["principal_epoch"])
        and int(connector["authority_epoch"]) == int(request["connector_epoch"])
        and int(ingress["authority_epoch"]) == int(request["ingress_epoch"])
        and int(workspace["authority_epoch"]) == int(request["workspace_epoch"])
        and int(grant["authority_epoch"]) == int(request["capability_epoch"])
        and connector["ingress_id"] == request["ingress_id"]
        and ingress["resource_uri"] == request["resource_audience"]
        and ingress["required_scope"] == "arch-gpt.execute"
        and workspace["owner_principal_id"] == request["principal_id"]
        and int(workspace["generation"]) == int(request["workspace_generation"])
        and workspace["workspace_ref"] == request["workspace_ref"]
        and grant["policy_digest"] == request["policy_digest"]
        and row["workspace_ref"] == request["workspace_ref"]
        and int(row["workspace_generation"]) == int(request["workspace_generation"])
        and row["capability_id"] == request["capability_id"]
        and int(row["capability_schema_version"]) == int(request["capability_schema_version"])
        and row["effect_class"] == request["effect_class"]
        and row["replay_class"] == request["replay_class"]
    )


class DurablePublishFence:
    """Hold exact all-domain SQLite writer authority across canonical publish."""

    def __init__(self, path: Path, operation_id: str, expected_plan_digest: str) -> None:
        self.path = Path(path)
        self.operation_id = operation_id
        self.expected_plan_digest = expected_plan_digest
        self.db: sqlite3.Connection | None = None
        self.lock_domain_id: str | None = None
        self.lock_domain_ids: tuple[str, ...] = ()
        self.fencing_generation: int | None = None

    def _verify(self) -> None:
        assert self.db is not None
        row = self.db.execute(
            "SELECT * FROM operations WHERE operation_id=?", (self.operation_id,)
        ).fetchone()
        if row is None:
            raise KernelError(ErrorCode.STALE_FENCING_GENERATION, "publish operation missing")
        if row["plan_digest"] != self.expected_plan_digest:
            raise KernelError(
                ErrorCode.STALE_FENCING_GENERATION, "publish plan digest no longer exact"
            )
        if not row["effect_started"] or row["state"] not in (
            OperationState.RUNNING.value,
            OperationState.CANCELLING.value,
        ):
            raise KernelError(
                ErrorCode.STALE_FENCING_GENERATION,
                "publish operation is not an active post-T1 effect",
            )
        if row["effect_class"] != EffectClass.STATE_CHANGING.value:
            raise KernelError(
                ErrorCode.POLICY_REJECTED,
                "publish fence requested for non-writer operation",
            )
        if not _public_authority_exact(self.db, row):
            raise KernelError(
                ErrorCode.STALE_FENCING_GENERATION,
                "public execution authority no longer exact at publication",
            )
        if not _writer_authority_exact(self.db, row):
            raise KernelError(
                ErrorCode.STALE_FENCING_GENERATION,
                "publish writer authority no longer exact across all lock domains",
            )
        self.lock_domain_id = str(row["lock_domain_id"])
        self.lock_domain_ids = _expected_lock_domains(row)
        self.fencing_generation = int(row["fencing_generation"])

    def __enter__(self) -> "DurablePublishFence":
        self.db = _open_fence_connection(self.path)
        try:
            self.db.execute("BEGIN IMMEDIATE")
            self._verify()
            return self
        except Exception:
            if self.db.in_transaction:
                self.db.execute("ROLLBACK")
            self.db.close()
            self.db = None
            raise

    def __exit__(self, exc_type, exc, tb) -> bool:
        assert self.db is not None
        try:
            if exc_type is None:
                self._verify()
                self.db.execute("COMMIT")
            elif self.db.in_transaction:
                self.db.execute("ROLLBACK")
        finally:
            self.db.close()
            self.db = None
        return False


class DurableStore:
    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._lock = threading.RLock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        parent_fd = os.open(
            self.path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
        )
        try:
            os.fsync(parent_fd)
        finally:
            os.close(parent_fd)
        self.db = sqlite3.connect(
            self.path, isolation_level=None, check_same_thread=False
        )
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.execute("PRAGMA trusted_schema=OFF")
        self.db.executescript(SCHEMA)
        if self.db.execute("PRAGMA journal_mode").fetchone()[0].lower() != "wal":
            raise KernelError(ErrorCode.INTERNAL_ERROR, "SQLite WAL mode unavailable")
        if self.db.execute("PRAGMA synchronous").fetchone()[0] != 2:
            raise KernelError(
                ErrorCode.INTERNAL_ERROR, "SQLite FULL synchronization unavailable"
            )

    def publish_fence(
        self, operation_id: str, expected_plan_digest: str
    ) -> DurablePublishFence:
        return DurablePublishFence(self.path, operation_id, expected_plan_digest)

    def _append(self, table: str, event: dict[str, Any]) -> None:
        chain = self.db.execute(
            "SELECT last_seq,last_hash FROM audit_chain_state WHERE record_class=?",
            (table,),
        ).fetchone()
        prev = chain["last_hash"] if chain else "0" * 64
        payload = json.dumps(event, sort_keys=True, separators=(",", ":"))
        digest = hashlib.sha256((prev + payload).encode()).hexdigest()
        cursor = self.db.execute(
            f"INSERT INTO {table}(prev_hash,event_hash,event_json) VALUES(?,?,?)",
            (prev, digest, payload),
        )
        self.db.execute(
            """INSERT INTO audit_chain_state(record_class,last_seq,last_hash) VALUES(?,?,?)
               ON CONFLICT(record_class) DO UPDATE SET
                 last_seq=excluded.last_seq,last_hash=excluded.last_hash""",
            (table, cursor.lastrowid, digest),
        )

    @staticmethod
    def _required_lock_domains(plan: ProcessPlan) -> tuple[str, ...]:
        return _canonical_lock_domains(
            plan.execution_workspace_ref,
            plan.workspace_binding_generation,
            list(plan.shared_resource_lock_keys),
        )

    @staticmethod
    def _operation_event(row: sqlite3.Row, **extra: Any) -> dict[str, Any]:
        event = {
            "operation_id": row["operation_id"],
            "correlation_id": row["correlation_id"],
            "execution_workspace_ref": row["workspace_ref"],
            "workspace_binding_generation": row["workspace_generation"],
            "capability_id": row["capability_id"],
            "capability_schema_version": row["capability_schema_version"],
            "plan_digest_sha256": row["plan_digest"],
            "effect_class": row["effect_class"],
            "replay_class": row["replay_class"],
            "lock_domain_id": row["lock_domain_id"],
            "lock_fencing_generation": row["fencing_generation"],
            "contract_version": row["contract_version"],
            "driver_id": row["driver_id"],
            "backend_version": row["backend_version"],
            "containment_mode": row["containment_mode"],
            "network_mode": row["network_mode"],
        }
        event.update(extra)
        return event

    @_serialized
    def record_rejection(
        self,
        *,
        operation_id: str,
        correlation_id: str,
        workspace_ref: str,
        capability_id: str,
        capability_schema_version: int,
        decision_code: str,
    ) -> None:
        now = time.time_ns()
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self._append(
                "request_audit",
                {
                    "operation_id": operation_id,
                    "correlation_id": correlation_id,
                    "execution_workspace_ref": workspace_ref,
                    "capability_id": capability_id,
                    "capability_schema_version": capability_schema_version,
                    "request_received_at": now,
                    "decision_at": now,
                    "decision": "rejected",
                    "decision_code": decision_code,
                },
            )
            self.db.execute("COMMIT")
        except Exception:
            if self.db.in_transaction:
                self.db.execute("ROLLBACK")
            raise

    def _append_plan_rejection(
        self, plan: ProcessPlan, correlation_id: str, now: int, decision_code: str
    ) -> None:
        self._append(
            "request_audit",
            {
                "operation_id": plan.operation_id,
                "correlation_id": correlation_id,
                "execution_workspace_ref": plan.execution_workspace_ref,
                "capability_id": plan.capability_id,
                "capability_schema_version": plan.capability_schema_version,
                "request_received_at": now,
                "decision_at": now,
                "decision": "rejected",
                "decision_code": decision_code,
            },
        )

    @_serialized
    def reserve(
        self, plan: ProcessPlan, *, correlation_id: str = ""
    ) -> Reservation:
        plan.validate_digest()
        lock_domains = self._required_lock_domains(plan)
        lock_domain = lock_domains[0]
        now = time.time_ns()
        self.db.execute("BEGIN IMMEDIATE")
        try:
            prior = self.db.execute(
                """SELECT plan_digest,fencing_generation,lock_domain_id,effect_class
                   FROM operations WHERE operation_id=?""",
                (plan.operation_id,),
            ).fetchone()
            if prior:
                if prior["plan_digest"] != plan.plan_digest_sha256:
                    self._append_plan_rejection(
                        plan,
                        correlation_id,
                        now,
                        ErrorCode.DUPLICATE_OPERATION_CONFLICT.value,
                    )
                    self.db.execute("COMMIT")
                    raise KernelError(
                        ErrorCode.DUPLICATE_OPERATION_CONFLICT,
                        "operation id reused with different plan",
                    )
                self._append(
                    "request_audit",
                    {
                        "operation_id": plan.operation_id,
                        "correlation_id": correlation_id,
                        "execution_workspace_ref": plan.execution_workspace_ref,
                        "capability_id": plan.capability_id,
                        "capability_schema_version": plan.capability_schema_version,
                        "request_received_at": now,
                        "decision_at": now,
                        "decision": "admitted",
                        "decision_code": "return_existing_operation",
                    },
                )
                mapped = self.db.execute(
                    """SELECT lock_domain_id FROM operation_lock_domains
                       WHERE operation_id=? ORDER BY lock_domain_id""",
                    (plan.operation_id,),
                ).fetchall()
                existing_domains = (
                    tuple(str(item["lock_domain_id"]) for item in mapped)
                    if mapped
                    else (str(prior["lock_domain_id"]),)
                    if prior["effect_class"] == EffectClass.STATE_CHANGING.value
                    else ()
                )
                self.db.execute("COMMIT")
                return Reservation(
                    plan.operation_id,
                    True,
                    int(prior["fencing_generation"]),
                    str(prior["lock_domain_id"]),
                    existing_domains,
                )

            public_request = self.db.execute(
                "SELECT state FROM climax_execution_requests WHERE operation_id=?",
                (plan.operation_id,),
            ).fetchone()
            if public_request is not None and public_request["state"] != "dispatching":
                self._append_plan_rejection(
                    plan,
                    correlation_id,
                    now,
                    ErrorCode.CANCELLED.value,
                )
                self.db.execute("COMMIT")
                raise KernelError(
                    ErrorCode.CANCELLED,
                    "public execution request was cancelled or is no longer dispatchable before T0",
                )

            generation = 0
            if plan.effect_class == EffectClass.STATE_CHANGING:
                placeholders = ",".join("?" for _ in lock_domains)
                rows = self.db.execute(
                    f"""SELECT lock_domain_id,fencing_generation,active_operation_id,quarantined
                        FROM lock_domains
                        WHERE lock_domain_id IN ({placeholders})""",
                    lock_domains,
                ).fetchall()
                by_domain = {str(item["lock_domain_id"]): item for item in rows}

                if any(
                    domain in by_domain and by_domain[domain]["quarantined"]
                    for domain in lock_domains
                ):
                    self._append_plan_rejection(
                        plan,
                        correlation_id,
                        now,
                        ErrorCode.LOCK_DOMAIN_QUARANTINED.value,
                    )
                    self.db.execute("COMMIT")
                    raise KernelError(
                        ErrorCode.LOCK_DOMAIN_QUARANTINED,
                        "required writer lock domain is quarantined",
                    )

                if any(
                    domain in by_domain and by_domain[domain]["active_operation_id"]
                    for domain in lock_domains
                ):
                    self._append_plan_rejection(
                        plan, correlation_id, now, ErrorCode.POLICY_REJECTED.value
                    )
                    self.db.execute("COMMIT")
                    raise KernelError(
                        ErrorCode.POLICY_REJECTED,
                        "overlapping state-changing writer already active",
                    )

                generation = (
                    max(
                        (
                            int(by_domain[domain]["fencing_generation"])
                            for domain in lock_domains
                            if domain in by_domain
                        ),
                        default=0,
                    )
                    + 1
                )
                for domain in lock_domains:
                    self.db.execute(
                        """INSERT INTO lock_domains(
                             lock_domain_id,fencing_generation,active_operation_id,quarantined)
                           VALUES(?,?,?,0)
                           ON CONFLICT(lock_domain_id) DO UPDATE SET
                             fencing_generation=excluded.fencing_generation,
                             active_operation_id=excluded.active_operation_id,
                             quarantined=0,
                             quarantine_reason=NULL""",
                        (domain, generation, plan.operation_id),
                    )

            self.db.execute(
                """INSERT INTO operations(
                   operation_id,plan_digest,correlation_id,capability_id,capability_schema_version,plan_json,
                   contract_version,driver_id,backend_version,containment_mode,network_mode,workspace_ref,
                   workspace_generation,effect_class,replay_class,lock_domain_id,fencing_generation,state,
                   effect_started,created_at_ns)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    plan.operation_id,
                    plan.plan_digest_sha256,
                    correlation_id,
                    plan.capability_id,
                    plan.capability_schema_version,
                    json.dumps(
                        plan.canonical_payload(), sort_keys=True, separators=(",", ":")
                    ),
                    1,
                    "pi_kernel_driver",
                    "0.84.2",
                    "linux_namespaced_private_workspace",
                    "deny",
                    plan.execution_workspace_ref,
                    plan.workspace_binding_generation,
                    plan.effect_class.value,
                    plan.replay_class.value,
                    lock_domain,
                    generation,
                    OperationState.ADMITTED.value,
                    0,
                    now,
                ),
            )
            if plan.effect_class == EffectClass.STATE_CHANGING:
                self.db.executemany(
                    """INSERT INTO operation_lock_domains(
                         operation_id,lock_domain_id,fencing_generation)
                       VALUES(?,?,?)""",
                    (
                        (plan.operation_id, domain, generation)
                        for domain in lock_domains
                    ),
                )

            row = self.db.execute(
                "SELECT * FROM operations WHERE operation_id=?",
                (plan.operation_id,),
            ).fetchone()
            self._append(
                "request_audit",
                {
                    "operation_id": plan.operation_id,
                    "correlation_id": correlation_id,
                    "execution_workspace_ref": plan.execution_workspace_ref,
                    "capability_id": plan.capability_id,
                    "capability_schema_version": plan.capability_schema_version,
                    "request_received_at": now,
                    "decision_at": now,
                    "decision": "admitted",
                    "decision_code": "admitted",
                },
            )
            self._append(
                "operation_audit",
                self._operation_event(
                    row,
                    admitted_at=now,
                    effect_started_at=None,
                    terminal_at=None,
                    terminal_state=None,
                    cleanup_state=None,
                    exit_metadata=None,
                    transition="admitted",
                    lock_domain_ids=list(lock_domains)
                    if plan.effect_class == EffectClass.STATE_CHANGING
                    else [],
                ),
            )
            self.db.execute("COMMIT")
            return Reservation(
                plan.operation_id,
                False,
                generation,
                lock_domain,
                lock_domains if plan.effect_class == EffectClass.STATE_CHANGING else (),
            )
        except Exception:
            if self.db.in_transaction:
                self.db.execute("ROLLBACK")
            raise

    @_serialized
    def mark_effect_started(
        self, operation_id: str, containment_identity: str, fencing_generation: int
    ) -> None:
        now = time.time_ns()
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row = self.db.execute(
                "SELECT * FROM operations WHERE operation_id=?", (operation_id,)
            ).fetchone()
            if row is None:
                raise KeyError(operation_id)
            state = OperationState(row["state"])
            if state == OperationState.CANCELLING:
                raise KernelError(
                    ErrorCode.CANCELLED,
                    "cancellation was durably accepted before effect start",
                )
            if state.terminal:
                raise KernelError(
                    ErrorCode.INTERNAL_ERROR, "terminal operation cannot start effect"
                )
            if int(row["fencing_generation"]) != fencing_generation:
                raise KernelError(
                    ErrorCode.STALE_FENCING_GENERATION, "fencing generation mismatch"
                )
            if row["effect_started"]:
                self.db.execute("COMMIT")
                return
            if not _public_authority_exact(self.db, row):
                raise KernelError(
                    ErrorCode.STALE_FENCING_GENERATION,
                    "public execution authority no longer exact at T1",
                )
            if (
                row["effect_class"] == EffectClass.STATE_CHANGING.value
                and not _writer_authority_exact(self.db, row)
            ):
                raise KernelError(
                    ErrorCode.STALE_FENCING_GENERATION,
                    "writer authority no longer exact across all lock domains",
                )
            self.db.execute(
                """UPDATE operations
                   SET effect_started=1,state=?,containment_identity=?,effect_started_at_ns=?
                   WHERE operation_id=?""",
                (
                    OperationState.RUNNING.value,
                    containment_identity,
                    now,
                    operation_id,
                ),
            )
            self._append(
                "operation_audit",
                self._operation_event(
                    row,
                    transition="effect_started",
                    effect_started_at=now,
                    containment_identity=containment_identity,
                    lock_domain_ids=list(_expected_lock_domains(row)),
                ),
            )
            self.db.execute("COMMIT")
        except Exception:
            if self.db.in_transaction:
                self.db.execute("ROLLBACK")
            raise

    @_serialized
    def accept_cancellation(self, operation_id: str) -> dict[str, Any] | None:
        now = time.time_ns()
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row = self.db.execute(
                "SELECT * FROM operations WHERE operation_id=?", (operation_id,)
            ).fetchone()
            if row is None:
                self.db.execute("COMMIT")
                return None
            state = OperationState(row["state"])
            if state.terminal or state == OperationState.CANCELLING:
                self.db.execute("COMMIT")
                return dict(row)
            if state not in (OperationState.ADMITTED, OperationState.RUNNING):
                raise KernelError(
                    ErrorCode.INTERNAL_ERROR,
                    f"cannot cancel operation in state {state.value}",
                )
            self.db.execute(
                "UPDATE operations SET state=? WHERE operation_id=?",
                (OperationState.CANCELLING.value, operation_id),
            )
            self._append(
                "operation_audit",
                self._operation_event(
                    row,
                    transition="cancellation_accepted",
                    cancellation_accepted_at=now,
                    effect_started=bool(row["effect_started"]),
                    lock_domain_ids=list(_expected_lock_domains(row)),
                ),
            )
            self.db.execute("COMMIT")
            current = self.db.execute(
                "SELECT * FROM operations WHERE operation_id=?", (operation_id,)
            ).fetchone()
            return dict(current)
        except Exception:
            if self.db.in_transaction:
                self.db.execute("ROLLBACK")
            raise

    def _quarantine_locks(self, row: sqlite3.Row, reason: str) -> None:
        authority = dict(_authority_rows(self.db, row))
        for lock_domain_id in _expected_lock_domains(row):
            generation = authority.get(
                lock_domain_id, int(row["fencing_generation"])
            )
            self.db.execute(
                """INSERT INTO lock_domains(
                   lock_domain_id,fencing_generation,active_operation_id,quarantined,quarantine_reason)
                   VALUES(?,?,?,1,?)
                   ON CONFLICT(lock_domain_id) DO UPDATE SET
                     quarantined=1, quarantine_reason=excluded.quarantine_reason""",
                (lock_domain_id, generation, row["operation_id"], reason),
            )

    @_serialized
    def terminalize(
        self,
        operation_id: str,
        state: OperationState,
        *,
        result: dict[str, Any],
        cleanup_state: str,
        cleanup_proven: bool,
    ) -> None:
        if not state.terminal:
            raise ValueError("terminal state required")
        now = time.time_ns()
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row = self.db.execute(
                "SELECT * FROM operations WHERE operation_id=?", (operation_id,)
            ).fetchone()
            if row is None:
                raise KeyError(operation_id)
            if OperationState(row["state"]).terminal:
                self.db.execute("COMMIT")
                return

            effective = state
            terminal_result = dict(result)
            terminal_cleanup_state = cleanup_state
            quarantine = not cleanup_proven
            authority_lost = False

            if row["effect_class"] == EffectClass.STATE_CHANGING.value:
                exact = _writer_authority_exact(self.db, row)
                if effective != OperationState.OUTCOME_UNKNOWN and not exact:
                    authority_lost = True
                    effective = OperationState.OUTCOME_UNKNOWN
                    quarantine = True
                    terminal_result = {
                        "code": ErrorCode.OUTCOME_UNKNOWN.value,
                        "phase": "t2_authority_verification",
                        "requested_terminal_state": state.value,
                    }
                    terminal_cleanup_state = "t2_authority_lost"

            if not cleanup_proven:
                effective = OperationState.OUTCOME_UNKNOWN
                quarantine = True

            self.db.execute(
                """UPDATE operations
                   SET state=?,result_json=?,cleanup_state=?,terminal_at_ns=?
                   WHERE operation_id=?""",
                (
                    effective.value,
                    json.dumps(terminal_result, sort_keys=True),
                    terminal_cleanup_state,
                    now,
                    operation_id,
                ),
            )
            expected_domains = _expected_lock_domains(row)
            authority = dict(_authority_rows(self.db, row))
            self._append(
                "operation_audit",
                self._operation_event(
                    row,
                    transition="terminal",
                    terminal_at=now,
                    terminal_state=effective.value,
                    cleanup_state=terminal_cleanup_state,
                    exit_metadata=terminal_result,
                    authority_lost_at_t2=authority_lost,
                    lock_domain_ids=list(expected_domains),
                ),
            )

            if row["effect_class"] == EffectClass.STATE_CHANGING.value:
                if quarantine or effective == OperationState.OUTCOME_UNKNOWN:
                    self._quarantine_locks(
                        row,
                        "t2_authority_lost"
                        if authority_lost
                        else "effect_or_cleanup_uncertain",
                    )
                elif cleanup_proven:
                    for lock_domain_id in expected_domains:
                        generation = authority[lock_domain_id]
                        cursor = self.db.execute(
                            """UPDATE lock_domains SET active_operation_id=NULL
                               WHERE lock_domain_id=? AND active_operation_id=?
                               AND fencing_generation=? AND quarantined=0""",
                            (lock_domain_id, operation_id, generation),
                        )
                        if cursor.rowcount != 1:
                            raise KernelError(
                                ErrorCode.STALE_FENCING_GENERATION,
                                "T2 writer release lost exact authority inside terminal transaction",
                            )
            self.db.execute("COMMIT")
        except Exception:
            if self.db.in_transaction:
                self.db.execute("ROLLBACK")
            raise

    @_serialized
    def get(self, operation_id: str) -> dict[str, Any] | None:
        row = self.db.execute(
            "SELECT * FROM operations WHERE operation_id=?", (operation_id,)
        ).fetchone()
        return dict(row) if row else None

    @_serialized
    def list_nonterminal(self) -> list[dict[str, Any]]:
        rows = self.db.execute(
            """SELECT * FROM operations
               WHERE state IN ('admitted','running','cancelling')
               ORDER BY created_at_ns"""
        ).fetchall()
        return [dict(row) for row in rows]

    @_serialized
    def recover_terminalize(
        self,
        operation_id: str,
        *,
        no_effect_proven: bool,
        cleanup_proven: bool,
        cancellation_requested: bool = False,
    ) -> None:
        if no_effect_proven and cleanup_proven:
            state = (
                OperationState.CANCELLED
                if cancellation_requested
                else OperationState.FAILED
            )
        else:
            state = OperationState.OUTCOME_UNKNOWN
        self.terminalize(
            operation_id,
            state,
            result={
                "recovery": (
                    "cancelled_before_effect"
                    if cancellation_requested and no_effect_proven
                    else ("no_effect_proven" if no_effect_proven else "effect_uncertain")
                )
            },
            cleanup_state="recovered_proven"
            if cleanup_proven
            else "recovery_uncertain",
            cleanup_proven=cleanup_proven and no_effect_proven,
        )

    @_serialized
    def verify_audit_chain(self, table: str) -> bool:
        if table not in {"request_audit", "operation_audit"}:
            raise ValueError("invalid audit table")
        prev = "0" * 64
        for row in self.db.execute(
            f"SELECT prev_hash,event_hash,event_json FROM {table} ORDER BY seq"
        ):
            if row["prev_hash"] != prev:
                return False
            digest = hashlib.sha256((prev + row["event_json"]).encode()).hexdigest()
            if digest != row["event_hash"]:
                return False
            prev = row["event_hash"]
        anchor = self.db.execute(
            "SELECT last_seq,last_hash FROM audit_chain_state WHERE record_class=?",
            (table,),
        ).fetchone()
        if anchor is None:
            return prev == "0" * 64
        last_seq = self.db.execute(
            f"SELECT COALESCE(MAX(seq),0) FROM {table}"
        ).fetchone()[0]
        return anchor["last_seq"] == last_seq and anchor["last_hash"] == prev

    @_serialized
    def close(self) -> None:
        self.db.close()

    def __enter__(self) -> "DurableStore":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    @_serialized
    def recover_nonterminal(self) -> list[str]:
        rows = self.db.execute(
            "SELECT * FROM operations WHERE state IN ('admitted','running','cancelling')"
        ).fetchall()
        unknown: list[str] = []
        for row in rows:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                now = time.time_ns()
                self.db.execute(
                    """UPDATE operations
                       SET state=?,cleanup_state=?,terminal_at_ns=?
                       WHERE operation_id=?""",
                    (
                        OperationState.OUTCOME_UNKNOWN.value,
                        "recovery_required",
                        now,
                        row["operation_id"],
                    ),
                )
                if row["effect_class"] == EffectClass.STATE_CHANGING.value:
                    self._quarantine_locks(row, "restart_nonterminal_operation")
                self._append(
                    "operation_audit",
                    self._operation_event(
                        row,
                        transition="recovered_outcome_unknown",
                        prior_state=row["state"],
                        terminal_at=now,
                        terminal_state=OperationState.OUTCOME_UNKNOWN.value,
                        cleanup_state="recovery_required",
                        lock_domain_ids=list(_expected_lock_domains(row)),
                    ),
                )
                self.db.execute("COMMIT")
                unknown.append(row["operation_id"])
            except Exception:
                if self.db.in_transaction:
                    self.db.execute("ROLLBACK")
                raise
        return unknown
