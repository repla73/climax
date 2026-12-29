from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from arch_gpt.security.auth import AuthorizationDecision, EXECUTE_SCOPE

from .model import PublicCapability, TrustedExecutionContext, digest_sensitive_identifier


class ExecutionAuthorityError(RuntimeError):
    pass


class IdempotencyConflict(ExecutionAuthorityError):
    pass


class ExecutionOwnershipError(ExecutionAuthorityError):
    pass


@dataclass(frozen=True, slots=True)
class Admission:
    operation_id: str
    existing: bool
    request_state: str


@dataclass(frozen=True, slots=True)
class OwnedOperation:
    request: Mapping[str, Any]
    kernel_operation: Mapping[str, Any] | None


def _connect(path: Path) -> sqlite3.Connection:
    db = sqlite3.connect(path, isolation_level=None, timeout=10.0, check_same_thread=False)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA synchronous=FULL")
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA trusted_schema=OFF")
    return db


def _principal_id(issuer: str, subject: str) -> str:
    digest = hashlib.sha256(f"{issuer}\0{subject}".encode("utf-8")).hexdigest()
    return f"principal:{digest}"


def _client_digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class ExecutionAuthorityStore:
    """Multi-user admission/ownership state in the same SQLite authority file as PI-N3."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._lock = threading.RLock()
        self.db = _connect(self.path)
        required = {
            "operations",
            "audit_chain_state",
            "climax_principals",
            "climax_ingresses",
            "climax_connectors",
            "climax_capability_grants",
            "climax_workspaces",
            "climax_execution_requests",
            "climax_execution_audit",
        }
        present = {
            str(row["name"])
            for row in self.db.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            ).fetchall()
        }
        missing = required - present
        if missing:
            self.db.close()
            raise ExecutionAuthorityError(
                "execution authority store requires the initialized PI-N3 SQLite schema: "
                + ",".join(sorted(missing))
            )

    def close(self) -> None:
        with self._lock:
            self.db.close()

    def _append_audit(self, event: Mapping[str, Any]) -> None:
        table = "climax_execution_audit"
        chain = self.db.execute(
            "SELECT last_seq,last_hash FROM audit_chain_state WHERE record_class=?",
            (table,),
        ).fetchone()
        prev = chain["last_hash"] if chain else "0" * 64
        payload = json.dumps(dict(event), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        digest = hashlib.sha256((prev + payload).encode("utf-8")).hexdigest()
        cursor = self.db.execute(
            "INSERT INTO climax_execution_audit(prev_hash,event_hash,event_json) VALUES(?,?,?)",
            (prev, digest, payload),
        )
        self.db.execute(
            """INSERT INTO audit_chain_state(record_class,last_seq,last_hash) VALUES(?,?,?)
               ON CONFLICT(record_class) DO UPDATE SET
                 last_seq=excluded.last_seq,last_hash=excluded.last_hash""",
            (table, cursor.lastrowid, digest),
        )

    def register_principal(
        self,
        *,
        principal_id: str,
        issuer: str,
        subject: str,
        authority_epoch: int = 1,
        status: str = "active",
    ) -> None:
        if principal_id != _principal_id(issuer, subject):
            raise ExecutionAuthorityError("principal id does not match the verified issuer/subject")
        if status not in {"active", "revoked"} or authority_epoch < 1:
            raise ExecutionAuthorityError("invalid principal authority state")
        subject_digest = _client_digest(subject)
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                existing = self.db.execute(
                    "SELECT issuer,subject_digest FROM climax_principals WHERE principal_id=?",
                    (principal_id,),
                ).fetchone()
                if existing is not None and (
                    existing["issuer"] != issuer or existing["subject_digest"] != subject_digest
                ):
                    raise ExecutionAuthorityError("principal immutable identity drifted")
                self.db.execute(
                    """INSERT INTO climax_principals(principal_id,issuer,subject_digest,authority_epoch,status)
                       VALUES(?,?,?,?,?)
                       ON CONFLICT(principal_id) DO UPDATE SET
                         authority_epoch=excluded.authority_epoch,status=excluded.status""",
                    (principal_id, issuer, subject_digest, authority_epoch, status),
                )
                self.db.execute("COMMIT")
            except Exception:
                if self.db.in_transaction:
                    self.db.execute("ROLLBACK")
                raise

    def register_ingress(
        self,
        *,
        ingress_id: str,
        resource_uri: str,
        required_scope: str = EXECUTE_SCOPE,
        client_claim_kind: str = "azp",
        authority_epoch: int = 1,
        status: str = "active",
    ) -> None:
        if not ingress_id or len(ingress_id) > 128:
            raise ExecutionAuthorityError("invalid ingress id")
        if required_scope != EXECUTE_SCOPE:
            raise ExecutionAuthorityError("execution ingress must require the execution-only scope")
        if client_claim_kind not in {"azp", "client_id"}:
            raise ExecutionAuthorityError("unsupported signed client-binding claim")
        if authority_epoch < 1 or status not in {"active", "revoked"}:
            raise ExecutionAuthorityError("invalid ingress authority state")
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                existing = self.db.execute(
                    "SELECT resource_uri,required_scope,client_claim_kind FROM climax_ingresses WHERE ingress_id=?",
                    (ingress_id,),
                ).fetchone()
                immutable = (resource_uri, required_scope, client_claim_kind)
                if existing is not None and tuple(existing) != immutable:
                    raise ExecutionAuthorityError("ingress immutable authority binding drifted")
                self.db.execute(
                    """INSERT INTO climax_ingresses(
                         ingress_id,resource_uri,required_scope,client_claim_kind,authority_epoch,status)
                       VALUES(?,?,?,?,?,?)
                       ON CONFLICT(ingress_id) DO UPDATE SET
                         authority_epoch=excluded.authority_epoch,status=excluded.status""",
                    (ingress_id, resource_uri, required_scope, client_claim_kind, authority_epoch, status),
                )
                self.db.execute("COMMIT")
            except Exception:
                if self.db.in_transaction:
                    self.db.execute("ROLLBACK")
                raise

    def register_connector(
        self,
        *,
        connector_id: str,
        issuer: str,
        client_claim_kind: str,
        client_claim_value: str,
        ingress_id: str,
        authority_epoch: int = 1,
        status: str = "active",
    ) -> None:
        if not connector_id or len(connector_id) > 128:
            raise ExecutionAuthorityError("invalid connector id")
        if client_claim_kind not in {"azp", "client_id"} or not client_claim_value:
            raise ExecutionAuthorityError("invalid connector client binding")
        if authority_epoch < 1 or status not in {"active", "revoked"}:
            raise ExecutionAuthorityError("invalid connector authority state")
        digest = _client_digest(client_claim_value)
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                existing = self.db.execute(
                    """SELECT issuer,client_claim_kind,client_claim_digest,ingress_id
                       FROM climax_connectors WHERE connector_id=?""",
                    (connector_id,),
                ).fetchone()
                immutable = (issuer, client_claim_kind, digest, ingress_id)
                if existing is not None and tuple(existing) != immutable:
                    raise ExecutionAuthorityError("connector immutable identity drifted")
                self.db.execute(
                    """INSERT INTO climax_connectors(
                         connector_id,issuer,client_claim_kind,client_claim_digest,ingress_id,authority_epoch,status)
                       VALUES(?,?,?,?,?,?,?)
                       ON CONFLICT(connector_id) DO UPDATE SET
                         authority_epoch=excluded.authority_epoch,status=excluded.status""",
                    (connector_id, issuer, client_claim_kind, digest, ingress_id, authority_epoch, status),
                )
                self.db.execute("COMMIT")
            except Exception:
                if self.db.in_transaction:
                    self.db.execute("ROLLBACK")
                raise

    def register_capability_grant(
        self,
        *,
        principal_id: str,
        capability_id: str,
        capability_schema_version: int,
        policy_digest: str,
        authority_epoch: int = 1,
        status: str = "active",
    ) -> None:
        if not capability_id or not 1 <= capability_schema_version <= 2**31 - 1:
            raise ExecutionAuthorityError("invalid capability grant identity")
        if len(policy_digest) != 64 or any(c not in "0123456789abcdef" for c in policy_digest):
            raise ExecutionAuthorityError("invalid capability policy digest")
        if authority_epoch < 1 or status not in {"active", "revoked"}:
            raise ExecutionAuthorityError("invalid capability grant authority state")
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                principal = self.db.execute(
                    "SELECT 1 FROM climax_principals WHERE principal_id=?", (principal_id,)
                ).fetchone()
                if principal is None:
                    raise ExecutionAuthorityError("capability principal is not registered")
                existing = self.db.execute(
                    """SELECT policy_digest FROM climax_capability_grants
                       WHERE principal_id=? AND capability_id=? AND capability_schema_version=?""",
                    (principal_id, capability_id, capability_schema_version),
                ).fetchone()
                if existing is not None and existing["policy_digest"] != policy_digest:
                    raise ExecutionAuthorityError("capability policy identity drifted")
                self.db.execute(
                    """INSERT INTO climax_capability_grants(
                         principal_id,capability_id,capability_schema_version,policy_digest,authority_epoch,status)
                       VALUES(?,?,?,?,?,?)
                       ON CONFLICT(principal_id,capability_id,capability_schema_version) DO UPDATE SET
                         authority_epoch=excluded.authority_epoch,status=excluded.status""",
                    (principal_id, capability_id, capability_schema_version, policy_digest, authority_epoch, status),
                )
                self.db.execute("COMMIT")
            except Exception:
                if self.db.in_transaction:
                    self.db.execute("ROLLBACK")
                raise

    def granted_capability_keys(
        self, context: TrustedExecutionContext
    ) -> frozenset[tuple[str, int]]:
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                self._require_context_exact(context)
                rows = self.db.execute(
                    """SELECT capability_id,capability_schema_version
                       FROM climax_capability_grants
                       WHERE principal_id=? AND status='active'
                       ORDER BY capability_id,capability_schema_version""",
                    (context.principal_id,),
                ).fetchall()
                self.db.execute("COMMIT")
                return frozenset(
                    (str(row["capability_id"]), int(row["capability_schema_version"]))
                    for row in rows
                )
            except Exception:
                if self.db.in_transaction:
                    self.db.execute("ROLLBACK")
                raise

    def register_workspace(
        self,
        *,
        workspace_id: str,
        workspace_ref: str,
        generation: int,
        owner_principal_id: str,
        authority_epoch: int = 1,
        status: str = "active",
    ) -> None:
        if not workspace_id or len(workspace_id) > 128 or not workspace_ref:
            raise ExecutionAuthorityError("invalid workspace identity")
        if generation < 1 or authority_epoch < 1 or status not in {"active", "revoked"}:
            raise ExecutionAuthorityError("invalid workspace authority state")
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                principal = self.db.execute(
                    "SELECT 1 FROM climax_principals WHERE principal_id=?",
                    (owner_principal_id,),
                ).fetchone()
                if principal is None:
                    raise ExecutionAuthorityError("workspace owner principal is not registered")
                existing = self.db.execute(
                    """SELECT workspace_ref,generation,owner_principal_id
                       FROM climax_workspaces WHERE workspace_id=?""",
                    (workspace_id,),
                ).fetchone()
                immutable = (workspace_ref, generation, owner_principal_id)
                if existing is not None and tuple(existing) != immutable:
                    raise ExecutionAuthorityError("workspace immutable ownership drifted")
                self.db.execute(
                    """INSERT INTO climax_workspaces(
                         workspace_id,workspace_ref,generation,owner_principal_id,authority_epoch,status)
                       VALUES(?,?,?,?,?,?)
                       ON CONFLICT(workspace_id) DO UPDATE SET
                         authority_epoch=excluded.authority_epoch,status=excluded.status""",
                    (workspace_id, workspace_ref, generation, owner_principal_id, authority_epoch, status),
                )
                self.db.execute("COMMIT")
            except Exception:
                if self.db.in_transaction:
                    self.db.execute("ROLLBACK")
                raise

    def resolve_context(
        self,
        decision: AuthorizationDecision,
        *,
        ingress_id: str,
    ) -> TrustedExecutionContext:
        if not decision.allowed or decision.principal_id is None:
            raise ExecutionAuthorityError("allowed authenticated authorization decision is required")
        if (
            decision.issuer is None
            or decision.subject is None
            or decision.resource_audience is None
            or decision.client_binding_kind is None
            or decision.client_binding_value is None
        ):
            raise ExecutionAuthorityError("verified execution client binding is incomplete")
        if EXECUTE_SCOPE not in decision.granted_scopes:
            raise ExecutionAuthorityError("execution scope is absent")
        if decision.ingress_id != ingress_id:
            raise ExecutionAuthorityError("authorization decision ingress does not match the execution service")
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                principal = self.db.execute(
                    "SELECT * FROM climax_principals WHERE principal_id=?",
                    (decision.principal_id,),
                ).fetchone()
                if (
                    principal is None
                    or principal["status"] != "active"
                    or principal["issuer"] != decision.issuer
                    or principal["subject_digest"] != _client_digest(decision.subject)
                ):
                    raise ExecutionAuthorityError("principal is not active and exact")
                ingress = self.db.execute(
                    "SELECT * FROM climax_ingresses WHERE ingress_id=?",
                    (ingress_id,),
                ).fetchone()
                if (
                    ingress is None
                    or ingress["status"] != "active"
                    or ingress["resource_uri"] != decision.resource_audience
                    or ingress["required_scope"] != EXECUTE_SCOPE
                    or ingress["client_claim_kind"] != decision.client_binding_kind
                ):
                    raise ExecutionAuthorityError("execution ingress is not active and exact")
                connector = self.db.execute(
                    """SELECT * FROM climax_connectors
                       WHERE issuer=? AND client_claim_kind=? AND client_claim_digest=? AND ingress_id=?""",
                    (
                        decision.issuer,
                        decision.client_binding_kind,
                        _client_digest(decision.client_binding_value),
                        ingress_id,
                    ),
                ).fetchone()
                if connector is None or connector["status"] != "active":
                    raise ExecutionAuthorityError("verified connector is not registered and active")
                context = TrustedExecutionContext(
                    principal_id=decision.principal_id,
                    connector_id=str(connector["connector_id"]),
                    ingress_id=ingress_id,
                    issuer=decision.issuer,
                    resource_audience=decision.resource_audience,
                    granted_scopes=decision.granted_scopes,
                    principal_epoch=int(principal["authority_epoch"]),
                    connector_epoch=int(connector["authority_epoch"]),
                    ingress_epoch=int(ingress["authority_epoch"]),
                    token_id_digest=digest_sensitive_identifier(decision.token_id),
                )
                self.db.execute("COMMIT")
                return context
            except Exception:
                if self.db.in_transaction:
                    self.db.execute("ROLLBACK")
                raise

    def list_owned_workspaces(self, context: TrustedExecutionContext) -> tuple[dict[str, Any], ...]:
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                self._require_context_exact(context)
                rows = self.db.execute(
                    """SELECT workspace_id,generation,authority_epoch
                       FROM climax_workspaces
                       WHERE owner_principal_id=? AND status='active'
                       ORDER BY workspace_id""",
                    (context.principal_id,),
                ).fetchall()
                self.db.execute("COMMIT")
                return tuple(
                    {
                        "workspace_id": str(row["workspace_id"]),
                        "workspace_generation": int(row["generation"]),
                        "workspace_authority_epoch": int(row["authority_epoch"]),
                        "role": "owner",
                        "shared_writable": False,
                    }
                    for row in rows
                )
            except Exception:
                if self.db.in_transaction:
                    self.db.execute("ROLLBACK")
                raise

    def replay_admission(
        self,
        context: TrustedExecutionContext,
        *,
        idempotency_key: str,
        request_digest: str,
    ) -> Admission | None:
        """Resolve an existing principal-scoped idempotency key before capacity admission."""
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                self._require_context_exact(context)
                prior = self.db.execute(
                    """SELECT operation_id,request_digest,state
                       FROM climax_execution_requests
                       WHERE principal_id=? AND idempotency_key=?""",
                    (context.principal_id, idempotency_key),
                ).fetchone()
                if prior is None:
                    self.db.execute("COMMIT")
                    return None
                if prior["request_digest"] != request_digest:
                    raise IdempotencyConflict("idempotency key was reused with a different execution request")
                self._append_audit(
                    {
                        "event": "execution_replay_existing",
                        "operation_id": prior["operation_id"],
                        "principal_id": context.principal_id,
                        "connector_id": context.connector_id,
                        "ingress_id": context.ingress_id,
                        "request_digest": request_digest,
                        "at_ns": time.time_ns(),
                    }
                )
                self.db.execute("COMMIT")
                return Admission(str(prior["operation_id"]), True, str(prior["state"]))
            except Exception:
                if self.db.in_transaction:
                    self.db.execute("ROLLBACK")
                raise

    def admit(
        self,
        *,
        context: TrustedExecutionContext,
        operation_id: str,
        workspace_id: str,
        workspace_generation: int,
        capability: PublicCapability,
        typed_parameters: Mapping[str, Any],
        idempotency_key: str,
        request_digest: str,
        correlation_id: str,
    ) -> Admission:
        if not operation_id or len(operation_id) > 128:
            raise ExecutionAuthorityError("invalid server operation id")
        if not 1 <= len(idempotency_key) <= 128 or any(ord(c) < 0x21 or ord(c) > 0x7E for c in idempotency_key):
            raise ExecutionAuthorityError("invalid idempotency key")
        if len(request_digest) != 64:
            raise ExecutionAuthorityError("invalid request digest")
        parameters_json = json.dumps(
            dict(typed_parameters), sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
        )
        if len(parameters_json.encode("utf-8")) > 262_144:
            raise ExecutionAuthorityError("typed parameters exceed durable admission bound")
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                self._require_context_exact(context)
                workspace = self.db.execute(
                    "SELECT * FROM climax_workspaces WHERE workspace_id=?",
                    (workspace_id,),
                ).fetchone()
                if (
                    workspace is None
                    or workspace["status"] != "active"
                    or workspace["owner_principal_id"] != context.principal_id
                    or int(workspace["generation"]) != workspace_generation
                ):
                    raise ExecutionOwnershipError("workspace is not privately owned by this principal")
                grant = self.db.execute(
                    """SELECT authority_epoch,status,policy_digest
                       FROM climax_capability_grants
                       WHERE principal_id=? AND capability_id=? AND capability_schema_version=?""",
                    (context.principal_id, capability.capability_id, capability.capability_schema_version),
                ).fetchone()
                if (
                    grant is None
                    or grant["status"] != "active"
                    or grant["policy_digest"] != capability.policy_digest
                ):
                    raise ExecutionAuthorityError("capability is not granted to this principal under the exact policy")
                prior = self.db.execute(
                    """SELECT operation_id,request_digest,state
                       FROM climax_execution_requests
                       WHERE principal_id=? AND idempotency_key=?""",
                    (context.principal_id, idempotency_key),
                ).fetchone()
                if prior is not None:
                    if prior["request_digest"] != request_digest:
                        raise IdempotencyConflict("idempotency key was reused with a different execution request")
                    self._append_audit(
                        {
                            "event": "execution_replay_existing",
                            "operation_id": prior["operation_id"],
                            "principal_id": context.principal_id,
                            "connector_id": context.connector_id,
                            "ingress_id": context.ingress_id,
                            "workspace_id": workspace_id,
                            "capability_id": capability.capability_id,
                            "request_digest": request_digest,
                            "at_ns": time.time_ns(),
                        }
                    )
                    self.db.execute("COMMIT")
                    return Admission(str(prior["operation_id"]), True, str(prior["state"]))
                now = time.time_ns()
                self.db.execute(
                    """INSERT INTO climax_execution_requests(
                         operation_id,principal_id,connector_id,ingress_id,resource_audience,
                         workspace_id,workspace_ref,workspace_generation,capability_id,
                         capability_schema_version,policy_id,policy_digest,effect_class,replay_class,
                         principal_epoch,connector_epoch,ingress_epoch,workspace_epoch,capability_epoch,
                         idempotency_key,request_digest,correlation_id,parameters_json,state,created_at_ns)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        operation_id,
                        context.principal_id,
                        context.connector_id,
                        context.ingress_id,
                        context.resource_audience,
                        workspace_id,
                        workspace["workspace_ref"],
                        workspace_generation,
                        capability.capability_id,
                        capability.capability_schema_version,
                        capability.policy_id,
                        capability.policy_digest,
                        capability.effect_class,
                        capability.replay_class,
                        context.principal_epoch,
                        context.connector_epoch,
                        context.ingress_epoch,
                        int(workspace["authority_epoch"]),
                        int(grant["authority_epoch"]),
                        idempotency_key,
                        request_digest,
                        correlation_id,
                        parameters_json,
                        "admitted",
                        now,
                    ),
                )
                self._append_audit(
                    {
                        "event": "execution_admitted",
                        "operation_id": operation_id,
                        "principal_id": context.principal_id,
                        "connector_id": context.connector_id,
                        "ingress_id": context.ingress_id,
                        "resource_audience": context.resource_audience,
                        "workspace_id": workspace_id,
                        "workspace_generation": workspace_generation,
                        "capability_id": capability.capability_id,
                        "capability_schema_version": capability.capability_schema_version,
                        "policy_id": capability.policy_id,
                        "policy_digest": capability.policy_digest,
                        "request_digest": request_digest,
                        "correlation_id": correlation_id,
                        "at_ns": now,
                    }
                )
                self.db.execute("COMMIT")
                return Admission(operation_id, False, "admitted")
            except Exception:
                if self.db.in_transaction:
                    self.db.execute("ROLLBACK")
                raise

    def begin_dispatch(self, operation_id: str) -> dict[str, Any] | None:
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                row = self.db.execute(
                    "SELECT * FROM climax_execution_requests WHERE operation_id=?",
                    (operation_id,),
                ).fetchone()
                if row is None or row["state"] not in {"admitted", "pre_t0_failed"}:
                    self.db.execute("COMMIT")
                    return None
                if not self._snapshot_exact(row):
                    self.db.execute(
                        "UPDATE climax_execution_requests SET state='cancelled_pre_t0' WHERE operation_id=?",
                        (operation_id,),
                    )
                    self._append_audit(
                        {"event": "execution_pre_t0_authority_rejected", "operation_id": operation_id, "at_ns": time.time_ns()}
                    )
                    self.db.execute("COMMIT")
                    return None
                self.db.execute(
                    "UPDATE climax_execution_requests SET state='dispatching' WHERE operation_id=?",
                    (operation_id,),
                )
                payload = dict(row)
                payload["typed_parameters"] = json.loads(str(row["parameters_json"]))
                self._append_audit(
                    {"event": "execution_dispatching", "operation_id": operation_id, "at_ns": time.time_ns()}
                )
                self.db.execute("COMMIT")
                return payload
            except Exception:
                if self.db.in_transaction:
                    self.db.execute("ROLLBACK")
                raise

    def settle_dispatch_coordination(self, operation_id: str) -> None:
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                request = self.db.execute(
                    "SELECT state FROM climax_execution_requests WHERE operation_id=?",
                    (operation_id,),
                ).fetchone()
                if request is None:
                    self.db.execute("COMMIT")
                    return
                operation = self.db.execute(
                    "SELECT 1 FROM operations WHERE operation_id=?",
                    (operation_id,),
                ).fetchone()
                if operation is not None and request["state"] == "dispatching":
                    self.db.execute(
                        "UPDATE climax_execution_requests SET state='kernel_observed' WHERE operation_id=?",
                        (operation_id,),
                    )
                elif operation is None and request["state"] == "dispatching":
                    self.db.execute(
                        "UPDATE climax_execution_requests SET state='pre_t0_failed' WHERE operation_id=?",
                        (operation_id,),
                    )
                self.db.execute("COMMIT")
            except Exception:
                if self.db.in_transaction:
                    self.db.execute("ROLLBACK")
                raise

    def owned_operation(self, context: TrustedExecutionContext, operation_id: str) -> OwnedOperation:
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                self._require_context_exact(context)
                request = self.db.execute(
                    "SELECT * FROM climax_execution_requests WHERE operation_id=?",
                    (operation_id,),
                ).fetchone()
                if request is None or request["principal_id"] != context.principal_id:
                    raise ExecutionOwnershipError("operation is not owned by the authenticated principal")
                operation = self.db.execute(
                    """SELECT operation_id,state,effect_started,result_json,cleanup_state,
                              created_at_ns,effect_started_at_ns,terminal_at_ns
                       FROM operations WHERE operation_id=?""",
                    (operation_id,),
                ).fetchone()
                self._append_audit(
                    {
                        "event": "execution_status_or_result_delivered",
                        "operation_id": operation_id,
                        "recipient_principal_id": context.principal_id,
                        "recipient_connector_id": context.connector_id,
                        "ingress_id": context.ingress_id,
                        "workspace_id": request["workspace_id"],
                        "workspace_generation": int(request["workspace_generation"]),
                        "capability_id": request["capability_id"],
                        "capability_schema_version": int(request["capability_schema_version"]),
                        "policy_id": request["policy_id"],
                        "policy_digest": request["policy_digest"],
                        "request_digest": request["request_digest"],
                        "kernel_state": None if operation is None else operation["state"],
                        "result_delivered": bool(operation is not None and operation["result_json"]),
                        "at_ns": time.time_ns(),
                    }
                )
                self.db.execute("COMMIT")
                return OwnedOperation(dict(request), dict(operation) if operation is not None else None)
            except Exception:
                if self.db.in_transaction:
                    self.db.execute("ROLLBACK")
                raise

    def authorize_cancel(self, context: TrustedExecutionContext, operation_id: str) -> str:
        """Return ``pre_t0_cancelled`` or ``kernel`` after one owner-bound transaction."""
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                self._require_context_exact(context)
                request = self.db.execute(
                    "SELECT * FROM climax_execution_requests WHERE operation_id=?",
                    (operation_id,),
                ).fetchone()
                if request is None or request["principal_id"] != context.principal_id:
                    raise ExecutionOwnershipError("operation is not owned by the authenticated principal")
                kernel = self.db.execute(
                    "SELECT state FROM operations WHERE operation_id=?",
                    (operation_id,),
                ).fetchone()
                now = time.time_ns()
                if kernel is None:
                    self.db.execute(
                        "UPDATE climax_execution_requests SET state='cancelled_pre_t0' WHERE operation_id=?",
                        (operation_id,),
                    )
                    outcome = "pre_t0_cancelled"
                else:
                    outcome = "kernel"
                self._append_audit(
                    {
                        "event": "execution_cancel_requested",
                        "operation_id": operation_id,
                        "principal_id": context.principal_id,
                        "connector_id": context.connector_id,
                        "ingress_id": context.ingress_id,
                        "dispatch": outcome,
                        "at_ns": now,
                    }
                )
                self.db.execute("COMMIT")
                return outcome
            except Exception:
                if self.db.in_transaction:
                    self.db.execute("ROLLBACK")
                raise

    def recovery_candidates(self) -> tuple[str, ...]:
        with self._lock:
            rows = self.db.execute(
                """SELECT operation_id FROM climax_execution_requests
                   WHERE state IN ('admitted','dispatching','pre_t0_failed')
                   ORDER BY created_at_ns"""
            ).fetchall()
            return tuple(str(row["operation_id"]) for row in rows)

    def recovery_disposition(self, operation_id: str) -> str:
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                request = self.db.execute(
                    "SELECT * FROM climax_execution_requests WHERE operation_id=?",
                    (operation_id,),
                ).fetchone()
                if request is None:
                    self.db.execute("COMMIT")
                    return "absent"
                kernel = self.db.execute(
                    "SELECT state FROM operations WHERE operation_id=?",
                    (operation_id,),
                ).fetchone()
                if kernel is not None:
                    self.db.execute(
                        "UPDATE climax_execution_requests SET state='kernel_observed' WHERE operation_id=?",
                        (operation_id,),
                    )
                    self.db.execute("COMMIT")
                    return "kernel"
                if not self._snapshot_exact(request):
                    self.db.execute(
                        "UPDATE climax_execution_requests SET state='cancelled_pre_t0' WHERE operation_id=?",
                        (operation_id,),
                    )
                    self.db.execute("COMMIT")
                    return "cancelled"
                self.db.execute(
                    "UPDATE climax_execution_requests SET state='admitted' WHERE operation_id=?",
                    (operation_id,),
                )
                self.db.execute("COMMIT")
                return "requeue"
            except Exception:
                if self.db.in_transaction:
                    self.db.execute("ROLLBACK")
                raise

    def revoke_capability(
        self, principal_id: str, capability_id: str, capability_schema_version: int
    ) -> None:
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                row = self.db.execute(
                    """SELECT authority_epoch FROM climax_capability_grants
                       WHERE principal_id=? AND capability_id=? AND capability_schema_version=?""",
                    (principal_id, capability_id, capability_schema_version),
                ).fetchone()
                if row is None:
                    raise KeyError((principal_id, capability_id, capability_schema_version))
                new_epoch = int(row["authority_epoch"]) + 1
                self.db.execute(
                    """UPDATE climax_capability_grants
                       SET authority_epoch=?,status='revoked'
                       WHERE principal_id=? AND capability_id=? AND capability_schema_version=?""",
                    (new_epoch, principal_id, capability_id, capability_schema_version),
                )
                self._append_audit(
                    {
                        "event": "execution_capability_revoked",
                        "principal_id": principal_id,
                        "capability_id": capability_id,
                        "capability_schema_version": capability_schema_version,
                        "authority_epoch": new_epoch,
                        "at_ns": time.time_ns(),
                    }
                )
                self.db.execute("COMMIT")
            except Exception:
                if self.db.in_transaction:
                    self.db.execute("ROLLBACK")
                raise

    def revoke_principal(self, principal_id: str) -> None:
        self._revoke("climax_principals", "principal_id", principal_id)

    def revoke_connector(self, connector_id: str) -> None:
        self._revoke("climax_connectors", "connector_id", connector_id)

    def revoke_ingress(self, ingress_id: str) -> None:
        self._revoke("climax_ingresses", "ingress_id", ingress_id)

    def revoke_workspace(self, workspace_id: str) -> None:
        self._revoke("climax_workspaces", "workspace_id", workspace_id)

    def _revoke(self, table: str, key: str, value: str) -> None:
        allowed = {
            ("climax_principals", "principal_id"),
            ("climax_connectors", "connector_id"),
            ("climax_ingresses", "ingress_id"),
            ("climax_workspaces", "workspace_id"),
        }
        if (table, key) not in allowed:
            raise ValueError("unsupported authority table")
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                row = self.db.execute(
                    f"SELECT authority_epoch FROM {table} WHERE {key}=?", (value,)
                ).fetchone()
                if row is None:
                    raise KeyError(value)
                new_epoch = int(row["authority_epoch"]) + 1
                self.db.execute(
                    f"UPDATE {table} SET authority_epoch=?,status='revoked' WHERE {key}=?",
                    (new_epoch, value),
                )
                self._append_audit(
                    {
                        "event": "execution_authority_revoked",
                        "authority_table": table,
                        "authority_key": key,
                        "authority_id": value,
                        "authority_epoch": new_epoch,
                        "at_ns": time.time_ns(),
                    }
                )
                self.db.execute("COMMIT")
            except Exception:
                if self.db.in_transaction:
                    self.db.execute("ROLLBACK")
                raise

    def _require_context_exact(self, context: TrustedExecutionContext) -> None:
        principal = self.db.execute(
            "SELECT authority_epoch,status FROM climax_principals WHERE principal_id=?",
            (context.principal_id,),
        ).fetchone()
        connector = self.db.execute(
            "SELECT authority_epoch,status,ingress_id FROM climax_connectors WHERE connector_id=?",
            (context.connector_id,),
        ).fetchone()
        ingress = self.db.execute(
            "SELECT authority_epoch,status,resource_uri,required_scope FROM climax_ingresses WHERE ingress_id=?",
            (context.ingress_id,),
        ).fetchone()
        if (
            principal is None
            or connector is None
            or ingress is None
            or principal["status"] != "active"
            or connector["status"] != "active"
            or ingress["status"] != "active"
            or int(principal["authority_epoch"]) != context.principal_epoch
            or int(connector["authority_epoch"]) != context.connector_epoch
            or int(ingress["authority_epoch"]) != context.ingress_epoch
            or connector["ingress_id"] != context.ingress_id
            or ingress["resource_uri"] != context.resource_audience
            or ingress["required_scope"] not in context.granted_scopes
        ):
            raise ExecutionAuthorityError("trusted execution context is stale or revoked")

    def _snapshot_exact(self, row: sqlite3.Row) -> bool:
        principal = self.db.execute(
            "SELECT authority_epoch,status FROM climax_principals WHERE principal_id=?", (row["principal_id"],)
        ).fetchone()
        connector = self.db.execute(
            "SELECT authority_epoch,status,ingress_id FROM climax_connectors WHERE connector_id=?", (row["connector_id"],)
        ).fetchone()
        ingress = self.db.execute(
            "SELECT authority_epoch,status,resource_uri FROM climax_ingresses WHERE ingress_id=?", (row["ingress_id"],)
        ).fetchone()
        workspace = self.db.execute(
            "SELECT authority_epoch,status,owner_principal_id,generation,workspace_ref FROM climax_workspaces WHERE workspace_id=?",
            (row["workspace_id"],),
        ).fetchone()
        grant = self.db.execute(
            """SELECT authority_epoch,status,policy_digest FROM climax_capability_grants
               WHERE principal_id=? AND capability_id=? AND capability_schema_version=?""",
            (row["principal_id"], row["capability_id"], row["capability_schema_version"]),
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
            and int(principal["authority_epoch"]) == int(row["principal_epoch"])
            and int(connector["authority_epoch"]) == int(row["connector_epoch"])
            and int(ingress["authority_epoch"]) == int(row["ingress_epoch"])
            and int(workspace["authority_epoch"]) == int(row["workspace_epoch"])
            and int(grant["authority_epoch"]) == int(row["capability_epoch"])
            and grant["policy_digest"] == row["policy_digest"]
            and connector["ingress_id"] == row["ingress_id"]
            and ingress["resource_uri"] == row["resource_audience"]
            and workspace["owner_principal_id"] == row["principal_id"]
            and int(workspace["generation"]) == int(row["workspace_generation"])
            and workspace["workspace_ref"] == row["workspace_ref"]
            and row["state"] not in {"cancelled_pre_t0"}
        )


__all__ = [
    "Admission",
    "ExecutionAuthorityError",
    "ExecutionAuthorityStore",
    "ExecutionOwnershipError",
    "IdempotencyConflict",
    "OwnedOperation",
]
