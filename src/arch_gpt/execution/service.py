from __future__ import annotations

import json
import secrets
from collections.abc import Mapping
from typing import Any, Callable

from arch_gpt.security.auth import AuthorizationDecision

from .coordinator import ExecutionCoordinator
from .model import TrustedExecutionContext, canonical_request_digest
from .policy import ExecutionPolicyError, PublicCapabilityPolicy
from .store import ExecutionAuthorityStore, ExecutionOwnershipError, IdempotencyConflict


class ExecutionServiceError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class DeterministicExecutionService:
    def __init__(
        self,
        authority: ExecutionAuthorityStore,
        policy: PublicCapabilityPolicy,
        coordinator: ExecutionCoordinator,
        *,
        ingress_id: str,
        operation_id_factory: Callable[[], str] | None = None,
    ) -> None:
        if not ingress_id or len(ingress_id) > 128:
            raise ValueError("invalid execution ingress id")
        self.authority = authority
        self.policy = policy
        self.coordinator = coordinator
        self.ingress_id = ingress_id
        self._operation_id_factory = operation_id_factory or (lambda: "op_" + secrets.token_hex(16))

    def trusted_context(self, decision: AuthorizationDecision) -> TrustedExecutionContext:
        try:
            return self.authority.resolve_context(decision, ingress_id=self.ingress_id)
        except Exception as exc:
            raise ExecutionServiceError("authority_unverified", "execution authority could not be resolved") from exc

    def list_workspaces(self, context: TrustedExecutionContext) -> dict[str, Any]:
        try:
            return {"workspaces": list(self.authority.list_owned_workspaces(context))}
        except Exception as exc:
            raise ExecutionServiceError("authority_unverified", "workspace authority could not be resolved") from exc

    def list_capabilities(self, context: TrustedExecutionContext) -> dict[str, Any]:
        try:
            allowed = self.authority.granted_capability_keys(context)
            return {"capabilities": list(self.policy.list_capabilities(context, allowed))}
        except ExecutionPolicyError as exc:
            raise ExecutionServiceError("authority_unverified", str(exc)) from exc

    def submit(self, context: TrustedExecutionContext, request: Mapping[str, Any]) -> dict[str, Any]:
        workspace_id = _required_string(request, "workspace_id", 128)
        generation = _required_int(request, "workspace_generation", minimum=1)
        capability_id = _required_string(request, "capability_id", 128)
        capability_version = _required_int(request, "capability_schema_version", minimum=1)
        typed_parameters = request.get("typed_parameters", {})
        if not isinstance(typed_parameters, Mapping):
            raise ExecutionServiceError("invalid_request", "typed_parameters must be an object")
        idempotency_key = _required_string(request, "idempotency_key", 128)
        correlation_id = _required_string(request, "correlation_id", 128)
        allowed = {
            "workspace_id",
            "workspace_generation",
            "capability_id",
            "capability_schema_version",
            "typed_parameters",
            "idempotency_key",
            "correlation_id",
        }
        if set(request) - allowed:
            raise ExecutionServiceError("invalid_request", "execution request contains unsupported fields")
        try:
            capability = self.policy.require(
                context, capability_id, capability_version, typed_parameters
            )
        except ExecutionPolicyError as exc:
            raise ExecutionServiceError("policy_rejected", str(exc)) from exc
        digest = canonical_request_digest(
            workspace_id=workspace_id,
            workspace_generation=generation,
            capability_id=capability_id,
            capability_schema_version=capability_version,
            typed_parameters=typed_parameters,
        )
        try:
            replay = self.authority.replay_admission(
                context, idempotency_key=idempotency_key, request_digest=digest
            )
        except IdempotencyConflict as exc:
            raise ExecutionServiceError("idempotency_conflict", str(exc)) from exc
        except Exception as exc:
            raise ExecutionServiceError("authority_unverified", "idempotency authority could not be resolved") from exc
        if replay is not None:
            return {
                "operation_id": replay.operation_id,
                "state": replay.request_state,
                "existing": True,
                "request_digest": digest,
            }
        if not self.coordinator.reserve_submission_slot():
            raise ExecutionServiceError("capacity_exhausted", "bounded execution capacity is exhausted")
        reserved = True
        try:
            operation_id = self._operation_id_factory()
            admission = self.authority.admit(
                context=context,
                operation_id=operation_id,
                workspace_id=workspace_id,
                workspace_generation=generation,
                capability=capability,
                typed_parameters=typed_parameters,
                idempotency_key=idempotency_key,
                request_digest=digest,
                correlation_id=correlation_id,
            )
            if admission.existing:
                self.coordinator.release_submission_slot()
                reserved = False
                return {
                    "operation_id": admission.operation_id,
                    "state": admission.request_state,
                    "existing": True,
                    "request_digest": digest,
                }
            self.coordinator.schedule_reserved(admission.operation_id)
            reserved = False
            return {
                "operation_id": admission.operation_id,
                "state": admission.request_state,
                "existing": False,
                "request_digest": digest,
            }
        except IdempotencyConflict as exc:
            raise ExecutionServiceError("idempotency_conflict", str(exc)) from exc
        except ExecutionOwnershipError as exc:
            raise ExecutionServiceError("unauthorized_workspace", str(exc)) from exc
        except ExecutionServiceError:
            raise
        except Exception as exc:
            raise ExecutionServiceError("internal_error", "deterministic execution admission failed") from exc
        finally:
            if reserved:
                self.coordinator.release_submission_slot()

    def get(self, context: TrustedExecutionContext, operation_id: str) -> dict[str, Any]:
        _validate_operation_id(operation_id)
        try:
            owned = self.authority.owned_operation(context, operation_id)
        except ExecutionOwnershipError as exc:
            raise ExecutionServiceError("operation_not_found", "operation is unavailable to this principal") from exc
        except Exception as exc:
            raise ExecutionServiceError("authority_unverified", "operation authority could not be resolved") from exc
        request = owned.request
        kernel = owned.kernel_operation
        result: dict[str, Any] = {
            "operation_id": operation_id,
            "workspace_id": request["workspace_id"],
            "workspace_generation": int(request["workspace_generation"]),
            "capability_id": request["capability_id"],
            "capability_schema_version": int(request["capability_schema_version"]),
            "dispatch_state": request["state"],
            "request_digest": request["request_digest"],
        }
        if kernel is None:
            result.update(
                {
                    "state": request["state"],
                    "effect_started": False,
                    "result": None,
                    "cleanup_state": None,
                }
            )
            return result
        payload = None
        if kernel.get("result_json"):
            try:
                payload = json.loads(str(kernel["result_json"]))
            except Exception:
                payload = {"code": "invalid_stored_result"}
        result.update(
            {
                "state": kernel["state"],
                "effect_started": bool(kernel["effect_started"]),
                "result": payload,
                "cleanup_state": kernel.get("cleanup_state"),
            }
        )
        return result

    def cancel(self, context: TrustedExecutionContext, operation_id: str) -> dict[str, Any]:
        _validate_operation_id(operation_id)
        try:
            disposition = self.authority.authorize_cancel(context, operation_id)
        except ExecutionOwnershipError as exc:
            raise ExecutionServiceError("operation_not_found", "operation is unavailable to this principal") from exc
        except Exception as exc:
            raise ExecutionServiceError("authority_unverified", "cancellation authority could not be resolved") from exc
        if disposition == "pre_t0_cancelled":
            return {"operation_id": operation_id, "state": "cancelled_pre_t0", "effect_started": False}
        try:
            row = self.coordinator.cancel_kernel(operation_id)
        except Exception as exc:
            raise ExecutionServiceError("cancel_failed", "kernel cancellation could not be completed") from exc
        state = None if row is None else row.get("state")
        return {"operation_id": operation_id, "state": state or "kernel_unavailable", "effect_started": bool(row and row.get("effect_started"))}


def _required_string(payload: Mapping[str, Any], key: str, maximum: int) -> str:
    value = payload.get(key)
    if not isinstance(value, str) or not value or len(value) > maximum or "\x00" in value:
        raise ExecutionServiceError("invalid_request", f"{key} is invalid")
    return value


def _required_int(payload: Mapping[str, Any], key: str, *, minimum: int) -> int:
    value = payload.get(key)
    if not isinstance(value, int) or isinstance(value, bool) or value < minimum or value > 2**31 - 1:
        raise ExecutionServiceError("invalid_request", f"{key} is invalid")
    return value


def _validate_operation_id(operation_id: str) -> None:
    if not isinstance(operation_id, str) or not operation_id or len(operation_id) > 128 or "\x00" in operation_id:
        raise ExecutionServiceError("invalid_request", "operation_id is invalid")


__all__ = ["DeterministicExecutionService", "ExecutionServiceError"]
