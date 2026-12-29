from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Any, Mapping, Protocol

from .artifacts import ArtifactRegistry
from .capability import CapabilityRegistry
from .context import OperationContext, OperationContextBroker, sealed_stdin_fd
from .containment import LinuxContainmentProbe
from .errors import ErrorCode, KernelError
from .model import OperationState, ReadinessReport, StdinDescriptor
from .storage import DurableStore
from .workspace import WorkspaceRegistry


@dataclass(frozen=True, slots=True)
class DriverResult:
    terminal_state: OperationState
    result: Mapping[str, Any]
    cleanup_state: str
    cleanup_proven: bool


class DeterministicDriver(Protocol):
    driver_id: str
    backend_version: str

    def probe(self) -> tuple[bool, tuple[str, ...]]: ...
    def prepare(self, operation_id: str) -> str: ...
    def recover(self, operation_id: str, containment_identity: str | None) -> bool: ...
    def abort_prepared(self, operation_id: str) -> bool: ...
    def execute(self, operation_id: str, *, cancel_event: threading.Event) -> DriverResult: ...


class NativeExecutionKernel:
    """Stable, Pi-independent deterministic kernel boundary."""

    def __init__(
        self,
        *,
        store: DurableStore,
        registry: CapabilityRegistry,
        driver: DeterministicDriver,
        workspace_registry: WorkspaceRegistry,
        artifact_registry: ArtifactRegistry | None = None,
        context_broker: OperationContextBroker | None = None,
        containment_probe: LinuxContainmentProbe | None = None,
    ) -> None:
        self.store = store
        self.registry = registry
        self.driver = driver
        self.workspace_registry = workspace_registry
        self.artifact_registry = artifact_registry
        self.context_broker = context_broker or OperationContextBroker()
        self.containment_probe = containment_probe or LinuxContainmentProbe()
        self._cancel: dict[str, threading.Event] = {}
        self._mu = threading.RLock()
        self._recovery_complete = False
        self._recovery_errors: tuple[str, ...] = ()

    def _recover_startup(self) -> None:
        if self._recovery_complete:
            return
        errors: list[str] = []
        recover = getattr(self.driver, "recover", None)
        rows = self.store.list_nonterminal()
        if recover is None and rows:
            self._recovery_errors = ("driver_recovery_missing",)
            return
        for row in rows:
            try:
                cleanup = bool(recover(row["operation_id"], row["containment_identity"])) if recover else True
                if row["effect_started"]:
                    # Effect settlement remains unknown even when stale authority
                    # can be revoked after restart.
                    self.store.recover_terminalize(
                        row["operation_id"], no_effect_proven=False, cleanup_proven=cleanup,
                        cancellation_requested=row["state"] == OperationState.CANCELLING.value,
                    )
                else:
                    # T1 never committed, so GO was never durably released.
                    self.store.recover_terminalize(
                        row["operation_id"], no_effect_proven=True, cleanup_proven=cleanup,
                        cancellation_requested=row["state"] == OperationState.CANCELLING.value,
                    )
            except Exception as exc:
                errors.append(f"recovery_failed:{row['operation_id']}:{type(exc).__name__}")
        self._recovery_errors = tuple(errors)
        self._recovery_complete = not errors

    def readiness(self) -> ReadinessReport:
        self._recover_startup()
        report = self.containment_probe.check()
        reasons = [*report.reasons, *self._recovery_errors]
        if not self._recovery_complete:
            reasons.append("startup_recovery_incomplete")
        if getattr(self.driver, "driver_id", None) != "pi_kernel_driver":
            reasons.append("driver_id_mismatch")
        if getattr(self.driver, "backend_version", None) != "0.84.2":
            reasons.append("pi_backend_version_mismatch")
        if self.artifact_registry is None:
            reasons.append("artifact_registry_missing")
        probe = getattr(self.driver, "probe", None)
        if probe is None:
            reasons.append("driver_containment_probe_missing")
        else:
            ok, driver_reasons = probe()
            if not ok:
                reasons.extend(driver_reasons)
        return ReadinessReport(ready=not reasons, reasons=tuple(dict.fromkeys(reasons)))

    def open_workspace(self, *, execution_workspace_ref: str, generation: int) -> None:
        self.workspace_registry.open(execution_workspace_ref, generation)

    def close_workspace(self, *, execution_workspace_ref: str, generation: int) -> None:
        self.workspace_registry.close(execution_workspace_ref, generation)

    @staticmethod
    def _abort_proven(driver: DeterministicDriver, operation_id: str) -> bool:
        """Ask the driver to prove cleanup even when prepare() never returned.

        A driver that acquired no resource may return True. Missing/failed cleanup
        proof is conservative uncertainty, never an implicit clean failure.
        """
        abort = getattr(driver, "abort_prepared", None)
        if abort is None:
            return False
        try:
            return bool(abort(operation_id))
        except Exception:
            return False

    def execute_deterministic(
        self,
        *,
        operation_id: str,
        correlation_id: str,
        execution_workspace_ref: str,
        workspace_binding_generation: int,
        capability_id: str,
        capability_schema_version: int,
        typed_parameters: Mapping[str, Any],
        stdin_descriptor: StdinDescriptor,
        stdin_payload: bytes | None = None,
    ) -> dict[str, Any]:
        def reject(code: ErrorCode) -> None:
            self.store.record_rejection(
                operation_id=operation_id, correlation_id=correlation_id,
                workspace_ref=execution_workspace_ref, capability_id=capability_id,
                capability_schema_version=capability_schema_version, decision_code=code.value,
            )

        ready = self.readiness()
        if not ready.ready:
            reject(ErrorCode.CONTAINMENT_REJECTED)
            raise KernelError(ErrorCode.CONTAINMENT_REJECTED, ",".join(ready.reasons))
        try:
            stdin_descriptor.validate(stdin_payload)
        except ValueError as exc:
            reject(ErrorCode.INVALID_REQUEST)
            raise KernelError(ErrorCode.INVALID_REQUEST, str(exc)) from exc
        try:
            workspace = self.workspace_registry.acquire(execution_workspace_ref, workspace_binding_generation)
        except KernelError:
            reject(ErrorCode.UNAUTHORIZED_WORKSPACE)
            raise
        workspace_leased = True

        def release_workspace() -> None:
            nonlocal workspace_leased
            if workspace_leased:
                self.workspace_registry.release(execution_workspace_ref, workspace_binding_generation)
                workspace_leased = False

        try:
            plan = self.registry.build_plan(
                operation_id=operation_id,
                execution_workspace_ref=execution_workspace_ref,
                workspace_binding_generation=workspace_binding_generation,
                capability_id=capability_id,
                capability_schema_version=capability_schema_version,
                typed_parameters=typed_parameters,
                stdin_descriptor=stdin_descriptor,
                authorized_mount_identities=(workspace.mount_identity,),
            )
        except KernelError as exc:
            release_workspace()
            reject(exc.code)
            raise
        except ValueError as exc:
            release_workspace()
            reject(ErrorCode.INVALID_REQUEST)
            raise KernelError(ErrorCode.INVALID_REQUEST, str(exc)) from exc
        try:
            reservation = self.store.reserve(plan, correlation_id=correlation_id)
        except Exception:
            release_workspace()
            raise
        if reservation.existing:
            existing = self.store.get(operation_id)
            assert existing is not None
            release_workspace()
            return existing

        # Cancellation acceptance is meaningful from durable T0 onward, not only
        # after T1. Register the signal before any containment preparation.
        cancel = threading.Event()
        with self._mu:
            self._cancel[operation_id] = cancel

        context_registered = False
        try:
            if self.artifact_registry is None:
                raise KernelError(ErrorCode.CONTAINMENT_REJECTED, "artifact registry unavailable")
            opened = self.artifact_registry.open_verified(plan.executable_identity)
            runtime_artifacts = []
            try:
                runtime_specs = self.registry.runtime_artifacts(plan.capability_id, plan.capability_schema_version)
                if opened.elf_interpreter is not None and not any(
                    spec.target_path == opened.elf_interpreter for spec in runtime_specs
                ):
                    raise KernelError(
                        ErrorCode.POLICY_REJECTED,
                        "dynamic ELF capability is missing its pinned interpreter artifact",
                    )
                for spec in runtime_specs:
                    runtime_artifacts.append(self.artifact_registry.open_runtime_verified(spec))
                stdin_fd = sealed_stdin_fd(plan.stdin_descriptor.mode, stdin_payload)
            except Exception:
                import os
                os.close(opened.fd)
                for artifact in runtime_artifacts:
                    os.close(artifact.fd)
                raise
            self.context_broker.register(OperationContext(
                plan=plan, workspace=workspace, executable_fd=opened.fd, stdin_fd=stdin_fd,
                runtime_artifacts=tuple(runtime_artifacts),
            ))
            context_registered = True
            # prepare() may acquire resources before it can return. Its cleanup
            # contract is therefore queried unconditionally on any exception.
            containment_identity = self.driver.prepare(operation_id)
        except Exception as exc:
            cleanup_proven = self._abort_proven(self.driver, operation_id)
            if context_registered:
                cleanup_proven = self.context_broker.remove(operation_id) and cleanup_proven
                context_registered = False
            current = self.store.get(operation_id)
            cancellation_requested = bool(current and current["state"] == OperationState.CANCELLING.value)
            no_effect_state = OperationState.CANCELLED if cancellation_requested else OperationState.FAILED
            self.store.terminalize(
                operation_id,
                no_effect_state if cleanup_proven else OperationState.OUTCOME_UNKNOWN,
                result={
                    "code": (ErrorCode.CANCELLED if cancellation_requested else ErrorCode.CONTAINMENT_REJECTED).value,
                    "phase": "pre_effect_prepare",
                    "detail": type(exc).__name__,
                },
                cleanup_state="proven_no_effect" if cleanup_proven else "pre_effect_cleanup_uncertain",
                cleanup_proven=cleanup_proven,
            )
            release_workspace()
            with self._mu:
                self._cancel.pop(operation_id, None)
            if isinstance(exc, KernelError):
                raise
            raise KernelError(ErrorCode.CONTAINMENT_REJECTED, "pre-effect containment preparation failed") from exc

        # A cancellation accepted while prepare() was running must settle before
        # T1. The operation is durably `cancelling` before this in-memory event.
        if cancel.is_set():
            cleanup_proven = self._abort_proven(self.driver, operation_id)
            if context_registered:
                cleanup_proven = self.context_broker.remove(operation_id) and cleanup_proven
                context_registered = False
            self.store.terminalize(
                operation_id,
                OperationState.CANCELLED if cleanup_proven else OperationState.OUTCOME_UNKNOWN,
                result={"code": ErrorCode.CANCELLED.value, "phase": "pre_t1_cancel"},
                cleanup_state="proven_no_effect" if cleanup_proven else "pre_t1_cleanup_uncertain",
                cleanup_proven=cleanup_proven,
            )
            with self._mu:
                self._cancel.pop(operation_id, None)
            release_workspace()
            row = self.store.get(operation_id)
            assert row is not None
            return row

        try:
            # T1 is the durable GO barrier. The prepared worker is blocked and
            # cannot fork/exec the target until this transaction commits.
            self.store.mark_effect_started(operation_id, containment_identity, reservation.fencing_generation)
        except Exception as exc:
            cleanup_proven = self._abort_proven(self.driver, operation_id)
            if context_registered:
                cleanup_proven = self.context_broker.remove(operation_id) and cleanup_proven
                context_registered = False
            cancelled = isinstance(exc, KernelError) and exc.code == ErrorCode.CANCELLED
            self.store.terminalize(
                operation_id,
                (OperationState.CANCELLED if cancelled else OperationState.FAILED) if cleanup_proven else OperationState.OUTCOME_UNKNOWN,
                result={
                    "code": (ErrorCode.CANCELLED if cancelled else ErrorCode.STALE_FENCING_GENERATION).value,
                    "phase": "t1_barrier", "detail": type(exc).__name__,
                },
                cleanup_state="proven_no_effect" if cleanup_proven else "t1_cleanup_uncertain",
                cleanup_proven=cleanup_proven,
            )
            with self._mu:
                self._cancel.pop(operation_id, None)
            release_workspace()
            raise

        terminalized = False
        try:
            result = self.driver.execute(operation_id, cancel_event=cancel)
            descriptor_cleanup_proven = self.context_broker.remove(operation_id) if context_registered else False
            context_registered = False
            cleanup_proven = bool(result.cleanup_proven and descriptor_cleanup_proven)
            terminal_state = result.terminal_state if cleanup_proven else OperationState.OUTCOME_UNKNOWN
            cleanup_state = result.cleanup_state if cleanup_proven else "descriptor_revocation_uncertain"
            terminal_result = dict(result.result) if cleanup_proven else {
                "code": ErrorCode.OUTCOME_UNKNOWN.value,
                "phase": "descriptor_revocation",
            }
            self.store.terminalize(
                operation_id,
                terminal_state,
                result=terminal_result,
                cleanup_state=cleanup_state,
                cleanup_proven=cleanup_proven,
            )
            terminalized = True
        except KernelError as exc:
            # Any error after T1 is effect-ambiguous unless the driver itself
            # returned a terminal result. Even proven cleanup cannot prove that
            # no effect occurred; state-changing domains therefore quarantine.
            cleanup_proven = self._abort_proven(self.driver, operation_id)
            if context_registered:
                cleanup_proven = self.context_broker.remove(operation_id) and cleanup_proven
                context_registered = False
            self.store.terminalize(
                operation_id, OperationState.OUTCOME_UNKNOWN,
                result={
                    "code": ErrorCode.OUTCOME_UNKNOWN.value,
                    "phase": "post_t1_driver_error",
                    "backend_code": exc.code.value,
                },
                cleanup_state="post_t1_cleanup_proven_effect_uncertain" if cleanup_proven else "effect_or_cleanup_uncertain",
                cleanup_proven=cleanup_proven,
            )
            terminalized = True
            raise KernelError(ErrorCode.OUTCOME_UNKNOWN, "post-T1 execution outcome could not be proven") from exc
        except Exception as exc:
            cleanup_proven = self._abort_proven(self.driver, operation_id)
            if context_registered:
                cleanup_proven = self.context_broker.remove(operation_id) and cleanup_proven
                context_registered = False
            if not terminalized:
                self.store.terminalize(
                    operation_id, OperationState.OUTCOME_UNKNOWN,
                    result={
                        "code": ErrorCode.OUTCOME_UNKNOWN.value,
                        "phase": "post_t1_exception",
                        "detail": type(exc).__name__,
                    },
                    cleanup_state="post_t1_cleanup_proven_effect_uncertain" if cleanup_proven else "effect_or_cleanup_uncertain",
                    cleanup_proven=cleanup_proven,
                )
                terminalized = True
            raise KernelError(ErrorCode.OUTCOME_UNKNOWN, "execution outcome could not be proven") from exc
        finally:
            with self._mu:
                self._cancel.pop(operation_id, None)
            if context_registered:
                self.context_broker.remove(operation_id)
            release_workspace()
        row = self.store.get(operation_id)
        assert row is not None
        return row

    def get_operation(self, operation_id: str) -> dict[str, Any] | None:
        return self.store.get(operation_id)

    def cancel_operation(self, operation_id: str) -> dict[str, Any] | None:
        # Persistence/audit precedes the volatile signal by contract.
        row = self.store.accept_cancellation(operation_id)
        if row is None:
            return None
        if row["state"] == OperationState.CANCELLING.value:
            with self._mu:
                event = self._cancel.get(operation_id)
                if event is not None:
                    event.set()
        return self.store.get(operation_id)
