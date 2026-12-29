"""Narrow handlers over the P1-02 exact-commit evidence reader."""
from __future__ import annotations

from typing import Any, Mapping

from arch_gpt.adapters.registry import RegistryError

from .models import EvidenceReader, HandlerResult


class ReadOnlyOperationHandlers:
    """Call only the four approved P1-02 semantic reads."""

    def __init__(self, reader: EvidenceReader) -> None:
        self.reader = reader

    def project_state(self, inputs: Mapping[str, Any]) -> HandlerResult:
        response, calls = self._read(
            "project_get_state",
            {
                "schema_version": "1.0",
                "request_id": inputs["request_id"],
                "project_id": inputs["project_id"],
                "repository": inputs["repository"],
                "commit_sha": inputs["commit_sha"],
            },
        )
        data = response["data"]
        return HandlerResult(
            data={
                "project_id": data["project_id"],
                "repository": data["repository"],
                "status": data["status"],
                "current_phase": data["current_phase"],
                "next_phase": data["next_phase"],
                "implementation_status": data["implementation_status"],
                "manifest": data["manifest"],
                "program_state": data["program_state"],
            },
            provenance=tuple(response["provenance"]),
            reader_calls=calls,
        )

    def task_contract(self, inputs: Mapping[str, Any]) -> HandlerResult:
        response, calls = self._read(
            "task_get",
            {
                "schema_version": "1.0",
                "request_id": inputs["request_id"],
                "repository": inputs["repository"],
                "task_id": inputs["task_id"],
                "revision_id": inputs["revision_id"],
                "task_commit": inputs["task_commit"],
            },
        )
        data = response["data"]
        return HandlerResult(
            data={
                "task_id": data["task_id"],
                "revision_id": data["revision_id"],
                "branch": data["branch"],
                "base_commit": data["base_commit"],
                "task_contract": data["task_contract"],
                "effective_contract": data["effective_contract"],
            },
            provenance=tuple(response["provenance"]),
            reader_calls=calls,
        )

    def receipt_review_chain(self, inputs: Mapping[str, Any]) -> HandlerResult:
        request_id = inputs["request_id"]
        if not isinstance(request_id, str) or len(request_id) > 175:
            raise RegistryError(
                "invalid_request",
                "request_id is too long for bounded child requests",
            )
        receipt, receipt_calls = self._read(
            "receipt_get",
            {
                "schema_version": "1.0",
                "request_id": f"{request_id}:receipt",
                "repository": inputs["repository"],
                "task_id": inputs["task_id"],
                "attempt_id": inputs["attempt_id"],
                "receipt_commit": inputs["receipt_commit"],
            },
        )
        review, review_calls = self._read(
            "review_get_subject",
            {
                "schema_version": "1.0",
                "request_id": f"{request_id}:review",
                "repository": inputs["repository"],
                "review_id": inputs["review_id"],
                "review_commit": inputs["review_commit"],
            },
        )
        receipt_data = receipt["data"]
        review_data = review["data"]
        if receipt_data["task_id"] != inputs["task_id"]:
            raise RegistryError("stale_subject", "receipt task identity mismatch")
        if review_data["task_id"] != inputs["task_id"]:
            raise RegistryError("stale_subject", "review task identity mismatch")

        receipt_subject = receipt_data["implementation_subject"]
        review_subject = review_data["implementation_subject"]
        if receipt_subject != review_subject:
            raise RegistryError(
                "stale_subject",
                "receipt and review implementation subjects do not match exactly",
            )

        evidence = {
            "receipt": receipt_data["receipt"],
            "review_request": review_data["request"],
            "review_decision": review_data["decision"],
        }
        provenance = tuple(receipt["provenance"]) + tuple(review["provenance"])
        return HandlerResult(
            data={
                "task_id": inputs["task_id"],
                "attempt_id": inputs["attempt_id"],
                "review_id": inputs["review_id"],
                "status": receipt_data["status"],
                "implementation_subject": receipt_subject,
                "subject_commit": review_data["subject_commit"],
                "verdict": review_data["verdict"],
                "evidence": evidence,
            },
            provenance=provenance,
            reader_calls=receipt_calls + review_calls,
        )

    @staticmethod
    def _failure(response: Mapping[str, Any]) -> RegistryError:
        error = response.get("error")
        if not isinstance(error, Mapping):
            return RegistryError("internal_error", "reader returned an invalid response")
        return RegistryError(
            str(error.get("code", "internal_error")),
            str(error.get("message", "reader request failed")),
            bool(error.get("retryable", False)),
        )

    def _read(
        self,
        operation: str,
        request: Mapping[str, Any],
    ) -> tuple[dict[str, Any], int]:
        response = self.reader.handle(operation, request)
        if "error" in response:
            raise self._failure(response)
        if "data" not in response or "provenance" not in response:
            raise RegistryError("internal_error", "reader result was incomplete")
        return response, 1


__all__ = ["ReadOnlyOperationHandlers"]
