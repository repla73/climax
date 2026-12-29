"""Allowlisted, exact-commit GitHub evidence reader."""

from .project_state import MultiProjectEvidenceReader, SECONDARY_PROJECT_ID, SECONDARY_REPOSITORY
from .reader import ContractValidator, GitHubEvidenceReader, RepositoryPolicy
from .transport import (
    GitHubContentsTransport,
    RepositoryCommit,
    RepositoryFile,
    RepositoryTransport,
)

__all__ = [
    "ContractValidator",
    "GitHubContentsTransport",
    "GitHubEvidenceReader",
    "MultiProjectEvidenceReader",
    "RepositoryCommit",
    "RepositoryFile",
    "RepositoryPolicy",
    "RepositoryTransport",
    "SECONDARY_PROJECT_ID",
    "SECONDARY_REPOSITORY",
]
