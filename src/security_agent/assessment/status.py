"""Shared domain statuses for completed vulnerability assessments."""

from enum import StrEnum


class AssessmentStatus(StrEnum):
    AFFECTED = "affected"
    NOT_AFFECTED = "not_affected"
    UNKNOWN = "unknown"
    NEEDS_REVIEW = "needs_review"


__all__ = ["AssessmentStatus"]
