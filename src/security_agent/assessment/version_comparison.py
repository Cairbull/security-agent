"""Explicit, source-independent version comparison primitives."""

from dataclasses import dataclass
from enum import Enum
from typing import Protocol


@dataclass(frozen=True)
class VersionValue:
    value: str
    scheme: str

    def __post_init__(self) -> None:
        _require_nonempty_text(self.value, "value")
        _require_nonempty_text(self.scheme, "scheme")


class VersionComparisonOutcome(str, Enum):
    LESS = "LESS"
    EQUAL = "EQUAL"
    GREATER = "GREATER"
    UNSUPPORTED = "UNSUPPORTED"


class VersionComparisonReason(str, Enum):
    UNSUPPORTED_SCHEME = "UNSUPPORTED_SCHEME"
    INCOMPATIBLE_SCHEMES = "INCOMPATIBLE_SCHEMES"
    INVALID_VERSION = "INVALID_VERSION"
    UNSUPPORTED_EXPRESSION = "UNSUPPORTED_EXPRESSION"


@dataclass(frozen=True)
class VersionComparisonResult:
    outcome: VersionComparisonOutcome
    reason_code: VersionComparisonReason | None
    explanation: str

    def __post_init__(self) -> None:
        _validate_result_fields(self.outcome, self.reason_code, self.explanation)


class VersionComparator(Protocol):
    """Comparator implementation explicitly bound to one version scheme."""

    scheme: str

    def compare(
        self, left: VersionValue, right: VersionValue
    ) -> VersionComparisonResult: ...


class VersionComparatorRegistry:
    """Dispatch comparisons only to an explicitly registered scheme comparator."""

    def __init__(self) -> None:
        self._comparators: dict[str, VersionComparator] = {}

    def register(self, comparator: VersionComparator) -> None:
        scheme = getattr(comparator, "scheme", None)
        compare = getattr(comparator, "compare", None)
        if not isinstance(scheme, str) or not scheme.strip():
            raise TypeError("Comparator must declare a non-empty string scheme.")
        if not callable(compare):
            raise TypeError("Comparator must provide a callable compare method.")
        if scheme in self._comparators:
            raise ValueError("A comparator is already registered for scheme {!r}.".format(scheme))
        self._comparators[scheme] = comparator

    def compare(
        self, left: VersionValue, right: VersionValue
    ) -> VersionComparisonResult:
        if not isinstance(left, VersionValue) or not isinstance(right, VersionValue):
            raise TypeError("left and right must be VersionValue instances.")

        if left.scheme != right.scheme:
            return VersionComparisonResult(
                VersionComparisonOutcome.UNSUPPORTED,
                VersionComparisonReason.INCOMPATIBLE_SCHEMES,
                "Versions use different comparison schemes.",
            )

        comparator = self._comparators.get(left.scheme)
        if comparator is None:
            return VersionComparisonResult(
                VersionComparisonOutcome.UNSUPPORTED,
                VersionComparisonReason.UNSUPPORTED_SCHEME,
                "No comparator is registered for this version scheme.",
            )

        result = comparator.compare(left, right)
        _validate_comparator_result(result)
        return result


def _require_nonempty_text(value: object, field_name: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("{} must be non-empty text.".format(field_name))


def _validate_result_fields(
    outcome: object, reason_code: object, explanation: object
) -> None:
    if not isinstance(outcome, VersionComparisonOutcome):
        raise TypeError("outcome must be a VersionComparisonOutcome.")
    if reason_code is not None and not isinstance(reason_code, VersionComparisonReason):
        raise TypeError("reason_code must be a VersionComparisonReason or None.")
    if not isinstance(explanation, str) or not explanation.strip():
        raise ValueError("explanation must be non-empty text.")
    if outcome is VersionComparisonOutcome.UNSUPPORTED and reason_code is None:
        raise ValueError("UNSUPPORTED results require a reason_code.")
    if outcome is not VersionComparisonOutcome.UNSUPPORTED and reason_code is not None:
        raise ValueError("Supported comparison results must not have a reason_code.")


def _validate_comparator_result(result: object) -> None:
    if not isinstance(result, VersionComparisonResult):
        raise TypeError("Comparator must return a VersionComparisonResult.")
    try:
        _validate_result_fields(result.outcome, result.reason_code, result.explanation)
    except (TypeError, ValueError) as error:
        raise TypeError("Comparator returned a result that violates its contract.") from error
