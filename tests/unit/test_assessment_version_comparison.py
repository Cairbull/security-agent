import ast
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from security_agent.assessment.version_comparison import (
    VersionComparisonOutcome,
    VersionComparisonReason,
    VersionComparisonResult,
    VersionComparatorRegistry,
    VersionValue,
)


ROOT = Path(__file__).parents[2]
_UNSET = object()


class FakeComparator:
    def __init__(self, scheme="fake-v1", result=_UNSET):
        self.scheme = scheme
        self.result = (
            VersionComparisonResult(
                VersionComparisonOutcome.LESS, None, "Left version precedes right version."
            )
            if result is _UNSET
            else result
        )
        self.calls = []

    def compare(self, left, right):
        self.calls.append((left, right))
        return self.result


def _version(value="1.0", scheme="fake-v1"):
    return VersionValue(value, scheme)


@pytest.mark.parametrize(
    "factory",
    (
        lambda: VersionValue("", "scheme"),
        lambda: VersionValue("  ", "scheme"),
        lambda: VersionValue("1", ""),
        lambda: VersionValue("1", " \t"),
        lambda: VersionValue(1, "scheme"),
        lambda: VersionValue("1", None),
    ),
)
def test_version_value_rejects_invalid_fields(factory):
    with pytest.raises(ValueError):
        factory()


def test_version_value_preserves_original_values_without_normalization():
    value = VersionValue("  V1.0 ", " scheme-v1 ")

    assert value.value == "  V1.0 "
    assert value.scheme == " scheme-v1 "


def test_version_value_is_immutable():
    value = _version()

    with pytest.raises(FrozenInstanceError):
        value.value = "2.0"


@pytest.mark.parametrize(
    ("outcome", "reason"),
    (
        (VersionComparisonOutcome.LESS, VersionComparisonReason.INVALID_VERSION),
        (VersionComparisonOutcome.EQUAL, VersionComparisonReason.UNSUPPORTED_SCHEME),
        (VersionComparisonOutcome.GREATER, "invalid"),
        ("LESS", None),
        (VersionComparisonOutcome.UNSUPPORTED, None),
    ),
)
def test_version_comparison_result_rejects_invalid_outcome_reason_pairs(outcome, reason):
    with pytest.raises((TypeError, ValueError)):
        VersionComparisonResult(outcome, reason, "Explanation.")


@pytest.mark.parametrize("explanation", ("", "  ", None))
def test_version_comparison_result_requires_explanation(explanation):
    with pytest.raises(ValueError):
        VersionComparisonResult(VersionComparisonOutcome.EQUAL, None, explanation)


def test_version_comparison_result_is_immutable():
    result = VersionComparisonResult(VersionComparisonOutcome.EQUAL, None, "Equal.")

    with pytest.raises(FrozenInstanceError):
        result.outcome = VersionComparisonOutcome.LESS


def test_empty_registry_returns_unsupported_scheme():
    result = VersionComparatorRegistry().compare(_version(), _version("2.0"))

    assert result.outcome is VersionComparisonOutcome.UNSUPPORTED
    assert result.reason_code is VersionComparisonReason.UNSUPPORTED_SCHEME


def test_unknown_scheme_returns_unsupported_without_fallback():
    comparator = FakeComparator("other-scheme")
    registry = VersionComparatorRegistry()
    registry.register(comparator)

    result = registry.compare(_version("1.0", "unknown-scheme"), _version("2.0", "unknown-scheme"))

    assert result.outcome is VersionComparisonOutcome.UNSUPPORTED
    assert result.reason_code is VersionComparisonReason.UNSUPPORTED_SCHEME
    assert comparator.calls == []


def test_different_schemes_are_incompatible_before_dispatch():
    comparator = FakeComparator("fake-v1")
    registry = VersionComparatorRegistry()
    registry.register(comparator)

    result = registry.compare(_version("1.0", "fake-v1"), _version("2.0", "other-v1"))

    assert result.outcome is VersionComparisonOutcome.UNSUPPORTED
    assert result.reason_code is VersionComparisonReason.INCOMPATIBLE_SCHEMES
    assert comparator.calls == []


def test_registered_comparator_is_called_for_matching_schemes():
    comparator = FakeComparator()
    registry = VersionComparatorRegistry()
    registry.register(comparator)
    left, right = _version("1.0"), _version("2.0")

    result = registry.compare(left, right)

    assert result is comparator.result
    assert comparator.calls == [(left, right)]


def test_duplicate_registration_is_rejected_without_replacing_comparator():
    first = FakeComparator()
    second = FakeComparator()
    registry = VersionComparatorRegistry()
    registry.register(first)

    with pytest.raises(ValueError, match="already registered"):
        registry.register(second)

    assert registry.compare(_version(), _version("2.0")) is first.result
    assert second.calls == []


@pytest.mark.parametrize(
    "comparator",
    (
        object(),
        type("MissingScheme", (), {"compare": lambda self, left, right: None})(),
        type("BadScheme", (), {"scheme": " ", "compare": lambda self, left, right: None})(),
        type("MissingCompare", (), {"scheme": "fake-v1", "compare": None})(),
    ),
)
def test_registration_rejects_invalid_comparator_contract(comparator):
    with pytest.raises(TypeError):
        VersionComparatorRegistry().register(comparator)


def test_non_version_value_arguments_are_rejected_before_dispatch():
    comparator = FakeComparator()
    registry = VersionComparatorRegistry()
    registry.register(comparator)

    with pytest.raises(TypeError):
        registry.compare("1.0", _version())
    assert comparator.calls == []


@pytest.mark.parametrize("bad_result", (None, "LESS", object()))
def test_comparator_returning_wrong_result_type_violates_contract(bad_result):
    registry = VersionComparatorRegistry()
    registry.register(FakeComparator(result=bad_result))

    with pytest.raises(TypeError, match="VersionComparisonResult"):
        registry.compare(_version(), _version("2.0"))


def test_comparator_returning_corrupted_result_fields_violates_contract():
    result = object.__new__(VersionComparisonResult)
    object.__setattr__(result, "outcome", VersionComparisonOutcome.UNSUPPORTED)
    object.__setattr__(result, "reason_code", None)
    object.__setattr__(result, "explanation", "Unsupported.")
    registry = VersionComparatorRegistry()
    registry.register(FakeComparator(result=result))

    with pytest.raises(TypeError, match="violates its contract"):
        registry.compare(_version(), _version("2.0"))


def test_comparator_exceptions_propagate_without_masking():
    class BrokenComparator:
        scheme = "fake-v1"

        def compare(self, left, right):
            raise RuntimeError("comparator failed")

    registry = VersionComparatorRegistry()
    registry.register(BrokenComparator())

    with pytest.raises(RuntimeError, match="comparator failed"):
        registry.compare(_version(), _version("2.0"))


def test_unknown_version_content_does_not_trigger_scheme_guessing():
    registry = VersionComparatorRegistry()
    result = registry.compare(
        VersionValue("v1.2.3", "unregistered"),
        VersionValue("v1.2.4", "unregistered"),
    )

    assert result.outcome is VersionComparisonOutcome.UNSUPPORTED
    assert result.reason_code is VersionComparisonReason.UNSUPPORTED_SCHEME


def test_comparison_result_is_deterministic():
    registry = VersionComparatorRegistry()
    comparator = FakeComparator(
        result=VersionComparisonResult(
            VersionComparisonOutcome.EQUAL, None, "Versions are equal."
        )
    )
    registry.register(comparator)

    first = registry.compare(_version("1"), _version("1"))
    second = registry.compare(_version("1"), _version("1"))

    assert first == second


def test_registry_has_no_sqlalchemy_or_database_imports():
    source = (ROOT / "src/security_agent/assessment/version_comparison.py").read_text()
    tree = ast.parse(source)
    imported_roots = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported_roots.update(alias.name.split(".", 1)[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_roots.add(node.module.split(".", 1)[0])

    assert "sqlalchemy" not in imported_roots
    assert "sqlite3" not in imported_roots
