import json
from pathlib import Path

import pytest

from security_agent.assessment.dpkg_version_comparison import (
    DPKG_VERSION_SCHEME,
    DpkgVersionComparator,
)
from security_agent.assessment.version_comparison import (
    VersionComparisonOutcome,
    VersionComparisonReason,
    VersionComparisonResult,
    VersionComparatorRegistry,
    VersionValue,
)

_FIXTURE_PATH = Path(__file__).parents[1] / "fixtures" / "dpkg_version_ordering.json"
_FIXTURE = json.loads(_FIXTURE_PATH.read_text(encoding="utf-8"))
_CASES = _FIXTURE["cases"]
_INVALID_VERSIONS = _FIXTURE["invalid_versions"]

_INVERSE = {
    VersionComparisonOutcome.LESS: VersionComparisonOutcome.GREATER,
    VersionComparisonOutcome.EQUAL: VersionComparisonOutcome.EQUAL,
    VersionComparisonOutcome.GREATER: VersionComparisonOutcome.LESS,
}

# dpkg tolerates or only warns about these, but Debian Policy forbids them.
# The comparator rejects them so ambiguous input never produces an ordering.
_STRICTLY_INVALID_VERSIONS = [
    "a1",
    "1.0_1",
    "1.0-1_2",
    "+1:1.0",
    "-1",
    "1.0\t1",
]


def _version(value, scheme=DPKG_VERSION_SCHEME):
    return VersionValue(value, scheme)


def _case_id(case):
    return "{}: {} vs {}".format(case["category"], case["left"], case["right"])


def test_fixture_records_its_dpkg_provenance():
    assert _FIXTURE["generator"] == "tests/fixtures/generate_dpkg_version_ordering.py"
    assert isinstance(_FIXTURE["dpkg_version"], str)
    assert _FIXTURE["dpkg_version"].strip()
    assert _CASES
    assert _INVALID_VERSIONS


@pytest.mark.parametrize("case", _CASES, ids=_case_id)
def test_matches_dpkg_ordering(case):
    comparator = DpkgVersionComparator()

    result = comparator.compare(
        _version(case["left"]), _version(case["right"])
    )

    expected = VersionComparisonOutcome(case["expected"])
    assert isinstance(result, VersionComparisonResult)
    assert result.outcome is expected
    assert result.reason_code is None
    assert result.explanation.strip()

    reverse = comparator.compare(
        _version(case["right"]), _version(case["left"])
    )
    assert reverse.outcome is _INVERSE[expected]
    assert reverse.reason_code is None


@pytest.mark.parametrize("version", _INVALID_VERSIONS)
def test_rejects_versions_dpkg_rejects(version):
    comparator = DpkgVersionComparator()

    as_left = comparator.compare(_version(version), _version("1.0"))
    as_right = comparator.compare(_version("1.0"), _version(version))

    for result in (as_left, as_right):
        assert result.outcome is VersionComparisonOutcome.UNSUPPORTED
        assert result.reason_code is VersionComparisonReason.INVALID_VERSION
        assert result.explanation.strip()


@pytest.mark.parametrize("version", _STRICTLY_INVALID_VERSIONS)
def test_rejects_policy_invalid_versions_dpkg_only_warns_about(version):
    comparator = DpkgVersionComparator()

    result = comparator.compare(_version(version), _version("1.0"))

    assert result.outcome is VersionComparisonOutcome.UNSUPPORTED
    assert result.reason_code is VersionComparisonReason.INVALID_VERSION


def test_absent_revision_equals_zero_revision():
    comparator = DpkgVersionComparator()

    assert (
        comparator.compare(_version("1.0"), _version("1.0-0")).outcome
        is VersionComparisonOutcome.EQUAL
    )


def test_surrounding_whitespace_is_ignored_like_dpkg():
    comparator = DpkgVersionComparator()

    result = comparator.compare(_version(" 1.0-1\t"), _version("1.0-1"))

    assert result.outcome is VersionComparisonOutcome.EQUAL


def test_mismatched_scheme_is_unsupported():
    comparator = DpkgVersionComparator()

    result = comparator.compare(
        _version("1.0", scheme="cpe-2.3"), _version("1.0")
    )

    assert result.outcome is VersionComparisonOutcome.UNSUPPORTED
    assert result.reason_code is VersionComparisonReason.UNSUPPORTED_SCHEME


def test_unknown_inputs_do_not_raise():
    comparator = DpkgVersionComparator()

    for version in ("1.0\u00e9", "1.0\u0660", "1.0\n1", "1:.0", "1:-1"):
        result = comparator.compare(_version(version), _version("1.0"))
        assert result.outcome is VersionComparisonOutcome.UNSUPPORTED
        assert result.reason_code is VersionComparisonReason.INVALID_VERSION


def test_registers_and_dispatches_through_registry():
    registry = VersionComparatorRegistry()
    comparator = DpkgVersionComparator()
    registry.register(comparator)

    result = registry.compare(_version("1.0~esm1"), _version("1.0"))

    assert result.outcome is VersionComparisonOutcome.LESS
    assert result.reason_code is None


def test_declares_the_dpkg_scheme():
    comparator = DpkgVersionComparator()

    assert comparator.scheme == DPKG_VERSION_SCHEME == "dpkg"
    assert callable(comparator.compare)
