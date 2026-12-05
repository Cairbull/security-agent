from security_agent.assessment.claim_version_scope import ClaimVersionScope, ScopeKind, VersionDomain
import pytest
from security_agent.assessment.version_comparison import (
    VersionComparisonOutcome, VersionComparisonReason, VersionComparisonResult,
)
from security_agent.assessment.version_scope_compatibility import (
    PRODUCTION_VERSION_SCOPE_COMPATIBILITY_REGISTRY,
    VersionScopeCompatibility, VersionScopeCompatibilityRegistry,
    VersionScopeCompatibilityRule,
)


class NumericComparator:
    scheme = "numeric-test"
    def compare(self, left, right):
        a, b = int(left.value), int(right.value)
        outcome = VersionComparisonOutcome.LESS if a < b else VersionComparisonOutcome.GREATER if a > b else VersionComparisonOutcome.EQUAL
        return VersionComparisonResult(outcome, None, "numeric fixture")


class UnsupportedComparator:
    scheme = "numeric-test"

    def compare(self, left, right):
        return VersionComparisonResult(VersionComparisonOutcome.UNSUPPORTED,
            VersionComparisonReason.INVALID_VERSION, "test comparator cannot order values")


def _scope(claim_id, kind, point=None, lower=None, li=None, upper=None, ui=None):
    fields = ("version_expression",) if kind is ScopeKind.POINT else tuple(name for name, value in (("lower_version", lower), ("upper_version", upper)) if value is not None)
    return ClaimVersionScope(claim_id, kind, VersionDomain.PACKAGE, "numeric-test", point, lower, upper, li, ui, "test", 10, 20, 30, "test-extractor", "1", "/claim/{}".format(claim_id), "policy-1", "rule", "fixture", fields)


def _registry(comparator=None):
    return VersionScopeCompatibilityRegistry((VersionScopeCompatibilityRule(
        "numeric-point-range", VersionDomain.PACKAGE, VersionDomain.PACKAGE,
        "numeric-test", "numeric-test", (ScopeKind.POINT, ScopeKind.RANGE),
        (ScopeKind.POINT, ScopeKind.RANGE), comparator or NumericComparator(),
    ),))


def test_empty_registry_never_proves_disjoint_and_unspecified_is_unknown():
    assert PRODUCTION_VERSION_SCOPE_COMPATIBILITY_REGISTRY.rules == ()
    a = _scope(1, ScopeKind.POINT, point="1")
    b = _scope(2, ScopeKind.POINT, point="9")
    result = VersionScopeCompatibilityRegistry().compare(a, b)
    assert result.compatibility is VersionScopeCompatibility.UNKNOWN
    assert result.rule_id is None
    unspecified = ClaimVersionScope(3, ScopeKind.UNSPECIFIED, VersionDomain.UNKNOWN, None, None, None, None, None, None, "test", 10, 20, 30, "extractor", "1", "/x", "policy", None, "version_assertion_absent", ())
    assert _registry().compare(unspecified, a).compatibility is VersionScopeCompatibility.UNKNOWN


def test_point_and_range_boundaries_are_compared_with_inclusivity():
    registry = _registry()
    point = _scope(1, ScopeKind.POINT, point="2")
    inclusive = _scope(2, ScopeKind.RANGE, lower="2", li=True, upper="4", ui=False)
    exclusive = _scope(3, ScopeKind.RANGE, lower="2", li=False, upper="4", ui=True)
    assert registry.compare(point, inclusive).compatibility is VersionScopeCompatibility.OVERLAP
    assert registry.compare(point, exclusive).compatibility is VersionScopeCompatibility.DISJOINT
    assert registry.compare(inclusive, point).compatibility is VersionScopeCompatibility.OVERLAP
    above = _scope(4, ScopeKind.POINT, point="5")
    assert registry.compare(above, inclusive).compatibility is VersionScopeCompatibility.DISJOINT


def test_point_point_equality_and_difference():
    registry = _registry()
    assert registry.compare(_scope(1, ScopeKind.POINT, point="2"), _scope(2, ScopeKind.POINT, point="2")).compatibility is VersionScopeCompatibility.OVERLAP
    assert registry.compare(_scope(1, ScopeKind.POINT, point="2"), _scope(2, ScopeKind.POINT, point="3")).compatibility is VersionScopeCompatibility.DISJOINT


def test_range_overlap_and_disjoint_are_proven_only_by_registered_comparator():
    registry = _registry()
    left = _scope(1, ScopeKind.RANGE, lower="1", li=True, upper="3", ui=False)
    overlap = _scope(2, ScopeKind.RANGE, lower="2", li=True, upper="4", ui=True)
    separate = _scope(3, ScopeKind.RANGE, lower="3", li=False, upper="5", ui=True)
    assert registry.compare(left, overlap).compatibility is VersionScopeCompatibility.OVERLAP
    assert registry.compare(left, separate).compatibility is VersionScopeCompatibility.DISJOINT


def test_scheme_mismatch_and_unsupported_scope_never_prove_disjoint():
    from dataclasses import replace
    a = _scope(1, ScopeKind.POINT, point="1")
    other_scheme = replace(a, claim_id=2, version_scheme="other-scheme", point_version="9", source_locator="/claim/2")
    assert _registry().compare(a, other_scheme).compatibility is VersionScopeCompatibility.UNSUPPORTED
    unsupported = ClaimVersionScope(3, ScopeKind.UNSUPPORTED, VersionDomain.PACKAGE, "numeric-test", None, None, None, None, None, "test", 10, 20, 30, "extractor", "1", "/unsupported", "policy", None, "unsupported_assertion", ("version_expression",))
    assert _registry().compare(unsupported, a).compatibility is VersionScopeCompatibility.UNSUPPORTED


def test_domain_mismatch_without_rule_is_unsupported_and_incomplete_scope_is_rejected():
    from dataclasses import replace
    point = _scope(1, ScopeKind.POINT, point="1")
    other_domain = replace(point, claim_id=2, domain=VersionDomain.UPSTREAM, source_locator="/claim/2")
    assert _registry().compare(point, other_domain).compatibility is VersionScopeCompatibility.UNSUPPORTED
    with pytest.raises(ValueError):
        _scope(3, ScopeKind.POINT, point=None)


def test_registry_rejects_string_scope_kinds_and_overlapping_reverse_rules():
    with pytest.raises(ValueError, match="left_kinds"):
        VersionScopeCompatibilityRule("bad-kind", VersionDomain.PACKAGE, VersionDomain.PACKAGE,
            "numeric-test", "numeric-test", ("POINT",), (ScopeKind.POINT,), NumericComparator())
    rule = VersionScopeCompatibilityRule("one", VersionDomain.PACKAGE, VersionDomain.UPSTREAM,
        "numeric-test", "numeric-test", (ScopeKind.POINT,), (ScopeKind.POINT,), NumericComparator())
    reverse = VersionScopeCompatibilityRule("two", VersionDomain.UPSTREAM, VersionDomain.PACKAGE,
        "numeric-test", "numeric-test", (ScopeKind.POINT,), (ScopeKind.POINT,), NumericComparator())
    with pytest.raises(ValueError, match="overlapping"):
        VersionScopeCompatibilityRegistry((rule, reverse))


def test_inverted_range_is_unsupported_before_range_or_point_comparison():
    registry = _registry()
    inverted = _scope(1, ScopeKind.RANGE, lower="8", li=True, upper="3", ui=True)
    valid_range = _scope(2, ScopeKind.RANGE, lower="4", li=True, upper="6", ui=True)
    point = _scope(3, ScopeKind.POINT, point="1")
    assert registry.compare(inverted, valid_range).compatibility is VersionScopeCompatibility.UNSUPPORTED
    assert registry.compare(inverted, point).compatibility is VersionScopeCompatibility.UNSUPPORTED


def test_equal_inclusive_range_is_a_valid_single_version_scope():
    registry = _registry()
    single = _scope(1, ScopeKind.RANGE, lower="4", li=True, upper="4", ui=True)
    point = _scope(2, ScopeKind.POINT, point="4")
    assert registry.compare(single, point).compatibility is VersionScopeCompatibility.OVERLAP


@pytest.mark.parametrize("lower_inclusive,upper_inclusive", [(False, True), (True, False), (False, False)])
def test_equal_range_with_exclusive_endpoint_is_unsupported(lower_inclusive, upper_inclusive):
    registry = _registry()
    empty = _scope(1, ScopeKind.RANGE, lower="4", li=lower_inclusive, upper="4", ui=upper_inclusive)
    point = _scope(2, ScopeKind.POINT, point="9")
    assert registry.compare(empty, point).compatibility is VersionScopeCompatibility.UNSUPPORTED


def test_unorderable_internal_range_boundaries_never_prove_disjoint():
    registry = _registry(UnsupportedComparator())
    scope = _scope(1, ScopeKind.RANGE, lower="9", li=True, upper="1", ui=True)
    other = _scope(2, ScopeKind.RANGE, lower="10", li=True, upper="11", ui=True)
    assert registry.compare(scope, other).compatibility is VersionScopeCompatibility.UNKNOWN
    assert registry.compare(scope, _scope(3, ScopeKind.POINT, point="0")).compatibility is VersionScopeCompatibility.UNKNOWN

