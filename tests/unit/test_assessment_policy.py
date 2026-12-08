from dataclasses import FrozenInstanceError

import pytest

from security_agent.assessment.selection_coverage import (
    ClaimSemanticRole,
    ExtractorApplicability,
)


def _policy_api():
    from security_agent.assessment.assessment_policy import (
        AssessmentPolicy,
        SourceExtractorRule,
    )

    return AssessmentPolicy, SourceExtractorRule


def _rule(rule_type, *, source="test-feed", code="test-extractor", version="1", applicability=None, role=None):
    return rule_type(
        source_code=source,
        extractor_code=code,
        extractor_version=version,
        applicability=applicability or ExtractorApplicability.APPLICABLE,
        semantic_role=role or ClaimSemanticRole.PRODUCT_VERSION_APPLICABILITY_ASSERTION,
    )


def test_policy_matches_exact_source_and_extractor_pair():
    AssessmentPolicy, SourceExtractorRule = _policy_api()
    rule = _rule(SourceExtractorRule)
    policy = AssessmentPolicy(policy_version="test-policy-v1", rules=(rule,))

    assert policy.rule_for("test-feed", "test-extractor", "1") == rule
    assert policy.rule_for("other-feed", "test-extractor", "1") is None
    assert policy.rule_for("test-feed", "other-extractor", "1") is None
    assert policy.rule_for("test-feed", "test-extractor", "2") is None


def test_policy_is_immutable_and_normalizes_rules_to_tuple():
    AssessmentPolicy, SourceExtractorRule = _policy_api()
    rules = [_rule(SourceExtractorRule)]
    policy = AssessmentPolicy(policy_version="test-policy-v1", rules=rules)
    rules.clear()

    assert isinstance(policy.rules, tuple)
    assert len(policy.rules) == 1
    with pytest.raises(FrozenInstanceError):
        policy.policy_version = "changed"


def test_source_extractor_rule_is_immutable():
    _, SourceExtractorRule = _policy_api()
    rule = _rule(SourceExtractorRule)

    with pytest.raises(FrozenInstanceError):
        rule.extractor_version = "2"


def test_policy_allows_multiple_exact_extractor_pairs_for_one_source():
    AssessmentPolicy, SourceExtractorRule = _policy_api()
    first = _rule(SourceExtractorRule, code="extractor-a", version="1")
    second = _rule(SourceExtractorRule, code="extractor-b", version="3")

    policy = AssessmentPolicy(policy_version="test-policy-v1", rules=(first, second))

    assert policy.rule_for("test-feed", "extractor-a", "1") == first
    assert policy.rule_for("test-feed", "extractor-b", "3") == second


def test_policy_rejects_conflicting_rules_for_the_same_exact_pair():
    AssessmentPolicy, SourceExtractorRule = _policy_api()
    applicable = _rule(SourceExtractorRule)
    inapplicable = _rule(
        SourceExtractorRule,
        applicability=ExtractorApplicability.INAPPLICABLE,
        role=ClaimSemanticRole.CONTEXTUAL_EVIDENCE,
    )

    with pytest.raises(ValueError, match="duplicate|conflict|rule"):
        AssessmentPolicy(
            policy_version="test-policy-v1",
            rules=(applicable, inapplicable),
        )


@pytest.mark.parametrize(
    ("applicability", "role"),
    [
        (ExtractorApplicability.APPLICABLE, ClaimSemanticRole.CONTEXTUAL_EVIDENCE),
        (ExtractorApplicability.INAPPLICABLE, ClaimSemanticRole.PRODUCT_VERSION_APPLICABILITY_ASSERTION),
    ],
)
def test_policy_preserves_explicit_applicability_and_semantic_role(applicability, role):
    AssessmentPolicy, SourceExtractorRule = _policy_api()
    rule = _rule(
        SourceExtractorRule,
        applicability=applicability,
        role=role,
    )
    policy = AssessmentPolicy(policy_version="test-policy-v1", rules=(rule,))

    assert policy.rule_for("test-feed", "test-extractor", "1") == rule
    assert rule.applicability is applicability
    assert rule.semantic_role is role
