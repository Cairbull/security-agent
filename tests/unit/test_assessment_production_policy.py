"""Focused tests for the production Ubuntu Assessment configuration."""

from types import SimpleNamespace

import pytest

from security_agent.assessment.assessment_policy import AssessmentPolicy
from security_agent.assessment.condition_evaluation import ConditionStructure
from security_agent.assessment.dpkg_version_comparison import DPKG_VERSION_SCHEME
from security_agent.assessment.inventory_snapshot_loader import _VERSION_FIELDS
from security_agent.assessment.product_matching import (
    InventoryProductIdentity,
    ProductMatchMethod,
    ProductMatchOutcome,
)
from security_agent.assessment.production_policy import (
    CISA_KEV_EXTRACTOR_CODE,
    CISA_KEV_SOURCE_CODE,
    NGINX_CANONICAL_PRODUCT_KEY,
    NGINX_PACKAGE_VERSION_SCHEME,
    NGINX_SECURITY_EXTRACTOR_CODE,
    NGINX_SECURITY_SOURCE_CODE,
    NGINX_UPSTREAM_VERSION_SCHEME,
    NVD_EXTRACTOR_CODE,
    NVD_NGINX_OPEN_SOURCE_SELECTION_ALIAS,
    NVD_SOURCE_CODE,
    NVD_SUPPORTED_PRODUCT_NAMES,
    OS_DISTRIBUTION_VERSION_SCHEME,
    PRODUCT_ALIAS_RULESET_VERSION,
    PRODUCTION_ASSESSMENT_POLICY,
    PRODUCTION_INVENTORY_VERSION_SCHEMES,
    PRODUCTION_POLICY_VERSION,
    PRODUCTION_SELECTION_ALIAS_RULES,
    PRODUCTION_VERSION_INTERPRETATION_POLICY,
    SELECTION_ALIAS_RULESET_VERSION,
    UBUNTU_ASSESSMENT_ECOSYSTEM,
    UBUNTU_OVAL_EXTRACTOR_CODE,
    UBUNTU_OVAL_SOURCE_CODE,
    UBUNTU_SUPPORTED_PRODUCT_NAMES,
    create_production_product_matcher,
    create_production_version_comparator_registry,
)
from security_agent.assessment.selection_coverage import ClaimSemanticRole, ExtractorApplicability
from security_agent.assessment.version_comparison import VersionComparisonOutcome, VersionValue
from security_agent.vulnerability.ubuntu_oval_affected_products import UBUNTU_OVAL_ECOSYSTEM


def _rule(source_code, extractor_code, extractor_version="1"):
    return PRODUCTION_ASSESSMENT_POLICY.rule_for(
        source_code, extractor_code, extractor_version
    )


def test_assessment_policy_matches_approved_matrix():
    """C1: the approved v3 role matrix."""
    nvd = _rule(NVD_SOURCE_CODE, NVD_EXTRACTOR_CODE)
    assert nvd.applicability is ExtractorApplicability.APPLICABLE
    assert nvd.semantic_role is ClaimSemanticRole.CONTEXTUAL_EVIDENCE
    assert nvd.condition_structure is ConditionStructure.SOURCE_TREE

    nginx = _rule(NGINX_SECURITY_SOURCE_CODE, NGINX_SECURITY_EXTRACTOR_CODE)
    assert nginx.applicability is ExtractorApplicability.APPLICABLE
    assert nginx.semantic_role is ClaimSemanticRole.CONTEXTUAL_EVIDENCE

    kev = _rule(CISA_KEV_SOURCE_CODE, CISA_KEV_EXTRACTOR_CODE)
    assert kev.applicability is ExtractorApplicability.APPLICABLE
    assert kev.semantic_role is ClaimSemanticRole.CONTEXTUAL_EVIDENCE

    ubuntu = _rule(UBUNTU_OVAL_SOURCE_CODE, UBUNTU_OVAL_EXTRACTOR_CODE)
    assert ubuntu.applicability is ExtractorApplicability.APPLICABLE
    assert ubuntu.semantic_role is ClaimSemanticRole.PRODUCT_VERSION_APPLICABILITY_ASSERTION
    assert ubuntu.condition_structure is ConditionStructure.CONDITION_FREE


def test_policy_covers_exactly_the_four_registered_sources():
    triples = {
        (rule.source_code, rule.extractor_code, rule.extractor_version)
        for rule in PRODUCTION_ASSESSMENT_POLICY.rules
    }
    assert triples == {
        (NVD_SOURCE_CODE, NVD_EXTRACTOR_CODE, "1"),
        (NGINX_SECURITY_SOURCE_CODE, NGINX_SECURITY_EXTRACTOR_CODE, "1"),
        (CISA_KEV_SOURCE_CODE, CISA_KEV_EXTRACTOR_CODE, "1"),
        (UBUNTU_OVAL_SOURCE_CODE, UBUNTU_OVAL_EXTRACTOR_CODE, "1"),
    }


def test_condition_free_declaration_is_bound_to_the_ubuntu_pair():
    """C2: only the Ubuntu pair declares CONDITION_FREE."""
    ubuntu_declaration = PRODUCTION_ASSESSMENT_POLICY.declaration_for(
        UBUNTU_OVAL_SOURCE_CODE, UBUNTU_OVAL_EXTRACTOR_CODE, "1"
    )
    assert ubuntu_declaration is not None
    assert ubuntu_declaration.structure is ConditionStructure.CONDITION_FREE
    assert ubuntu_declaration.rule is PRODUCTION_ASSESSMENT_POLICY.rule_for(
        UBUNTU_OVAL_SOURCE_CODE, UBUNTU_OVAL_EXTRACTOR_CODE, "1"
    )
    for source, extractor in (
        (NVD_SOURCE_CODE, NVD_EXTRACTOR_CODE),
        (NGINX_SECURITY_SOURCE_CODE, NGINX_SECURITY_EXTRACTOR_CODE),
        (CISA_KEV_SOURCE_CODE, CISA_KEV_EXTRACTOR_CODE),
    ):
        declaration = PRODUCTION_ASSESSMENT_POLICY.declaration_for(source, extractor, "1")
        assert declaration is not None
        assert declaration.structure is ConditionStructure.SOURCE_TREE


def test_interpretation_policy_has_only_the_ubuntu_range_dpkg_rule():
    """C3: Ubuntu RANGE/PACKAGE/dpkg exists; NVD has no rule under scoping."""
    rule = PRODUCTION_VERSION_INTERPRETATION_POLICY.rule_for(
        SimpleNamespace(
            source_code=UBUNTU_OVAL_SOURCE_CODE,
            extractor_code=UBUNTU_OVAL_EXTRACTOR_CODE,
            extractor_version="1",
        )
    )
    assert rule is not None
    assert rule.kind.value == "RANGE"
    assert rule.domain.value == "PACKAGE"
    assert rule.version_scheme == DPKG_VERSION_SCHEME

    for source, extractor in (
        (NVD_SOURCE_CODE, NVD_EXTRACTOR_CODE),
        (NGINX_SECURITY_SOURCE_CODE, NGINX_SECURITY_EXTRACTOR_CODE),
        (CISA_KEV_SOURCE_CODE, CISA_KEV_EXTRACTOR_CODE),
    ):
        assert (
            PRODUCTION_VERSION_INTERPRETATION_POLICY.rule_for(
                SimpleNamespace(
                    source_code=source, extractor_code=extractor, extractor_version="1"
                )
            )
            is None
        )


def test_both_production_policies_share_one_version():
    assert PRODUCTION_POLICY_VERSION == "assessment-production-v3"
    assert PRODUCTION_ASSESSMENT_POLICY.policy_version == PRODUCTION_POLICY_VERSION
    assert (
        PRODUCTION_VERSION_INTERPRETATION_POLICY.policy_version == PRODUCTION_POLICY_VERSION
    )


def test_inventory_version_scheme_mapping_is_complete_and_fail_closed():
    """C4: exactly the supported (component_type, field) keys; placeholders
    are not real schemes and never collide with dpkg/cpe-2.3."""
    supported = {
        (component_type, field)
        for component_type, fields in _VERSION_FIELDS.items()
        for field in fields
    }
    assert set(PRODUCTION_INVENTORY_VERSION_SCHEMES) == supported
    assert PRODUCTION_INVENTORY_VERSION_SCHEMES[("nginx", "package_version")] == "dpkg"
    assert NGINX_PACKAGE_VERSION_SCHEME == DPKG_VERSION_SCHEME
    for key in (("nginx", "upstream_version"), ("operating_system", "distribution_version")):
        scheme = PRODUCTION_INVENTORY_VERSION_SCHEMES[key]
        assert scheme not in (DPKG_VERSION_SCHEME, "cpe-2.3")
        assert scheme in (NGINX_UPSTREAM_VERSION_SCHEME, OS_DISTRIBUTION_VERSION_SCHEME)


def test_ecosystem_constant_matches_the_extractor():
    assert UBUNTU_ASSESSMENT_ECOSYSTEM == UBUNTU_OVAL_ECOSYSTEM == "ubuntu:26.04"
    assert UBUNTU_SUPPORTED_PRODUCT_NAMES == frozenset({"nginx"})
    assert NVD_SUPPORTED_PRODUCT_NAMES == frozenset({"nginx"})


def test_comparator_registry_registers_only_dpkg():
    """C5: dpkg compares; placeholder schemes fail closed."""
    registry = create_production_version_comparator_registry()
    result = registry.compare(
        VersionValue("1.2.3", "dpkg"), VersionValue("1.2.4", "dpkg")
    )
    assert result.outcome is VersionComparisonOutcome.LESS
    for scheme in (NGINX_UPSTREAM_VERSION_SCHEME, OS_DISTRIBUTION_VERSION_SCHEME):
        result = registry.compare(
            VersionValue("1.0", scheme), VersionValue("1.1", scheme)
        )
        assert result.outcome is VersionComparisonOutcome.UNSUPPORTED
    # A fresh registry per call avoids duplicate-registration failures.
    create_production_version_comparator_registry()


def _claim_identity(product, *, vendor="Canonical", ecosystem=UBUNTU_ASSESSMENT_ECOSYSTEM):
    from security_agent.assessment.product_matching import ClaimProductIdentity

    return ClaimProductIdentity(
        vendor=vendor, product=product, cpe_2_3=None, ecosystem=ecosystem, package_identifier=None
    )


def _nginx_inventory_identity(package_name="nginx"):
    return InventoryProductIdentity(
        component_type="nginx",
        package_name=package_name,
        package_id=None,
        installation_source="apt",
        distribution_name=None,
    )


def test_matcher_matches_ubuntu_nginx_claim_with_nginx_inventory():
    matcher = create_production_product_matcher()
    result = matcher.match(
        _nginx_inventory_identity(), _claim_identity("nginx")
    )
    assert result.outcome is ProductMatchOutcome.MATCH
    assert result.match_method is ProductMatchMethod.EXPLICIT_ALIAS


@pytest.mark.parametrize("product", ["njs", "openssl", "nginx-common", "nginx-core", "lua-nginx-redis"])
def test_matcher_leaves_out_of_scope_claims_ambiguous(product):
    """C6: only the mapped nginx Claim resolves; siblings/separate sources do not."""
    matcher = create_production_product_matcher()
    result = matcher.match(_nginx_inventory_identity(), _claim_identity(product))
    assert result.outcome is ProductMatchOutcome.AMBIGUOUS


def test_matcher_leaves_variant_package_names_ambiguous():
    """C6/D-C: a recorded nginx-full row does not match the strict nginx rule."""
    matcher = create_production_product_matcher()
    result = matcher.match(
        _nginx_inventory_identity(package_name="nginx-full"), _claim_identity("nginx")
    )
    assert result.outcome is ProductMatchOutcome.AMBIGUOUS


def test_matcher_ruleset_version_is_reported():
    matcher = create_production_product_matcher()
    assert matcher.ruleset_version == "product-aliases-ubuntu-v1"


def test_production_policy_is_an_immutable_configured_policy():
    assert isinstance(PRODUCTION_ASSESSMENT_POLICY, AssessmentPolicy)
    assert len(PRODUCTION_ASSESSMENT_POLICY.rules) == 4


def test_production_selection_alias_is_exactly_the_approved_nvd_rule():
    """C7: one selection-only alias; every other F5 product stays excluded."""
    assert NVD_NGINX_OPEN_SOURCE_SELECTION_ALIAS.rule_id == "nvd-f5-nginx-open-source"
    assert NVD_NGINX_OPEN_SOURCE_SELECTION_ALIAS.source_code == NVD_SOURCE_CODE
    assert NVD_NGINX_OPEN_SOURCE_SELECTION_ALIAS.vendor == "f5"
    assert NVD_NGINX_OPEN_SOURCE_SELECTION_ALIAS.product == "nginx_open_source"
    assert NVD_NGINX_OPEN_SOURCE_SELECTION_ALIAS.canonical_product == "nginx"
    assert PRODUCTION_SELECTION_ALIAS_RULES == (NVD_NGINX_OPEN_SOURCE_SELECTION_ALIAS,)
    # The alias canonical product must already be in the NVD selection scope.
    assert (
        NVD_NGINX_OPEN_SOURCE_SELECTION_ALIAS.canonical_product
        in NVD_SUPPORTED_PRODUCT_NAMES
    )


def test_selection_alias_ruleset_version_is_stable_and_separate():
    """C8: the alias ruleset has its own version, distinct from the policy
    version and from the ProductMatcher ruleset version."""
    assert SELECTION_ALIAS_RULESET_VERSION == "selection-aliases-nvd-v1"
    assert SELECTION_ALIAS_RULESET_VERSION != PRODUCTION_POLICY_VERSION
    assert SELECTION_ALIAS_RULESET_VERSION != PRODUCT_ALIAS_RULESET_VERSION