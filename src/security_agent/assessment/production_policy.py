"""Production Assessment configuration for the Ubuntu 26.04 assessment scope.

Code configuration only (no environment variables, no database storage): the
production AssessmentPolicy, VersionInterpretationPolicy, product alias rules,
Inventory version schemes and comparator registry live here so every assembly
entry point shares one fail-closed configuration.

Scope decisions encoded here (approved 2026-12):

- Ubuntu OVAL Claims are ecosystem-scoped to ``ubuntu:26.04``. NGINX Security
  and CISA KEV Claims carry no ecosystem and stay excluded at Claim Selection
  with explicit reasons.
- NVD Claims are selected without an ecosystem filter and product-scoped to
  ``nginx``. One explicit selection alias maps NVD raw CPE
  ``f5:nginx_open_source`` to canonical ``nginx`` so those Claims enter
  Assessment as contextual evidence; raw Claim fields are preserved and every
  other F5 NGINX product stays excluded. They are CONTEXTUAL_EVIDENCE
  (policy v3): they never cast a verdict vote, so CPE-only evidence cannot
  downgrade or override the Ubuntu OVAL assertion. This is deliberate while no
  ``cpe-2.3`` comparator and no NVD version interpretation rule exist.
- Only the Inventory-supported ``nginx`` package is evaluated. Other Ubuntu
  package Claims (including nginx-source siblings such as nginx-common and
  nginx-core, and separate-source packages such as njs) are excluded at Claim
  Selection; the negative-verdict guard then prevents an all-in-scope negative
  from being reported when any Ubuntu Claim was excluded.
- The Inventory alias rule matches the recorded package name exactly; variant
  packages (nginx-full, nginx-light, nginx-extras) stay UNKNOWN until an
  explicit extension decision. The NVD selection alias is selection-only: no
  NVD ProductMatcher rule is configured, so selected NVD Claim identity stays
  ambiguous instead of being inferred.
- ``dpkg`` is the only version scheme with a registered comparator. The
  upstream/OS-release schemes are placeholders without comparators: any
  accidental comparison fails closed as UNSUPPORTED_SCHEME.
"""

from types import MappingProxyType
from typing import Final, Mapping

from security_agent.assessment.assessment_policy import (
    AssessmentPolicy,
    SourceExtractorRule,
)
from security_agent.assessment.claim_selection import ClaimSelectionAliasRule
from security_agent.assessment.claim_version_scope import (
    ScopeKind,
    VersionDomain,
    VersionInterpretationPolicy,
    VersionInterpretationRule,
)
from security_agent.assessment.condition_evaluation import ConditionStructure
from security_agent.assessment.dpkg_version_comparison import (
    DPKG_VERSION_SCHEME,
    DpkgVersionComparator,
)
from security_agent.assessment.product_matching import (
    ClaimAliasRule,
    InventoryAliasRule,
    ProductMatcher,
)
from security_agent.assessment.selection_coverage import (
    ClaimSemanticRole,
    ExtractorApplicability,
)
from security_agent.assessment.version_comparison import VersionComparatorRegistry
from security_agent.vulnerability.ubuntu_oval_affected_products import (
    UBUNTU_OVAL_ECOSYSTEM,
)

PRODUCTION_POLICY_VERSION: Final = "assessment-production-v3"

NVD_SOURCE_CODE: Final = "nvd"
NVD_EXTRACTOR_CODE: Final = "nvd-cpe"
NVD_EXTRACTOR_VERSION: Final = "1"

NGINX_SECURITY_SOURCE_CODE: Final = "nginx_security"
NGINX_SECURITY_EXTRACTOR_CODE: Final = "nginx-affected-products"
NGINX_SECURITY_EXTRACTOR_VERSION: Final = "1"

CISA_KEV_SOURCE_CODE: Final = "cisa_kev"
CISA_KEV_EXTRACTOR_CODE: Final = "cisa-kev-affected-products"
CISA_KEV_EXTRACTOR_VERSION: Final = "1"

UBUNTU_OVAL_SOURCE_CODE: Final = "ubuntu_oval_cve_resolute"
UBUNTU_OVAL_EXTRACTOR_CODE: Final = "ubuntu-oval-affected-products"
UBUNTU_OVAL_EXTRACTOR_VERSION: Final = "1"

# Single source of truth: the Claim ecosystem the Ubuntu OVAL extractor stores.
UBUNTU_ASSESSMENT_ECOSYSTEM: Final = UBUNTU_OVAL_ECOSYSTEM

# Inventory-supported Ubuntu packages. Only these may produce positive
# evaluation; everything else is excluded at Claim Selection (D-B).
UBUNTU_SUPPORTED_PRODUCT_NAMES: Final = frozenset({"nginx"})

# NVD Claims are selected without an ecosystem filter, so the product scope is
# what keeps NVD evidence bounded to the evaluated product.
NVD_SUPPORTED_PRODUCT_NAMES: Final = frozenset({"nginx"})

# Selection-only alias for the recorded NVD CPE product of F5's open-source
# NGINX. It never rewrites raw Claim fields and never widens evaluation.
NVD_NGINX_OPEN_SOURCE_SELECTION_ALIAS: Final = ClaimSelectionAliasRule(
    rule_id="nvd-f5-nginx-open-source",
    source_code=NVD_SOURCE_CODE,
    vendor="f5",
    product="nginx_open_source",
    canonical_product="nginx",
)
PRODUCTION_SELECTION_ALIAS_RULES: Final = (
    NVD_NGINX_OPEN_SOURCE_SELECTION_ALIAS,
)
SELECTION_ALIAS_RULESET_VERSION: Final = "selection-aliases-nvd-v1"

# The Inventory snapshot must identify this distribution for the assessment to
# run (no multi-distribution support).
EXPECTED_OS_DISTRIBUTION_NAME: Final = "Ubuntu"
EXPECTED_OS_DISTRIBUTION_VERSION: Final = "26.04"

NGINX_CANONICAL_PRODUCT_KEY: Final = "urn:product:nginx"
PRODUCT_ALIAS_RULESET_VERSION: Final = "product-aliases-ubuntu-v1"

# dpkg is the only scheme with a registered comparator. The other two schemes
# are fail-closed placeholders: no comparator exists for them, so any
# accidental comparison yields UNSUPPORTED_SCHEME -> UNKNOWN. Never register
# DpkgVersionComparator for them: "26.04" parses as a valid dpkg version but
# is an OS release, not a package version.
NGINX_PACKAGE_VERSION_SCHEME: Final = DPKG_VERSION_SCHEME
NGINX_UPSTREAM_VERSION_SCHEME: Final = "nginx-upstream"
OS_DISTRIBUTION_VERSION_SCHEME: Final = "ubuntu-release"

PRODUCTION_INVENTORY_VERSION_SCHEMES: Final[Mapping[tuple[str, str], str]] = (
    MappingProxyType(
        {
            ("nginx", "package_version"): NGINX_PACKAGE_VERSION_SCHEME,
            ("nginx", "upstream_version"): NGINX_UPSTREAM_VERSION_SCHEME,
            ("operating_system", "distribution_version"): OS_DISTRIBUTION_VERSION_SCHEME,
        }
    )
)

PRODUCTION_ASSESSMENT_POLICY: Final = AssessmentPolicy(
    PRODUCTION_POLICY_VERSION,
    (
        SourceExtractorRule(
            NVD_SOURCE_CODE,
            NVD_EXTRACTOR_CODE,
            NVD_EXTRACTOR_VERSION,
            ExtractorApplicability.APPLICABLE,
            ClaimSemanticRole.CONTEXTUAL_EVIDENCE,
        ),
        SourceExtractorRule(
            NGINX_SECURITY_SOURCE_CODE,
            NGINX_SECURITY_EXTRACTOR_CODE,
            NGINX_SECURITY_EXTRACTOR_VERSION,
            ExtractorApplicability.APPLICABLE,
            ClaimSemanticRole.CONTEXTUAL_EVIDENCE,
        ),
        SourceExtractorRule(
            CISA_KEV_SOURCE_CODE,
            CISA_KEV_EXTRACTOR_CODE,
            CISA_KEV_EXTRACTOR_VERSION,
            ExtractorApplicability.APPLICABLE,
            ClaimSemanticRole.CONTEXTUAL_EVIDENCE,
        ),
        SourceExtractorRule(
            UBUNTU_OVAL_SOURCE_CODE,
            UBUNTU_OVAL_EXTRACTOR_CODE,
            UBUNTU_OVAL_EXTRACTOR_VERSION,
            ExtractorApplicability.APPLICABLE,
            ClaimSemanticRole.PRODUCT_VERSION_APPLICABILITY_ASSERTION,
            ConditionStructure.CONDITION_FREE,
        ),
    ),
)

# Only the Ubuntu pair needs an interpretation rule: its fixed-version Claims
# carry exclusive dpkg upper bounds (RANGE/PACKAGE/dpkg). Unfixed Ubuntu Claims
# have no version assertion and stay UNSPECIFIED -> UNKNOWN by construction.
# NVD CPE Claims are contextual evidence and intentionally have no rule: without
# one their version scope is UNSUPPORTED (version_interpretation_rule_missing),
# which fails closed. A CPE_2_3 rule belongs to the deferred CPE-comparison
# decision, together with a cpe-2.3 comparator.
PRODUCTION_VERSION_INTERPRETATION_POLICY: Final = VersionInterpretationPolicy(
    PRODUCTION_POLICY_VERSION,
    (
        VersionInterpretationRule(
            interpretation_rule_id="ubuntu-oval-range-dpkg",
            source_code=UBUNTU_OVAL_SOURCE_CODE,
            extractor_code=UBUNTU_OVAL_EXTRACTOR_CODE,
            extractor_version=UBUNTU_OVAL_EXTRACTOR_VERSION,
            kind=ScopeKind.RANGE,
            domain=VersionDomain.PACKAGE,
            version_scheme=NGINX_PACKAGE_VERSION_SCHEME,
        ),
    ),
)

NGINX_INVENTORY_ALIAS_RULE: Final = InventoryAliasRule(
    rule_id="inventory-nginx",
    canonical_product_key=NGINX_CANONICAL_PRODUCT_KEY,
    component_type="nginx",
    package_name="nginx",
)

UBUNTU_NGINX_CLAIM_ALIAS_RULE: Final = ClaimAliasRule(
    rule_id="ubuntu-oval-nginx",
    canonical_product_key=NGINX_CANONICAL_PRODUCT_KEY,
    vendor="Canonical",
    product="nginx",
    ecosystem=UBUNTU_ASSESSMENT_ECOSYSTEM,
)


def create_production_product_matcher() -> ProductMatcher:
    """Build the production matcher from the explicit Ubuntu alias rules."""
    return ProductMatcher(
        inventory_rules=(NGINX_INVENTORY_ALIAS_RULE,),
        claim_rules=(UBUNTU_NGINX_CLAIM_ALIAS_RULE,),
        ruleset_version=PRODUCT_ALIAS_RULESET_VERSION,
    )


def create_production_version_comparator_registry() -> VersionComparatorRegistry:
    """Build a fresh registry with the dpkg comparator registered once."""
    registry = VersionComparatorRegistry()
    registry.register(DpkgVersionComparator())
    return registry


__all__ = [
    "CISA_KEV_EXTRACTOR_CODE",
    "CISA_KEV_EXTRACTOR_VERSION",
    "CISA_KEV_SOURCE_CODE",
    "EXPECTED_OS_DISTRIBUTION_NAME",
    "EXPECTED_OS_DISTRIBUTION_VERSION",
    "NGINX_CANONICAL_PRODUCT_KEY",
    "NGINX_INVENTORY_ALIAS_RULE",
    "NGINX_PACKAGE_VERSION_SCHEME",
    "NGINX_SECURITY_EXTRACTOR_CODE",
    "NGINX_SECURITY_EXTRACTOR_VERSION",
    "NGINX_SECURITY_SOURCE_CODE",
    "NGINX_UPSTREAM_VERSION_SCHEME",
    "NVD_EXTRACTOR_CODE",
    "NVD_EXTRACTOR_VERSION",
    "NVD_NGINX_OPEN_SOURCE_SELECTION_ALIAS",
    "NVD_SOURCE_CODE",
    "NVD_SUPPORTED_PRODUCT_NAMES",
    "OS_DISTRIBUTION_VERSION_SCHEME",
    "PRODUCT_ALIAS_RULESET_VERSION",
    "PRODUCTION_ASSESSMENT_POLICY",
    "PRODUCTION_INVENTORY_VERSION_SCHEMES",
    "PRODUCTION_POLICY_VERSION",
    "PRODUCTION_SELECTION_ALIAS_RULES",
    "PRODUCTION_VERSION_INTERPRETATION_POLICY",
    "SELECTION_ALIAS_RULESET_VERSION",
    "UBUNTU_ASSESSMENT_ECOSYSTEM",
    "UBUNTU_NGINX_CLAIM_ALIAS_RULE",
    "UBUNTU_OVAL_EXTRACTOR_CODE",
    "UBUNTU_OVAL_EXTRACTOR_VERSION",
    "UBUNTU_OVAL_SOURCE_CODE",
    "UBUNTU_SUPPORTED_PRODUCT_NAMES",
    "create_production_product_matcher",
    "create_production_version_comparator_registry",
]