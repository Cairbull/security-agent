import ast
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from security_agent.assessment.product_matching import (
    ClaimAliasRule,
    ClaimProductIdentity,
    InventoryAliasRule,
    InventoryProductIdentity,
    ProductMatchMethod,
    ProductMatchOutcome,
    ProductMatchReason,
    ProductMatcher,
)


ROOT = Path(__file__).parents[2]
OSS_KEY = "https://example.invalid/products/nginx-oss"
PLUS_KEY = "https://example.invalid/products/nginx-plus"


def _rules(*, inventory_key=OSS_KEY, claim_key=OSS_KEY):
    return (
        (
            InventoryAliasRule(
                "inventory-nginx-oss",
                inventory_key,
                "nginx",
                package_name="nginx",
                installation_source="apt",
            ),
        ),
        (
            ClaimAliasRule(
                "claim-nginx-oss",
                claim_key,
                "nginx",
                "nginx open source",
            ),
        ),
    )


def _identities():
    return (
        InventoryProductIdentity(
            "nginx", package_name="nginx", installation_source="apt"
        ),
        ClaimProductIdentity(vendor="nginx", product="nginx open source"),
    )


def test_independent_explicit_aliases_with_same_key_return_match():
    inventory_rules, claim_rules = _rules()
    matcher = ProductMatcher(inventory_rules, claim_rules)

    result = matcher.match(*_identities())

    assert result.outcome is ProductMatchOutcome.MATCH
    assert result.match_method is ProductMatchMethod.EXPLICIT_ALIAS
    assert result.reason_code is ProductMatchReason.MATCH_EXPLICIT_ALIAS
    assert result.explanation


def test_different_canonical_keys_return_confirmed_no_match():
    inventory_rules, claim_rules = _rules(claim_key=PLUS_KEY)

    result = ProductMatcher(inventory_rules, claim_rules).match(*_identities())

    assert result.outcome is ProductMatchOutcome.NO_MATCH
    assert result.match_method is ProductMatchMethod.EXPLICIT_ALIAS
    assert result.reason_code is ProductMatchReason.NO_MATCH_CONFIRMED_DISTINCT_PRODUCTS


def test_multiple_rules_for_same_key_are_not_a_conflict():
    inventory_rules, claim_rules = _rules()
    inventory_rules += (
        InventoryAliasRule(
            "inventory-nginx-same-product-another-source",
            OSS_KEY,
            "nginx",
            package_name="nginx",
            installation_source="apt",
            package_id="nginx:amd64",
        ),
    )
    identity = InventoryProductIdentity(
        "nginx", package_name="nginx", installation_source="apt", package_id="nginx:amd64"
    )

    result = ProductMatcher(inventory_rules, claim_rules).match(
        identity, _identities()[1]
    )

    assert result.outcome is ProductMatchOutcome.MATCH


@pytest.mark.parametrize("conflicting_side", ("inventory", "claim"))
def test_rules_resolving_one_side_to_different_keys_are_ambiguous(conflicting_side):
    inventory_rules, claim_rules = _rules()
    if conflicting_side == "inventory":
        inventory_rules += (
            InventoryAliasRule(
                "inventory-conflict",
                PLUS_KEY,
                "nginx",
                package_name="nginx",
                installation_source="apt",
            ),
        )
    else:
        claim_rules += (
            ClaimAliasRule(
                "claim-conflict",
                PLUS_KEY,
                "nginx",
                "nginx open source",
            ),
        )

    result = ProductMatcher(inventory_rules, claim_rules).match(*_identities())

    assert result.outcome is ProductMatchOutcome.AMBIGUOUS
    assert result.match_method is None
    assert result.reason_code is ProductMatchReason.AMBIGUOUS_CONFLICTING_IDENTIFIERS


def test_no_confirmed_rule_returns_ambiguous_without_inventing_aliases():
    result = ProductMatcher().match(*_identities())

    assert result.outcome is ProductMatchOutcome.AMBIGUOUS
    assert result.reason_code is ProductMatchReason.AMBIGUOUS_NO_MATCH_RULE


def test_missing_identity_returns_insufficient_identity():
    result = ProductMatcher().match(
        InventoryProductIdentity("nginx"), ClaimProductIdentity()
    )

    assert result.outcome is ProductMatchOutcome.AMBIGUOUS
    assert result.reason_code is ProductMatchReason.AMBIGUOUS_INSUFFICIENT_IDENTITY


def test_nginx_open_source_and_plus_resolve_to_distinct_products():
    inventory_rules = (
        InventoryAliasRule(
            "inventory-nginx-oss",
            OSS_KEY,
            "nginx",
            package_name="nginx",
            installation_source="apt",
        ),
        InventoryAliasRule(
            "inventory-nginx-plus",
            PLUS_KEY,
            "nginx",
            package_name="nginx-plus",
            installation_source="nginx-repository",
        ),
    )
    claim_rules = (
        ClaimAliasRule("claim-nginx-oss", OSS_KEY, "nginx", "nginx open source"),
        ClaimAliasRule("claim-nginx-plus", PLUS_KEY, "nginx", "nginx plus"),
    )
    matcher = ProductMatcher(inventory_rules, claim_rules)

    result = matcher.match(
        InventoryProductIdentity(
            "nginx", package_name="nginx", installation_source="apt"
        ),
        ClaimProductIdentity(vendor="nginx", product="nginx plus"),
    )

    assert result.outcome is ProductMatchOutcome.NO_MATCH


def test_generic_nginx_name_without_variant_alias_is_ambiguous():
    inventory_rules, claim_rules = _rules()
    result = ProductMatcher(inventory_rules, claim_rules).match(
        InventoryProductIdentity(
            "nginx", package_name="nginx", installation_source="apt"
        ),
        ClaimProductIdentity(vendor="nginx", product="nginx"),
    )

    assert result.outcome is ProductMatchOutcome.AMBIGUOUS
    assert result.reason_code is ProductMatchReason.AMBIGUOUS_NO_MATCH_RULE


def test_partial_product_name_does_not_match_alias():
    inventory_rules, claim_rules = _rules()
    result = ProductMatcher(inventory_rules, claim_rules).match(
        *_identities()[:1],
        ClaimProductIdentity(vendor="nginx", product="open source"),
    )

    assert result.outcome is ProductMatchOutcome.AMBIGUOUS


def test_component_type_alone_does_not_establish_identity():
    inventory_rules, claim_rules = _rules()
    result = ProductMatcher(inventory_rules, claim_rules).match(
        InventoryProductIdentity("nginx"), _identities()[1]
    )

    assert result.outcome is ProductMatchOutcome.AMBIGUOUS
    assert result.reason_code is ProductMatchReason.AMBIGUOUS_INSUFFICIENT_IDENTITY


def test_package_name_alone_without_explicit_alias_is_ambiguous():
    result = ProductMatcher().match(
        InventoryProductIdentity("nginx", package_name="nginx"), _identities()[1]
    )

    assert result.outcome is ProductMatchOutcome.AMBIGUOUS


def test_cpe_only_in_claim_is_unsupported_without_matching_alias():
    result = ProductMatcher().match(
        InventoryProductIdentity("nginx", package_name="nginx"),
        ClaimProductIdentity(cpe_2_3="cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*"),
    )

    assert result.outcome is ProductMatchOutcome.AMBIGUOUS
    assert result.reason_code is ProductMatchReason.AMBIGUOUS_UNSUPPORTED_IDENTIFIER


def test_package_identifiers_are_not_compared_across_unconfirmed_namespaces():
    result = ProductMatcher().match(
        InventoryProductIdentity("nginx", package_id="nginx:amd64"),
        ClaimProductIdentity(package_identifier="pkg:deb/debian/nginx"),
    )

    assert result.outcome is ProductMatchOutcome.AMBIGUOUS
    assert result.reason_code is ProductMatchReason.AMBIGUOUS_UNSUPPORTED_IDENTIFIER


def test_only_installation_source_does_not_establish_inventory_identity():
    result = ProductMatcher().match(
        InventoryProductIdentity("nginx", installation_source="apt"),
        ClaimProductIdentity(vendor="nginx", product="nginx"),
    )

    assert result.outcome is ProductMatchOutcome.AMBIGUOUS
    assert result.reason_code is ProductMatchReason.AMBIGUOUS_INSUFFICIENT_IDENTITY


def test_only_distribution_name_does_not_establish_inventory_identity():
    result = ProductMatcher().match(
        InventoryProductIdentity("operating_system", distribution_name="Ubuntu"),
        ClaimProductIdentity(vendor="canonical", product="ubuntu"),
    )

    assert result.outcome is ProductMatchOutcome.AMBIGUOUS
    assert result.reason_code is ProductMatchReason.AMBIGUOUS_INSUFFICIENT_IDENTITY


def test_only_ecosystem_does_not_establish_claim_identity():
    result = ProductMatcher().match(
        InventoryProductIdentity("nginx", package_name="nginx"),
        ClaimProductIdentity(ecosystem="npm"),
    )

    assert result.outcome is ProductMatchOutcome.AMBIGUOUS
    assert result.reason_code is ProductMatchReason.AMBIGUOUS_INSUFFICIENT_IDENTITY


@pytest.mark.parametrize(
    "claim",
    (
        ClaimProductIdentity(vendor="nginx"),
        ClaimProductIdentity(product="nginx"),
    ),
)
def test_claim_requires_vendor_and_product_pair(claim):
    result = ProductMatcher().match(
        InventoryProductIdentity("nginx", package_name="nginx"), claim
    )

    assert result.outcome is ProductMatchOutcome.AMBIGUOUS
    assert result.reason_code is ProductMatchReason.AMBIGUOUS_INSUFFICIENT_IDENTITY


def test_package_id_without_namespace_does_not_auto_match():
    result = ProductMatcher().match(
        InventoryProductIdentity("nginx", package_id="nginx:amd64"),
        ClaimProductIdentity(vendor="nginx", product="nginx"),
    )

    assert result.outcome is ProductMatchOutcome.AMBIGUOUS
    assert result.match_method is None
    assert result.reason_code is ProductMatchReason.AMBIGUOUS_UNSUPPORTED_IDENTIFIER


def test_configured_identity_fields_use_only_strip_and_casefold():
    inventory_rules, claim_rules = _rules()
    result = ProductMatcher(inventory_rules, claim_rules).match(
        InventoryProductIdentity(
            " NGINX ", package_name=" Nginx ", installation_source=" APT "
        ),
        ClaimProductIdentity(vendor=" NGINX ", product=" NGINX OPEN SOURCE "),
    )

    assert result.outcome is ProductMatchOutcome.MATCH


def test_empty_identity_strings_are_treated_as_missing():
    result = ProductMatcher().match(
        InventoryProductIdentity("nginx", package_name="  "),
        ClaimProductIdentity(vendor="", product="\t"),
    )

    assert result.outcome is ProductMatchOutcome.AMBIGUOUS
    assert result.reason_code is ProductMatchReason.AMBIGUOUS_INSUFFICIENT_IDENTITY


def test_inventory_rule_requires_full_explicit_selector_set():
    inventory_rules, claim_rules = _rules()
    result = ProductMatcher(inventory_rules, claim_rules).match(
        InventoryProductIdentity(
            "nginx",
            package_name="nginx",
            installation_source="manual",
        ),
        _identities()[1],
    )

    assert result.outcome is ProductMatchOutcome.AMBIGUOUS


def test_inventory_rule_cannot_use_only_component_type_or_package_name():
    with pytest.raises(ValueError, match="beyond component_type"):
        InventoryAliasRule(
            "component-type-only", OSS_KEY, "nginx"
        )


def test_canonical_keys_must_be_qualified_uris_and_are_compared_literally():
    with pytest.raises(ValueError, match="absolute URI"):
        ClaimAliasRule("not-global", "nginx", "nginx", "nginx")

    inventory_rules, claim_rules = _rules(claim_key=OSS_KEY.upper())
    result = ProductMatcher(inventory_rules, claim_rules).match(*_identities())

    assert result.outcome is ProductMatchOutcome.NO_MATCH


def test_rule_ids_are_unique_across_both_rule_sets():
    inventory_rules, claim_rules = _rules()
    duplicate_claim = ClaimAliasRule(
        "inventory-nginx-oss", OSS_KEY, "nginx", "nginx open source"
    )
    with pytest.raises(ValueError, match="rule_id"):
        ProductMatcher(inventory_rules, (duplicate_claim,))


def test_matching_is_deterministic():
    inventory_rules, claim_rules = _rules()
    matcher = ProductMatcher(inventory_rules, claim_rules)
    identities = _identities()

    assert matcher.match(*identities) == matcher.match(*identities)


def test_identity_rule_and_result_dtos_are_immutable():
    inventory = InventoryProductIdentity("nginx", package_name="nginx")
    rule = InventoryAliasRule(
        "inventory-nginx", OSS_KEY, "nginx", package_name="nginx"
    )
    result = ProductMatcher().match(*_identities())

    for instance, field, value in (
        (inventory, "package_name", "other"),
        (rule, "canonical_product_key", PLUS_KEY),
        (result, "outcome", ProductMatchOutcome.MATCH),
    ):
        with pytest.raises(FrozenInstanceError):
            setattr(instance, field, value)


def test_matcher_ruleset_version_is_read_only_and_defaults_to_v1():
    matcher = ProductMatcher()

    assert matcher.ruleset_version == "product-aliases-v1"
    with pytest.raises(AttributeError):
        matcher.ruleset_version = "changed"


def test_matcher_exposes_custom_ruleset_version_read_only():
    matcher = ProductMatcher(ruleset_version="product-aliases-v7")

    assert matcher.ruleset_version == "product-aliases-v7"
    with pytest.raises(AttributeError):
        matcher.ruleset_version = "product-aliases-v8"


@pytest.mark.parametrize(
    "factory",
    (
        lambda: InventoryProductIdentity(None),
        lambda: InventoryProductIdentity("  "),
        lambda: InventoryProductIdentity(1),
        lambda: InventoryProductIdentity("nginx", package_name=1),
        lambda: InventoryProductIdentity("nginx", package_id=[]),
        lambda: InventoryProductIdentity("nginx", installation_source=False),
        lambda: InventoryProductIdentity("nginx", distribution_name=object()),
        lambda: ClaimProductIdentity(vendor=1),
        lambda: ClaimProductIdentity(product=[]),
        lambda: ClaimProductIdentity(cpe_2_3=False),
        lambda: ClaimProductIdentity(ecosystem=object()),
        lambda: ClaimProductIdentity(package_identifier=1),
    ),
)
def test_identity_dtos_reject_invalid_field_types(factory):
    with pytest.raises(ValueError):
        factory()


def test_module_has_no_database_or_sqlalchemy_imports():
    source = (ROOT / "src/security_agent/assessment/product_matching.py").read_text()
    tree = ast.parse(source)
    imported_roots = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported_roots.update(alias.name.split(".", 1)[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_roots.add(node.module.split(".", 1)[0])

    assert "sqlalchemy" not in imported_roots
    assert "sqlite3" not in imported_roots
