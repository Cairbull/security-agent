"""Deterministic product identity matching for Assessment inputs."""

from dataclasses import dataclass
from enum import Enum
from typing import Final
from urllib.parse import urlsplit


class ProductMatchOutcome(str, Enum):
    MATCH = "MATCH"
    NO_MATCH = "NO_MATCH"
    AMBIGUOUS = "AMBIGUOUS"


class ProductMatchMethod(str, Enum):
    STABLE_IDENTIFIER = "stable_identifier"
    EXPLICIT_ALIAS = "explicit_alias"


class ProductMatchReason(str, Enum):
    MATCH_STABLE_IDENTIFIER = "MATCH_STABLE_IDENTIFIER"
    MATCH_EXPLICIT_ALIAS = "MATCH_EXPLICIT_ALIAS"
    NO_MATCH_CONFIRMED_DISTINCT_PRODUCTS = "NO_MATCH_CONFIRMED_DISTINCT_PRODUCTS"
    AMBIGUOUS_INSUFFICIENT_IDENTITY = "AMBIGUOUS_INSUFFICIENT_IDENTITY"
    AMBIGUOUS_NO_MATCH_RULE = "AMBIGUOUS_NO_MATCH_RULE"
    AMBIGUOUS_CONFLICTING_IDENTIFIERS = "AMBIGUOUS_CONFLICTING_IDENTIFIERS"
    AMBIGUOUS_UNSUPPORTED_IDENTIFIER = "AMBIGUOUS_UNSUPPORTED_IDENTIFIER"


@dataclass(frozen=True)
class InventoryProductIdentity:
    component_type: str
    package_name: str | None = None
    package_id: str | None = None
    installation_source: str | None = None
    distribution_name: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.component_type, str) or not self.component_type.strip():
            raise ValueError("component_type must be non-empty text.")
        _validate_identity_fields(self, ("component_type", "package_name", "package_id", "installation_source", "distribution_name"))


@dataclass(frozen=True)
class ClaimProductIdentity:
    vendor: str | None = None
    product: str | None = None
    cpe_2_3: str | None = None
    ecosystem: str | None = None
    package_identifier: str | None = None

    def __post_init__(self) -> None:
        _validate_identity_fields(self, ("vendor", "product", "cpe_2_3", "ecosystem", "package_identifier"))


@dataclass(frozen=True)
class ProductMatchResult:
    outcome: ProductMatchOutcome
    match_method: ProductMatchMethod | None
    reason_code: ProductMatchReason
    explanation: str

    def __post_init__(self) -> None:
        if not isinstance(self.outcome, ProductMatchOutcome):
            raise ValueError("outcome must be a ProductMatchOutcome.")
        if self.match_method is not None and not isinstance(self.match_method, ProductMatchMethod):
            raise ValueError("match_method must be a ProductMatchMethod or None.")
        if not isinstance(self.reason_code, ProductMatchReason):
            raise ValueError("reason_code must be a ProductMatchReason.")
        if not isinstance(self.explanation, str) or not self.explanation.strip():
            raise ValueError("explanation must be non-empty text.")
        if self.outcome is ProductMatchOutcome.AMBIGUOUS and self.match_method is not None:
            raise ValueError("Ambiguous results must not claim a matching method.")


@dataclass(frozen=True)
class InventoryAliasRule:
    """Exact Inventory selectors mapped to a globally qualified product URI."""

    rule_id: str
    canonical_product_key: str
    component_type: str
    package_name: str | None = None
    package_id: str | None = None
    installation_source: str | None = None
    distribution_name: str | None = None

    def __post_init__(self) -> None:
        _require_nonempty(self.rule_id, "rule_id")
        _validate_canonical_key(self.canonical_product_key)
        _require_nonempty(self.component_type, "component_type")
        _validate_optional_rule_fields(
            self,
            ("package_name", "package_id", "installation_source", "distribution_name"),
        )
        if not any(
            _normalize(getattr(self, name)) is not None
            for name in ("package_name", "package_id", "installation_source", "distribution_name")
        ):
            raise ValueError("Inventory alias rules require a selector beyond component_type.")


@dataclass(frozen=True)
class ClaimAliasRule:
    """Exact Claim selectors mapped to a globally qualified product URI."""

    rule_id: str
    canonical_product_key: str
    vendor: str
    product: str
    ecosystem: str | None = None
    package_identifier: str | None = None

    def __post_init__(self) -> None:
        _require_nonempty(self.rule_id, "rule_id")
        _validate_canonical_key(self.canonical_product_key)
        _require_nonempty(self.vendor, "vendor")
        _require_nonempty(self.product, "product")
        _validate_optional_rule_fields(self, ("ecosystem", "package_identifier"))


@dataclass(frozen=True)
class _IdentityResolution:
    canonical_keys: frozenset[str]
    rule_ids: tuple[str, ...]


PRODUCT_ALIAS_RULESET_VERSION: Final = "product-aliases-v1"
INVENTORY_ALIAS_RULES: Final[tuple[InventoryAliasRule, ...]] = ()
CLAIM_ALIAS_RULES: Final[tuple[ClaimAliasRule, ...]] = ()


class ProductMatcher:
    """Resolve both identities independently, then compare their canonical keys."""

    def __init__(
        self,
        inventory_rules: tuple[InventoryAliasRule, ...] = INVENTORY_ALIAS_RULES,
        claim_rules: tuple[ClaimAliasRule, ...] = CLAIM_ALIAS_RULES,
        *,
        ruleset_version: str = PRODUCT_ALIAS_RULESET_VERSION,
    ) -> None:
        if not isinstance(ruleset_version, str) or not ruleset_version.strip():
            raise ValueError("ruleset_version must be non-empty text.")
        self._inventory_rules = tuple(inventory_rules)
        self._claim_rules = tuple(claim_rules)
        self._ruleset_version = ruleset_version
        rule_ids = [rule.rule_id for rule in (*self._inventory_rules, *self._claim_rules)]
        if len(rule_ids) != len(set(rule_ids)):
            raise ValueError("Alias rule_id values must be unique.")

    @property
    def ruleset_version(self) -> str:
        """Version of the alias rules used by this matcher."""
        return self._ruleset_version

    def match(
        self,
        inventory: InventoryProductIdentity,
        claim: ClaimProductIdentity,
    ) -> ProductMatchResult:
        if not isinstance(inventory, InventoryProductIdentity):
            raise TypeError("inventory must be an InventoryProductIdentity.")
        if not isinstance(claim, ClaimProductIdentity):
            raise TypeError("claim must be a ClaimProductIdentity.")

        inventory_resolution = _resolve_inventory(self._inventory_rules, inventory)
        claim_resolution = _resolve_claim(self._claim_rules, claim)
        inventory_keys = inventory_resolution.canonical_keys
        claim_keys = claim_resolution.canonical_keys

        if len(inventory_keys) > 1 or len(claim_keys) > 1:
            return _ambiguous(
                ProductMatchReason.AMBIGUOUS_CONFLICTING_IDENTIFIERS,
                "Matching alias rules resolve one identity to conflicting canonical product keys.",
            )
        if not inventory_keys or not claim_keys:
            if _has_unsupported_identifier(inventory, claim):
                return _ambiguous(
                    ProductMatchReason.AMBIGUOUS_UNSUPPORTED_IDENTIFIER,
                    "An identifier is present, but its namespace or matching semantics are unsupported.",
                )
            if not _has_identity(inventory) or not _has_identity(claim):
                return _ambiguous(
                    ProductMatchReason.AMBIGUOUS_INSUFFICIENT_IDENTITY,
                    "At least one side lacks enough product identity data.",
                )
            return _ambiguous(
                ProductMatchReason.AMBIGUOUS_NO_MATCH_RULE,
                "No configured alias rule resolves both identities.",
            )

        inventory_key = next(iter(inventory_keys))
        claim_key = next(iter(claim_keys))
        if inventory_key == claim_key:
            return ProductMatchResult(
                ProductMatchOutcome.MATCH,
                ProductMatchMethod.EXPLICIT_ALIAS,
                ProductMatchReason.MATCH_EXPLICIT_ALIAS,
                "Both identities resolve to the same canonical product key through explicit aliases.",
            )
        return ProductMatchResult(
            ProductMatchOutcome.NO_MATCH,
            ProductMatchMethod.EXPLICIT_ALIAS,
            ProductMatchReason.NO_MATCH_CONFIRMED_DISTINCT_PRODUCTS,
            "The identities resolve to different canonical product keys through explicit aliases.",
        )


def _validate_identity_fields(instance: object, fields: tuple[str, ...]) -> None:
    for name in fields:
        value = getattr(instance, name)
        if value is not None and not isinstance(value, str):
            raise ValueError("{} must be a string or None.".format(name))


def _validate_optional_rule_fields(instance: object, fields: tuple[str, ...]) -> None:
    for name in fields:
        value = getattr(instance, name)
        if value is not None:
            _require_nonempty(value, name)


def _require_nonempty(value: object, name: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("{} must be non-empty text.".format(name))


def _validate_canonical_key(value: str) -> None:
    _require_nonempty(value, "canonical_product_key")
    if any(character.isspace() for character in value):
        raise ValueError("canonical_product_key must not contain whitespace.")
    try:
        parsed = urlsplit(value)
    except ValueError as error:
        raise ValueError("canonical_product_key must be an absolute URI.") from error
    if not parsed.scheme or not (parsed.netloc or parsed.path):
        raise ValueError("canonical_product_key must be an absolute URI.")


def _normalize(value: str | None) -> str | None:
    if value is None:
        return None
    normalized = value.strip().casefold()
    return normalized or None


def _inventory_rule_matches(
    rule: InventoryAliasRule, identity: InventoryProductIdentity
) -> bool:
    return all(
        _normalize(getattr(identity, name)) == _normalize(getattr(rule, name))
        for name in (
            "component_type",
            "package_name",
            "package_id",
            "installation_source",
            "distribution_name",
        )
        if getattr(rule, name) is not None or name == "component_type"
    )


def _claim_rule_matches(rule: ClaimAliasRule, identity: ClaimProductIdentity) -> bool:
    return all(
        _normalize(getattr(identity, name)) == _normalize(getattr(rule, name))
        for name in ("vendor", "product", "ecosystem", "package_identifier")
        if getattr(rule, name) is not None
    )


def _resolve_inventory(
    rules: tuple[InventoryAliasRule, ...], identity: InventoryProductIdentity
) -> _IdentityResolution:
    matching = tuple(rule for rule in rules if _inventory_rule_matches(rule, identity))
    return _IdentityResolution(
        frozenset(rule.canonical_product_key for rule in matching),
        tuple(sorted(rule.rule_id for rule in matching)),
    )


def _resolve_claim(
    rules: tuple[ClaimAliasRule, ...], identity: ClaimProductIdentity
) -> _IdentityResolution:
    matching = tuple(rule for rule in rules if _claim_rule_matches(rule, identity))
    return _IdentityResolution(
        frozenset(rule.canonical_product_key for rule in matching),
        tuple(sorted(rule.rule_id for rule in matching)),
    )


def _has_identity(identity: InventoryProductIdentity | ClaimProductIdentity) -> bool:
    if isinstance(identity, InventoryProductIdentity):
        return any(
            _normalize(getattr(identity, name)) is not None
            for name in ("package_name", "package_id")
        )
    return (
        _normalize(identity.vendor) is not None
        and _normalize(identity.product) is not None
    )


def _has_unsupported_identifier(
    inventory: InventoryProductIdentity, claim: ClaimProductIdentity
) -> bool:
    return any(
        _normalize(value) is not None
        for value in (
            inventory.package_id,
            claim.cpe_2_3,
            claim.package_identifier,
        )
    )


def _ambiguous(reason: ProductMatchReason, explanation: str) -> ProductMatchResult:
    return ProductMatchResult(ProductMatchOutcome.AMBIGUOUS, None, reason, explanation)
