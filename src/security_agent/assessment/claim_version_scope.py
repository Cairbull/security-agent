"""Build explicit, provenance-bound version scopes for selected Claims."""

from dataclasses import dataclass
from enum import StrEnum

from security_agent.assessment.claim_source_context import ClaimSourceContext
from security_agent.assessment.selection import SelectedClaim
from security_agent.vulnerability.affected_product_drafts import (
    AffectedProductClaimDraft,
    ClaimParserStatus,
)


class ScopeKind(StrEnum):
    POINT = "POINT"
    RANGE = "RANGE"
    UNSPECIFIED = "UNSPECIFIED"
    UNSUPPORTED = "UNSUPPORTED"


class VersionDomain(StrEnum):
    DISTRIBUTION = "DISTRIBUTION"
    PACKAGE = "PACKAGE"
    UPSTREAM = "UPSTREAM"
    CPE_2_3 = "CPE_2_3"
    UNKNOWN = "UNKNOWN"


_SUPPORTED_SCOPE_KINDS = frozenset((ScopeKind.POINT, ScopeKind.RANGE))
_ASSERTION_FIELD_NAMES = frozenset(
    {
        "cpe_2_3",
        "version_expression",
        "lower_version",
        "lower_inclusive",
        "upper_version",
        "upper_inclusive",
        "fixed_versions",
    }
)


def _require_text(value: object, name: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("{} must be non-empty text.".format(name))


def _require_positive_id(value: object, name: str) -> None:
    if type(value) is not int or value <= 0:
        raise ValueError("{} must be a positive integer.".format(name))


@dataclass(frozen=True)
class VersionInterpretationRule:
    """One explicit interpretation for an exact source/extractor version."""

    interpretation_rule_id: str
    source_code: str
    extractor_code: str
    extractor_version: str
    kind: ScopeKind
    domain: VersionDomain
    version_scheme: str

    def __post_init__(self) -> None:
        for name in (
            "interpretation_rule_id",
            "source_code",
            "extractor_code",
            "extractor_version",
            "version_scheme",
        ):
            _require_text(getattr(self, name), name)
        if not isinstance(self.kind, ScopeKind):
            raise TypeError("kind must be a ScopeKind.")
        if self.kind not in _SUPPORTED_SCOPE_KINDS:
            raise ValueError("interpretation rules must produce POINT or RANGE scopes.")
        if not isinstance(self.domain, VersionDomain):
            raise TypeError("domain must be a VersionDomain.")
        if self.domain is VersionDomain.UNKNOWN:
            raise ValueError("interpretation rules require a known version domain.")
        if self.domain is VersionDomain.CPE_2_3 and self.version_scheme != "cpe-2.3":
            raise ValueError("CPE_2_3 rules require the cpe-2.3 version scheme.")
        if self.version_scheme == "cpe-2.3" and self.domain is not VersionDomain.CPE_2_3:
            raise ValueError("cpe-2.3 rules require the CPE_2_3 domain.")


@dataclass(frozen=True)
class VersionInterpretationPolicy:
    """Immutable code-configured rules bound to the common Assessment policy."""

    policy_version: str
    rules: tuple[VersionInterpretationRule, ...] = ()

    def __post_init__(self) -> None:
        _require_text(self.policy_version, "policy_version")
        try:
            rules = tuple(self.rules)
        except TypeError as error:
            raise TypeError("rules must be a sequence of interpretation rules.") from error
        if any(not isinstance(rule, VersionInterpretationRule) for rule in rules):
            raise TypeError("rules must contain VersionInterpretationRule values.")
        keys = [
            (rule.source_code, rule.extractor_code, rule.extractor_version)
            for rule in rules
        ]
        if len(keys) != len(set(keys)):
            raise ValueError("interpretation policy contains duplicate source/extractor keys.")
        object.__setattr__(self, "rules", tuple(sorted(rules, key=_rule_sort_key)))

    def rule_for(self, context: ClaimSourceContext) -> VersionInterpretationRule | None:
        key = (context.source_code, context.extractor_code, context.extractor_version)
        return next(
            (
                rule
                for rule in self.rules
                if (rule.source_code, rule.extractor_code, rule.extractor_version) == key
            ),
            None,
        )


def _rule_sort_key(rule: VersionInterpretationRule) -> tuple[str, str, str, str]:
    return (
        rule.source_code,
        rule.extractor_code,
        rule.extractor_version,
        rule.interpretation_rule_id,
    )


@dataclass(frozen=True)
class ClaimVersionScopeInput:
    selected_claim: SelectedClaim
    source_context: ClaimSourceContext
    policy_version: str

    def __post_init__(self) -> None:
        if not isinstance(self.selected_claim, SelectedClaim):
            raise TypeError("selected_claim must be a SelectedClaim.")
        if not isinstance(self.source_context, ClaimSourceContext):
            raise TypeError("source_context must be a ClaimSourceContext.")
        _require_text(self.policy_version, "policy_version")
        if self.source_context.selected_claim != self.selected_claim:
            raise ValueError("source_context must describe the exact selected Claim.")


@dataclass(frozen=True)
class ClaimVersionScope:
    """One Claim's interpreted or uninterpreted version scope.

    ``assertion_fields`` identifies the version assertion fields that produced the
    scope. ``cpe_2_3`` retains the raw CPE criteria as provenance only; it is never
    interpreted as a version assertion. ``version_expression`` retains a source
    expression only when explicit bounds define the scope; the expression is then
    provenance and is never compared as a version.
    """

    claim_id: int
    kind: ScopeKind
    domain: VersionDomain
    version_scheme: str | None
    point_version: str | None
    lower_bound: str | None
    upper_bound: str | None
    lower_inclusive: bool | None
    upper_inclusive: bool | None
    source_code: str
    source_record_id: int
    source_record_revision_id: int
    extraction_id: int
    extractor_code: str
    extractor_version: str
    source_locator: str
    policy_version: str
    interpretation_rule_id: str | None
    reason_code: str
    assertion_fields: tuple[str, ...]
    cpe_2_3: str | None = None
    version_expression: str | None = None

    def __post_init__(self) -> None:
        _require_positive_id(self.claim_id, "claim_id")
        _require_positive_id(self.source_record_id, "source_record_id")
        _require_positive_id(self.source_record_revision_id, "source_record_revision_id")
        _require_positive_id(self.extraction_id, "extraction_id")
        for name in (
            "source_code",
            "extractor_code",
            "extractor_version",
            "source_locator",
            "policy_version",
            "reason_code",
        ):
            _require_text(getattr(self, name), name)
        if not isinstance(self.kind, ScopeKind):
            raise TypeError("kind must be a ScopeKind.")
        if not isinstance(self.domain, VersionDomain):
            raise TypeError("domain must be a VersionDomain.")
        if self.version_scheme is not None:
            _require_text(self.version_scheme, "version_scheme")
        if self.cpe_2_3 is not None:
            _require_text(self.cpe_2_3, "cpe_2_3")
        if self.version_expression is not None:
            _require_text(self.version_expression, "version_expression")
        if self.domain is VersionDomain.CPE_2_3 and self.version_scheme not in (
            None,
            "cpe-2.3",
        ):
            raise ValueError("CPE_2_3 domain requires the cpe-2.3 version scheme.")
        if self.version_scheme == "cpe-2.3" and self.domain is not VersionDomain.CPE_2_3:
            raise ValueError("cpe-2.3 version scheme requires CPE_2_3 domain.")
        if self.interpretation_rule_id is not None:
            _require_text(self.interpretation_rule_id, "interpretation_rule_id")
        try:
            assertion_fields = tuple(self.assertion_fields)
        except TypeError as error:
            raise TypeError("assertion_fields must be a sequence of field names.") from error
        if any(not isinstance(field, str) or not field.strip() for field in assertion_fields):
            raise TypeError("assertion_fields must contain non-empty strings.")
        if any(field not in _ASSERTION_FIELD_NAMES for field in assertion_fields):
            raise ValueError("assertion_fields contains an unsupported field name.")
        if len(assertion_fields) != len(set(assertion_fields)):
            raise ValueError("assertion_fields must be unique.")
        object.__setattr__(self, "assertion_fields", assertion_fields)

        has_bounds = self.lower_bound is not None or self.upper_bound is not None
        if self.point_version is not None:
            _require_text(self.point_version, "point_version")
        if self.lower_bound is not None:
            _require_text(self.lower_bound, "lower_bound")
        if self.upper_bound is not None:
            _require_text(self.upper_bound, "upper_bound")

        if self.kind is ScopeKind.POINT:
            if self.point_version is None or has_bounds:
                raise ValueError("POINT requires point_version and no range bounds.")
            if assertion_fields != ("version_expression",):
                raise ValueError("POINT must identify only its version_expression assertion.")
            if self.lower_inclusive is not None or self.upper_inclusive is not None:
                raise ValueError("POINT must not contain range inclusivity values.")
            self._require_supported_provenance()
        elif self.kind is ScopeKind.RANGE:
            if self.point_version is not None or not has_bounds:
                raise ValueError("RANGE requires at least one bound and no point_version.")
            if "version_expression" in assertion_fields:
                raise ValueError("RANGE cannot reinterpret a version_expression as bounds.")
            if (self.lower_bound is not None) != ("lower_version" in assertion_fields):
                raise ValueError("RANGE lower bound must agree with assertion provenance.")
            if (self.upper_bound is not None) != ("upper_version" in assertion_fields):
                raise ValueError("RANGE upper bound must agree with assertion provenance.")
            self._validate_endpoint(self.lower_bound, self.lower_inclusive, "lower")
            self._validate_endpoint(self.upper_bound, self.upper_inclusive, "upper")
            self._require_supported_provenance()
        else:
            if self.point_version is not None or has_bounds:
                raise ValueError(
                    "UNSPECIFIED and UNSUPPORTED scopes cannot contain interpreted values."
                )
            if self.lower_inclusive is not None or self.upper_inclusive is not None:
                raise ValueError("Uninterpreted scopes cannot contain endpoint inclusivity.")
            if self.kind is ScopeKind.UNSPECIFIED and self.interpretation_rule_id is not None:
                raise ValueError(
                    "UNSPECIFIED scopes cannot claim an applied interpretation rule."
                )
            if self.kind is ScopeKind.UNSPECIFIED and self.assertion_fields:
                raise ValueError("UNSPECIFIED scope cannot have version assertion fields.")
            if self.kind is ScopeKind.UNSUPPORTED and not self.assertion_fields:
                raise ValueError("UNSUPPORTED scope must identify an unsupported assertion field.")

    def _require_supported_provenance(self) -> None:
        if self.version_scheme is None:
            raise ValueError("interpreted scopes require a version_scheme.")
        if self.interpretation_rule_id is None:
            raise ValueError("interpreted scopes require an interpretation_rule_id.")
        if not self.assertion_fields:
            raise ValueError("interpreted scopes must identify their assertion fields.")

    @staticmethod
    def _validate_endpoint(
        bound: str | None, inclusive: bool | None, name: str
    ) -> None:
        if bound is None:
            if inclusive is not None:
                raise ValueError("{} inclusivity requires a corresponding bound.".format(name))
        elif type(inclusive) is not bool:
            raise ValueError("{} bound requires boolean inclusivity.".format(name))


@dataclass(frozen=True)
class ClaimVersionScopeBuilder:
    policy: VersionInterpretationPolicy

    def __post_init__(self) -> None:
        if not isinstance(self.policy, VersionInterpretationPolicy):
            raise TypeError("policy must be a VersionInterpretationPolicy.")

    def build(self, data: ClaimVersionScopeInput) -> ClaimVersionScope:
        if not isinstance(data, ClaimVersionScopeInput):
            raise TypeError("data must be a ClaimVersionScopeInput.")
        if data.policy_version != self.policy.policy_version:
            raise ValueError("input policy_version must match the Builder policy version.")

        claim = data.selected_claim
        context = data.source_context
        draft = claim.claim
        assertion_fields = _assertion_fields(draft)
        common = dict(
            claim_id=claim.claim_id,
            source_code=context.source_code,
            source_record_id=claim.source_record_id,
            source_record_revision_id=claim.source_record_revision_id,
            extraction_id=claim.extraction_id,
            extractor_code=context.extractor_code,
            extractor_version=context.extractor_version,
            source_locator=draft.source_locator,
            policy_version=data.policy_version,
            assertion_fields=assertion_fields,
            cpe_2_3=draft.cpe_2_3,
        )

        if not assertion_fields:
            return ClaimVersionScope(
                **common,
                kind=ScopeKind.UNSPECIFIED,
                domain=_domain_hint(draft.version_scheme),
                version_scheme=draft.version_scheme,
                point_version=None,
                lower_bound=None,
                upper_bound=None,
                lower_inclusive=None,
                upper_inclusive=None,
                interpretation_rule_id=None,
                reason_code=(
                    "version_scheme_without_assertion"
                    if draft.version_scheme is not None
                    else "version_assertion_absent"
                ),
            )

        # Only parser-confirmed claims may be interpreted. A non-PARSED claim
        # keeps its raw version fields as provenance on an UNSUPPORTED scope;
        # this reason precedes rule availability because parser confirmation is
        # the more fundamental prerequisite. A claim with no assertion fields
        # stays UNSPECIFIED above: there is nothing to interpret, and the scope
        # contract forbids UNSUPPORTED without assertion fields.
        if draft.parser_status is not ClaimParserStatus.PARSED:
            return self._unsupported(
                {**common, "version_expression": draft.version_expression},
                draft.version_scheme,
                _domain_hint(draft.version_scheme),
                None,
                "claim_parser_status_not_parsed",
            )

        rule = self.policy.rule_for(context)
        if rule is None:
            return self._unsupported(
                common,
                draft.version_scheme,
                _domain_hint(draft.version_scheme),
                None,
                "version_interpretation_rule_missing",
            )

        if draft.version_scheme is not None and draft.version_scheme != rule.version_scheme:
            return self._unsupported(
                common,
                draft.version_scheme,
                _domain_hint(draft.version_scheme),
                rule.interpretation_rule_id,
                "version_scheme_rule_mismatch",
            )

        has_expression = draft.version_expression is not None
        has_lower = draft.lower_version is not None
        has_upper = draft.upper_version is not None
        has_fixed = bool(draft.fixed_versions)

        if rule.kind is ScopeKind.POINT:
            if has_expression and (has_lower or has_upper):
                return self._unsupported(
                    common,
                    draft.version_scheme or rule.version_scheme,
                    rule.domain,
                    rule.interpretation_rule_id,
                    "version_assertion_fields_incompatible",
                )
            if not has_expression or has_lower or has_upper or has_fixed:
                return self._unsupported(
                    common,
                    draft.version_scheme or rule.version_scheme,
                    rule.domain,
                    rule.interpretation_rule_id,
                    "point_assertion_incomplete_or_incompatible",
                )
            if not draft.version_expression or not draft.version_expression.strip():
                return self._unsupported(
                    common,
                    draft.version_scheme or rule.version_scheme,
                    rule.domain,
                    rule.interpretation_rule_id,
                    "point_assertion_invalid",
                )
            if rule.domain is VersionDomain.CPE_2_3:
                non_concrete_reason = _cpe_non_concrete_version_reason(
                    draft.version_expression
                )
                if non_concrete_reason is not None:
                    return self._unsupported(
                        {**common, "version_expression": draft.version_expression},
                        draft.version_scheme or rule.version_scheme,
                        rule.domain,
                        rule.interpretation_rule_id,
                        non_concrete_reason,
                    )
            return ClaimVersionScope(
                # CPE criteria are retained as provenance, not as the POINT assertion.
                **{**common, "assertion_fields": ("version_expression",)},
                kind=ScopeKind.POINT,
                domain=rule.domain,
                version_scheme=rule.version_scheme,
                point_version=draft.version_expression,
                lower_bound=None,
                upper_bound=None,
                lower_inclusive=None,
                upper_inclusive=None,
                interpretation_rule_id=rule.interpretation_rule_id,
                reason_code="version_point_interpreted_by_policy",
            )

        # Explicit bounds define a RANGE scope. A present version_expression is
        # retained as provenance only and is never compared as a version.
        if has_fixed and not (has_lower or has_upper):
            return self._unsupported(
                common,
                draft.version_scheme or rule.version_scheme,
                rule.domain,
                rule.interpretation_rule_id,
                "fixed_versions_semantics_unsupported",
            )
        if not (has_lower or has_upper):
            return self._unsupported(
                common,
                draft.version_scheme or rule.version_scheme,
                rule.domain,
                rule.interpretation_rule_id,
                "range_assertion_incomplete_or_incompatible",
            )
        if has_expression and not draft.version_expression.strip():
            return self._unsupported(
                common,
                draft.version_scheme or rule.version_scheme,
                rule.domain,
                rule.interpretation_rule_id,
                "range_assertion_incomplete_or_incompatible",
            )
        if (has_lower and type(draft.lower_inclusive) is not bool) or (
            not has_lower and draft.lower_inclusive is not None
        ) or (has_upper and type(draft.upper_inclusive) is not bool) or (
            not has_upper and draft.upper_inclusive is not None
        ):
            return self._unsupported(
                common,
                draft.version_scheme or rule.version_scheme,
                rule.domain,
                rule.interpretation_rule_id,
                "range_boundary_inclusivity_invalid",
            )
        if any(
            value is not None and (not value or not value.strip())
            for value in (draft.lower_version, draft.upper_version)
        ):
            return self._unsupported(
                common,
                draft.version_scheme or rule.version_scheme,
                rule.domain,
                rule.interpretation_rule_id,
                "range_boundary_invalid",
            )
        return ClaimVersionScope(
            **{
                **common,
                "assertion_fields": _range_assertion_fields(draft),
                "version_expression": draft.version_expression,
            },
            kind=ScopeKind.RANGE,
            domain=rule.domain,
            version_scheme=rule.version_scheme,
            point_version=None,
            lower_bound=draft.lower_version,
            upper_bound=draft.upper_version,
            lower_inclusive=draft.lower_inclusive,
            upper_inclusive=draft.upper_inclusive,
            interpretation_rule_id=rule.interpretation_rule_id,
            reason_code="version_range_interpreted_by_policy",
        )

    @staticmethod
    def _unsupported(
        common: dict[str, object],
        version_scheme: str | None,
        domain: VersionDomain,
        interpretation_rule_id: str | None,
        reason_code: str,
    ) -> ClaimVersionScope:
        return ClaimVersionScope(
            **common,
            kind=ScopeKind.UNSUPPORTED,
            domain=domain,
            version_scheme=version_scheme,
            point_version=None,
            lower_bound=None,
            upper_bound=None,
            lower_inclusive=None,
            upper_inclusive=None,
            interpretation_rule_id=interpretation_rule_id,
            reason_code=reason_code,
        )


def _assertion_fields(draft: AffectedProductClaimDraft) -> tuple[str, ...]:
    """List the fields present on the draft for uninterpreted scope construction.

    POINT scopes identify only their interpreted ``version_expression`` assertion and
    RANGE scopes identify only their explicit bound fields, so neither uses this tuple
    directly.
    """

    fields: list[str] = []
    if draft.cpe_2_3:
        fields.append("cpe_2_3")
    if draft.version_expression is not None:
        fields.append("version_expression")
    if draft.lower_version is not None:
        fields.append("lower_version")
    if draft.lower_inclusive is not None:
        fields.append("lower_inclusive")
    if draft.upper_version is not None:
        fields.append("upper_version")
    if draft.upper_inclusive is not None:
        fields.append("upper_inclusive")
    if draft.fixed_versions:
        fields.append("fixed_versions")
    return tuple(fields)


def _cpe_non_concrete_version_reason(value: str) -> str | None:
    """Classify a CPE 2.3 version token that cannot be a POINT assertion.

    Raw CPE spelling is preserved, so ``*`` (ANY) and ``-`` (NA) remain
    distinguishable from escaped literals such as ``\\*``. All of them are
    unsupported as version assertions until their semantics are defined. A
    partial wildcard (for example ``8.*``) is unsupported for the same reason.
    """

    if value == "*":
        return "cpe_version_any_unsupported"
    if value == "-":
        return "cpe_version_na_unsupported"

    index = 0
    while index < len(value):
        char = value[index]
        if char == "\\" and index + 1 < len(value):
            if value[index + 1] in "*?":
                return "cpe_version_escaped_wildcard_unsupported"
            index += 2
            continue
        if char in "*?":
            return "cpe_version_wildcard_unsupported"
        index += 1
    return None


def _range_assertion_fields(draft: AffectedProductClaimDraft) -> tuple[str, ...]:
    """List only the explicit bound fields that define a RANGE scope."""

    fields: list[str] = []
    if draft.lower_version is not None:
        fields.append("lower_version")
    if draft.lower_inclusive is not None:
        fields.append("lower_inclusive")
    if draft.upper_version is not None:
        fields.append("upper_version")
    if draft.upper_inclusive is not None:
        fields.append("upper_inclusive")
    return tuple(fields)


def _domain_hint(version_scheme: str | None) -> VersionDomain:
    if version_scheme == "cpe-2.3":
        return VersionDomain.CPE_2_3
    return VersionDomain.UNKNOWN


__all__ = [
    "ClaimVersionScope",
    "ClaimVersionScopeBuilder",
    "ClaimVersionScopeInput",
    "ScopeKind",
    "VersionDomain",
    "VersionInterpretationPolicy",
    "VersionInterpretationRule",
]
