from dataclasses import FrozenInstanceError, replace

import pytest

from security_agent.assessment.claim_source_context import ClaimSourceContext
from security_agent.assessment.claim_version_scope import (
    ClaimVersionScope,
    ClaimVersionScopeBuilder,
    ClaimVersionScopeInput,
    ScopeKind,
    VersionDomain,
    VersionInterpretationPolicy,
    VersionInterpretationRule,
)
from security_agent.assessment.selection import SelectedClaim
from security_agent.assessment.selection_coverage import ClaimSemanticRole
from security_agent.vulnerability.affected_product_drafts import (
    AffectedProductClaimDraft,
    ClaimParserStatus,
)
from security_agent.vulnerability.cisa_kev_affected_products import (
    CisaKevAffectedProductExtractor,
)
from security_agent.vulnerability.nginx_affected_products import (
    NginxAffectedProductExtractor,
)
from security_agent.vulnerability.nvd_cpe import NvdCpeExtractor


POLICY_VERSION = "assessment-policy-v1"
SOURCE_CODE = "test-source"
EXTRACTOR_CODE = "test-extractor"
EXTRACTOR_VERSION = "1.0"


def _draft(**overrides):
    fields = {
        "vendor": "Vendor",
        "product": "Product",
        "vulnerable": True,
        "cpe_2_3": None,
        "ecosystem": None,
        "package_identifier": None,
        "version_scheme": None,
        "version_expression": None,
        "lower_version": None,
        "lower_inclusive": None,
        "upper_version": None,
        "upper_inclusive": None,
        "fixed_versions": None,
        "parser_status": ClaimParserStatus.PARSED,
        "source_locator": "/product",
        "configuration_context": {"source": SOURCE_CODE},
    }
    fields.update(overrides)
    return AffectedProductClaimDraft(**fields)


def _selected(draft=None, *, source_code=SOURCE_CODE, extractor_code=EXTRACTOR_CODE,
              extractor_version=EXTRACTOR_VERSION, claim_id=11, record_id=22,
              revision_id=33, extraction_id=44):
    selected = SelectedClaim(
        claim_id, 1, record_id, revision_id, extraction_id, draft or _draft()
    )
    context = ClaimSourceContext(
        selected_claim=selected,
        source_code=source_code,
        revision_number=5,
        extractor_code=extractor_code,
        extractor_version=extractor_version,
        semantic_role=ClaimSemanticRole.PRODUCT_VERSION_APPLICABILITY_ASSERTION,
    )
    return selected, context


def _rule(*, kind=ScopeKind.POINT, domain=VersionDomain.PACKAGE,
          scheme="package-test-v1", source_code=SOURCE_CODE,
          extractor_code=EXTRACTOR_CODE, extractor_version=EXTRACTOR_VERSION):
    return VersionInterpretationRule(
        interpretation_rule_id="rule-test-v1",
        source_code=source_code,
        extractor_code=extractor_code,
        extractor_version=extractor_version,
        kind=kind,
        domain=domain,
        version_scheme=scheme,
    )


def _build(draft=None, *, rules=(), policy_version=POLICY_VERSION,
           source_code=SOURCE_CODE, extractor_code=EXTRACTOR_CODE,
           extractor_version=EXTRACTOR_VERSION):
    selected, context = _selected(
        draft,
        source_code=source_code,
        extractor_code=extractor_code,
        extractor_version=extractor_version,
    )
    policy = VersionInterpretationPolicy(policy_version, tuple(rules))
    builder = ClaimVersionScopeBuilder(policy)
    return builder.build(ClaimVersionScopeInput(selected, context, policy_version))


def _nvd_claim(criteria, **match_fields):
    extracted = NvdCpeExtractor().extract(
        {
            "configurations": [
                {
                    "operator": "OR",
                    "nodes": [
                        {
                            "operator": "OR",
                            "cpeMatch": [
                                {
                                    "vulnerable": True,
                                    "criteria": criteria,
                                    **match_fields,
                                    "matchCriteriaId": "01234567-89ab-cdef-0123-456789abcdef",
                                }
                            ],
                        }
                    ],
                }
            ]
        }
    )
    return extracted.claims[0]


def _nvd_rule(*, kind=ScopeKind.POINT):
    return _rule(
        kind=kind,
        domain=VersionDomain.CPE_2_3,
        scheme="cpe-2.3",
        source_code="nvd",
        extractor_code="nvd-cpe",
        extractor_version="1",
    )


def _build_nvd(claim, *, kind=ScopeKind.POINT):
    return _build(
        claim,
        rules=(_nvd_rule(kind=kind),),
        source_code="nvd",
        extractor_code="nvd-cpe",
        extractor_version="1",
    )


def _valid_scope(**overrides):
    fields = {
        "claim_id": 11,
        "kind": ScopeKind.POINT,
        "domain": VersionDomain.PACKAGE,
        "version_scheme": "package-test-v1",
        "point_version": "1.2",
        "lower_bound": None,
        "upper_bound": None,
        "lower_inclusive": None,
        "upper_inclusive": None,
        "source_code": SOURCE_CODE,
        "source_record_id": 22,
        "source_record_revision_id": 33,
        "extraction_id": 44,
        "extractor_code": EXTRACTOR_CODE,
        "extractor_version": EXTRACTOR_VERSION,
        "source_locator": "/product",
        "policy_version": POLICY_VERSION,
        "interpretation_rule_id": "rule-test-v1",
        "reason_code": "test_scope",
        "assertion_fields": ("version_expression",),
    }
    fields.update(overrides)
    return ClaimVersionScope(**fields)


def test_absent_version_assertion_is_unspecified():
    result = _build(_draft())

    assert result.kind is ScopeKind.UNSPECIFIED
    assert result.domain is VersionDomain.UNKNOWN
    assert result.reason_code == "version_assertion_absent"
    assert result.assertion_fields == ()


def test_version_scheme_alone_is_unspecified():
    result = _build(_draft(version_scheme="package-test-v1"))

    assert result.kind is ScopeKind.UNSPECIFIED
    assert result.version_scheme == "package-test-v1"
    assert result.reason_code == "version_scheme_without_assertion"


def test_expression_without_exact_policy_is_unsupported_not_guessed():
    result = _build(_draft(version_expression="1.2"))

    assert result.kind is ScopeKind.UNSUPPORTED
    assert result.point_version is None
    assert result.lower_bound is None
    assert result.reason_code == "version_interpretation_rule_missing"
    assert result.assertion_fields == ("version_expression",)


def test_exact_policy_can_interpret_explicit_point_expression():
    result = _build(
        _draft(version_scheme="package-test-v1", version_expression="1.2"),
        rules=(_rule(),),
    )

    assert result.kind is ScopeKind.POINT
    assert result.domain is VersionDomain.PACKAGE
    assert result.version_scheme == "package-test-v1"
    assert result.point_version == "1.2"
    assert result.interpretation_rule_id == "rule-test-v1"
    assert result.cpe_2_3 is None


def test_exact_policy_can_interpret_explicit_range_bounds():
    result = _build(
        _draft(
            version_scheme="package-test-v1",
            lower_version="1.0",
            lower_inclusive=True,
            upper_version="2.0",
            upper_inclusive=False,
        ),
        rules=(_rule(kind=ScopeKind.RANGE),),
    )

    assert result.kind is ScopeKind.RANGE
    assert result.lower_bound == "1.0"
    assert result.lower_inclusive is True
    assert result.upper_bound == "2.0"
    assert result.upper_inclusive is False


@pytest.mark.parametrize(
    ("source_code", "extractor_code", "extractor_version"),
    [
        ("other-source", EXTRACTOR_CODE, EXTRACTOR_VERSION),
        (SOURCE_CODE, "other-extractor", EXTRACTOR_VERSION),
        (SOURCE_CODE, EXTRACTOR_CODE, "2.0"),
    ],
)
def test_rule_is_not_used_for_a_different_exact_source_extractor_pair(
    source_code, extractor_code, extractor_version
):
    foreign_rule = _rule()
    result = _build(
        _draft(version_expression="raw value"),
        rules=(foreign_rule,),
        source_code=source_code,
        extractor_code=extractor_code,
        extractor_version=extractor_version,
    )

    assert result.kind is ScopeKind.UNSUPPORTED
    assert result.interpretation_rule_id is None
    assert result.reason_code == "version_interpretation_rule_missing"


def test_policy_version_mismatch_is_a_contract_error():
    selected, context = _selected(_draft(version_expression="1.2"))
    builder = ClaimVersionScopeBuilder(VersionInterpretationPolicy("policy-v2"))

    with pytest.raises(ValueError, match="must match the Builder policy version"):
        builder.build(ClaimVersionScopeInput(selected, context, POLICY_VERSION))


def test_rule_scheme_mismatch_is_unsupported_and_keeps_attempted_rule_provenance():
    result = _build(
        _draft(version_scheme="other-scheme", version_expression="1.2"),
        rules=(_rule(),),
    )

    assert result.kind is ScopeKind.UNSUPPORTED
    assert result.version_scheme == "other-scheme"
    assert result.interpretation_rule_id == "rule-test-v1"
    assert result.reason_code == "version_scheme_rule_mismatch"


def test_range_with_fixed_versions_uses_only_independently_confirmed_bounds():
    result = _build(
        _draft(
            version_scheme="package-test-v1",
            lower_version="1.0",
            lower_inclusive=True,
            upper_version="3.0",
            upper_inclusive=True,
            fixed_versions=("2.0", "2.1"),
        ),
        rules=(_rule(kind=ScopeKind.RANGE),),
    )

    assert result.kind is ScopeKind.RANGE
    assert (result.lower_bound, result.upper_bound) == ("1.0", "3.0")
    assert result.assertion_fields == (
        "lower_version", "lower_inclusive", "upper_version", "upper_inclusive",
    )


def test_explicit_range_bounds_override_a_present_expression():
    result = _build(
        _draft(
            version_scheme="package-test-v1",
            version_expression="1.5",
            lower_version="1.0",
            lower_inclusive=False,
            upper_version="2.0",
            upper_inclusive=True,
        ),
        rules=(_rule(kind=ScopeKind.RANGE),),
    )

    assert result.kind is ScopeKind.RANGE
    assert result.point_version is None
    assert result.assertion_fields == (
        "lower_version", "lower_inclusive", "upper_version", "upper_inclusive",
    )
    assert result.version_expression == "1.5"
    assert (result.lower_inclusive, result.upper_inclusive) == (False, True)


def test_range_rule_with_expression_but_no_bounds_is_unsupported():
    result = _build(
        _draft(version_scheme="package-test-v1", version_expression="1.2"),
        rules=(_rule(kind=ScopeKind.RANGE),),
    )

    assert result.kind is ScopeKind.UNSUPPORTED
    assert result.reason_code == "range_assertion_incomplete_or_incompatible"
    assert result.point_version is None
    assert result.lower_bound is None
    assert result.upper_bound is None
    assert result.version_expression is None


@pytest.mark.parametrize(
    ("bounds", "reason_code"),
    [
        (
            {"lower_version": "1.0", "lower_inclusive": None},
            "range_boundary_inclusivity_invalid",
        ),
        (
            {"upper_version": "2.0", "upper_inclusive": None},
            "range_boundary_inclusivity_invalid",
        ),
        (
            {"lower_version": " ", "lower_inclusive": True},
            "range_boundary_invalid",
        ),
    ],
)
def test_expression_does_not_rescue_malformed_range_bounds(bounds, reason_code):
    result = _build(
        _draft(
            version_scheme="package-test-v1",
            version_expression="1.2",
            **bounds,
        ),
        rules=(_rule(kind=ScopeKind.RANGE),),
    )

    assert result.kind is ScopeKind.UNSUPPORTED
    assert result.reason_code == reason_code
    assert result.point_version is None
    assert result.lower_bound is None
    assert result.upper_bound is None


def test_fixed_versions_alone_are_unsupported_and_never_become_a_point_or_range():
    result = _build(
        _draft(version_scheme="package-test-v1", fixed_versions=("2.0",)),
        rules=(_rule(kind=ScopeKind.RANGE),),
    )

    assert result.kind is ScopeKind.UNSUPPORTED
    assert result.point_version is None
    assert result.lower_bound is None
    assert result.upper_bound is None
    assert result.reason_code == "fixed_versions_semantics_unsupported"


def test_point_rule_rejects_bounds_or_fixed_versions_as_incompatible_fields():
    result = _build(
        _draft(
            version_scheme="package-test-v1",
            version_expression="1.2",
            lower_version="1.0",
            lower_inclusive=True,
        ),
        rules=(_rule(),),
    )

    assert result.kind is ScopeKind.UNSUPPORTED
    assert result.reason_code == "version_assertion_fields_incompatible"
    assert result.point_version is None
    assert result.lower_bound is None


def test_nvd_cpe_claim_is_unsupported_without_an_explicit_adapter_rule():
    extracted = NvdCpeExtractor().extract(
        {
            "configurations": [
                {
                    "operator": "OR",
                    "nodes": [
                        {
                            "operator": "OR",
                            "cpeMatch": [
                                {
                                    "vulnerable": True,
                                    "criteria": "cpe:2.3:a:vendor:product:1.2:*:*:*:*:*:*:*",
                                    "matchCriteriaId": "01234567-89ab-cdef-0123-456789abcdef",
                                }
                            ],
                        }
                    ],
                }
            ]
        }
    )
    result = _build(
        extracted.claims[0],
        source_code="nvd",
        extractor_code="nvd-cpe",
        extractor_version="1",
    )

    assert result.kind is ScopeKind.UNSUPPORTED
    assert result.domain is VersionDomain.CPE_2_3
    assert result.point_version is None
    assert result.reason_code == "version_interpretation_rule_missing"


def test_nvd_malformed_raw_cpe_is_unsupported_not_unspecified():
    raw_cpe = "not-a-valid-cpe"
    extracted = NvdCpeExtractor().extract(
        {
            "configurations": [
                {
                    "operator": "OR",
                    "nodes": [
                        {
                            "operator": "OR",
                            "cpeMatch": [
                                {
                                    "vulnerable": True,
                                    "criteria": raw_cpe,
                                    "matchCriteriaId": "01234567-89ab-cdef-0123-456789abcdef",
                                }
                            ],
                        }
                    ],
                }
            ]
        }
    )
    claim = extracted.claims[0]

    assert claim.cpe_2_3 == raw_cpe
    assert claim.version_expression is None
    assert claim.version_scheme is None
    assert claim.parser_status is ClaimParserStatus.UNSUPPORTED

    result = _build(
        claim,
        source_code="nvd",
        extractor_code="nvd-cpe",
        extractor_version="1",
    )

    assert result.kind is ScopeKind.UNSUPPORTED
    assert result.assertion_fields == ("cpe_2_3",)
    assert result.cpe_2_3 == raw_cpe
    # The parser gate precedes rule availability: an unparsed claim is never
    # interpreted, with or without a matching rule.
    assert result.reason_code == "claim_parser_status_not_parsed"


def test_nvd_point_scope_retains_cpe_provenance_outside_assertion_fields():
    raw_cpe = "cpe:2.3:a:vendor:product:1.2:*:*:*:*:*:*:*"
    extracted = NvdCpeExtractor().extract(
        {
            "configurations": [
                {
                    "operator": "OR",
                    "nodes": [
                        {
                            "operator": "OR",
                            "cpeMatch": [
                                {
                                    "vulnerable": True,
                                    "criteria": raw_cpe,
                                    "matchCriteriaId": "01234567-89ab-cdef-0123-456789abcdef",
                                }
                            ],
                        }
                    ],
                }
            ]
        }
    )
    result = _build(
        extracted.claims[0],
        rules=(
            _rule(
                domain=VersionDomain.CPE_2_3,
                scheme="cpe-2.3",
                source_code="nvd",
                extractor_code="nvd-cpe",
                extractor_version="1",
            ),
        ),
        source_code="nvd",
        extractor_code="nvd-cpe",
        extractor_version="1",
    )

    assert result.kind is ScopeKind.POINT
    assert result.point_version == "1.2"
    assert result.assertion_fields == ("version_expression",)
    assert result.cpe_2_3 == raw_cpe


def test_nvd_expression_with_explicit_bounds_produces_a_range_scope():
    raw_cpe = "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*"
    extracted = NvdCpeExtractor().extract(
        {
            "configurations": [
                {
                    "operator": "OR",
                    "nodes": [
                        {
                            "operator": "OR",
                            "cpeMatch": [
                                {
                                    "vulnerable": True,
                                    "criteria": raw_cpe,
                                    "versionStartIncluding": "1.0",
                                    "versionEndExcluding": "2.0",
                                    "matchCriteriaId": "01234567-89ab-cdef-0123-456789abcdef",
                                }
                            ],
                        }
                    ],
                }
            ]
        }
    )
    result = _build(
        extracted.claims[0],
        rules=(
            _rule(
                kind=ScopeKind.RANGE,
                domain=VersionDomain.CPE_2_3,
                scheme="cpe-2.3",
                source_code="nvd",
                extractor_code="nvd-cpe",
                extractor_version="1",
            ),
        ),
        source_code="nvd",
        extractor_code="nvd-cpe",
        extractor_version="1",
    )

    assert result.kind is ScopeKind.RANGE
    assert result.point_version is None
    assert result.assertion_fields == (
        "lower_version", "lower_inclusive", "upper_version", "upper_inclusive",
    )
    assert (result.lower_bound, result.lower_inclusive) == ("1.0", True)
    assert (result.upper_bound, result.upper_inclusive) == ("2.0", False)
    assert result.version_expression == "*"
    assert result.cpe_2_3 == raw_cpe
    assert result.reason_code == "version_range_interpreted_by_policy"


def test_nvd_expression_with_bounds_under_a_point_rule_stays_unsupported():
    raw_cpe = "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*"
    extracted = NvdCpeExtractor().extract(
        {
            "configurations": [
                {
                    "operator": "OR",
                    "nodes": [
                        {
                            "operator": "OR",
                            "cpeMatch": [
                                {
                                    "vulnerable": True,
                                    "criteria": raw_cpe,
                                    "versionStartIncluding": "1.0",
                                    "matchCriteriaId": "01234567-89ab-cdef-0123-456789abcdef",
                                }
                            ],
                        }
                    ],
                }
            ]
        }
    )
    result = _build(
        extracted.claims[0],
        rules=(
            _rule(
                domain=VersionDomain.CPE_2_3,
                scheme="cpe-2.3",
                source_code="nvd",
                extractor_code="nvd-cpe",
                extractor_version="1",
            ),
        ),
        source_code="nvd",
        extractor_code="nvd-cpe",
        extractor_version="1",
    )

    assert result.kind is ScopeKind.UNSUPPORTED
    assert result.reason_code == "version_assertion_fields_incompatible"
    assert result.point_version is None
    assert result.lower_bound is None


@pytest.mark.parametrize(
    ("version_token", "reason_code"),
    [
        ("*", "cpe_version_any_unsupported"),
        ("-", "cpe_version_na_unsupported"),
        ("\\*", "cpe_version_escaped_wildcard_unsupported"),
        ("\\?", "cpe_version_escaped_wildcard_unsupported"),
        ("8.*", "cpe_version_wildcard_unsupported"),
    ],
)
def test_nvd_non_concrete_point_token_is_unsupported(version_token, reason_code):
    raw_cpe = "cpe:2.3:a:vendor:product:{}:*:*:*:*:*:*:*".format(version_token)
    claim = _nvd_claim(raw_cpe)

    assert claim.version_expression == version_token

    result = _build_nvd(claim)

    assert result.kind is ScopeKind.UNSUPPORTED
    assert result.reason_code == reason_code
    assert result.point_version is None
    assert result.lower_bound is None
    assert result.upper_bound is None
    assert result.version_expression == version_token
    assert result.cpe_2_3 == raw_cpe


@pytest.mark.parametrize("version_token", ["*", "-", "\\*", "8.*"])
def test_nvd_non_concrete_token_with_valid_bounds_produces_a_range(version_token):
    raw_cpe = "cpe:2.3:a:vendor:product:{}:*:*:*:*:*:*:*".format(version_token)
    claim = _nvd_claim(
        raw_cpe,
        versionStartIncluding="1.0",
        versionEndExcluding="2.0",
    )

    result = _build_nvd(claim, kind=ScopeKind.RANGE)

    assert result.kind is ScopeKind.RANGE
    assert result.point_version is None
    assert result.assertion_fields == (
        "lower_version", "lower_inclusive", "upper_version", "upper_inclusive",
    )
    assert (result.lower_bound, result.lower_inclusive) == ("1.0", True)
    assert (result.upper_bound, result.upper_inclusive) == ("2.0", False)
    assert result.version_expression == version_token
    assert result.cpe_2_3 == raw_cpe
    assert result.reason_code == "version_range_interpreted_by_policy"


def test_nvd_non_concrete_token_with_invalid_bounds_stays_unsupported():
    raw_cpe = "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*"
    result = _build(
        _draft(
            cpe_2_3=raw_cpe,
            version_scheme="cpe-2.3",
            version_expression="*",
            lower_version="1.0",
            lower_inclusive=None,
        ),
        rules=(_nvd_rule(kind=ScopeKind.RANGE),),
        source_code="nvd",
        extractor_code="nvd-cpe",
        extractor_version="1",
    )

    assert result.kind is ScopeKind.UNSUPPORTED
    assert result.reason_code == "range_boundary_inclusivity_invalid"
    assert result.point_version is None
    assert result.lower_bound is None
    assert result.upper_bound is None
    assert result.cpe_2_3 == raw_cpe


def test_nvd_non_concrete_token_never_asserts_a_concrete_scope():
    for version_token in ("*", "-", "\\*", "8.*"):
        raw_cpe = "cpe:2.3:a:vendor:product:{}:*:*:*:*:*:*:*".format(version_token)
        result = _build_nvd(_nvd_claim(raw_cpe))

        assert result.kind is ScopeKind.UNSUPPORTED
        assert result.point_version is None
        assert result.lower_bound is None
        assert result.upper_bound is None


def test_nvd_point_rule_without_version_expression_remains_unsupported():
    raw_cpe = "not-a-valid-cpe"
    extracted = NvdCpeExtractor().extract(
        {
            "configurations": [
                {
                    "operator": "OR",
                    "nodes": [
                        {
                            "operator": "OR",
                            "cpeMatch": [
                                {
                                    "vulnerable": True,
                                    "criteria": raw_cpe,
                                    "matchCriteriaId": "01234567-89ab-cdef-0123-456789abcdef",
                                }
                            ],
                        }
                    ],
                }
            ]
        }
    )
    result = _build(
        extracted.claims[0],
        rules=(
            _rule(
                domain=VersionDomain.CPE_2_3,
                scheme="cpe-2.3",
                source_code="nvd",
                extractor_code="nvd-cpe",
                extractor_version="1",
            ),
        ),
        source_code="nvd",
        extractor_code="nvd-cpe",
        extractor_version="1",
    )

    assert result.kind is ScopeKind.UNSUPPORTED
    # Malformed criteria leave the claim parser-UNSUPPORTED, so the parser gate
    # answers before the POINT rule is considered.
    assert result.reason_code == "claim_parser_status_not_parsed"
    assert result.point_version is None
    assert result.cpe_2_3 == raw_cpe


def test_point_scope_rejects_cpe_provenance_as_its_version_assertion():
    with pytest.raises(ValueError, match="only its version_expression assertion"):
        _valid_scope(
            cpe_2_3="cpe:2.3:a:vendor:product:1.2:*:*:*:*:*:*:*",
            assertion_fields=(),
        )


def test_scope_rejects_empty_cpe_provenance():
    with pytest.raises(ValueError, match="cpe_2_3 must be non-empty text"):
        _valid_scope(cpe_2_3="")


def test_scope_rejects_empty_version_expression_provenance():
    with pytest.raises(ValueError, match="version_expression must be non-empty text"):
        _valid_scope(version_expression="")


def test_range_scope_rejects_expression_as_a_bound_assertion():
    with pytest.raises(ValueError, match="RANGE cannot reinterpret"):
        _valid_scope(
            kind=ScopeKind.RANGE,
            point_version=None,
            lower_bound="1.0",
            lower_inclusive=True,
            assertion_fields=("lower_version", "version_expression"),
            version_expression="1.2",
        )


def test_nginx_raw_assertion_is_unsupported_without_interpretation():
    extracted = NginxAffectedProductExtractor().extract(
        {"attributes": {"vulnerable": "1.20.0-1.21.4"}}
    )
    result = _build(
        extracted.claims[0],
        source_code="nginx_security",
        extractor_code="nginx-affected-products",
        extractor_version="1",
    )

    assert result.kind is ScopeKind.UNSUPPORTED
    assert result.domain is VersionDomain.UNKNOWN
    assert result.assertion_fields == ("version_expression",)


def test_parser_gate_precedes_rule_availability():
    result = _build(
        _draft(
            parser_status=ClaimParserStatus.INCOMPLETE,
            version_scheme="package-test-v1",
            version_expression="1.2",
        ),
        rules=(_rule(),),
    )

    assert result.kind is ScopeKind.UNSUPPORTED
    assert result.reason_code == "claim_parser_status_not_parsed"
    assert result.interpretation_rule_id is None
    assert result.point_version is None
    assert result.version_expression == "1.2"
    assert result.assertion_fields == ("version_expression",)


def test_parsed_and_unparsed_claims_differ_only_by_the_parser_gate():
    parsed = _build(
        _draft(version_scheme="package-test-v1", version_expression="1.20.0-1.21.4"),
        rules=(_rule(),),
    )
    unparsed = _build(
        _draft(
            version_scheme="package-test-v1",
            version_expression="1.20.0-1.21.4",
            parser_status=ClaimParserStatus.UNSUPPORTED,
        ),
        rules=(_rule(),),
    )

    assert parsed.kind is ScopeKind.POINT
    assert parsed.point_version == "1.20.0-1.21.4"
    assert unparsed.kind is ScopeKind.UNSUPPORTED
    assert unparsed.reason_code == "claim_parser_status_not_parsed"
    assert unparsed.point_version is None
    assert unparsed.version_expression == "1.20.0-1.21.4"


def test_nginx_like_unparsed_expression_is_unsupported_even_with_a_point_rule():
    extracted = NginxAffectedProductExtractor().extract(
        {"attributes": {"vulnerable": "1.20.0-1.21.4"}}
    )
    claim = extracted.claims[0]

    assert claim.parser_status is ClaimParserStatus.UNSUPPORTED
    assert claim.version_expression == "1.20.0-1.21.4"

    result = _build(
        claim,
        rules=(
            _rule(
                source_code="nginx_security",
                extractor_code="nginx-affected-products",
                extractor_version="1",
            ),
        ),
        source_code="nginx_security",
        extractor_code="nginx-affected-products",
        extractor_version="1",
    )

    assert result.kind is ScopeKind.UNSUPPORTED
    assert result.reason_code == "claim_parser_status_not_parsed"
    assert result.interpretation_rule_id is None
    assert result.point_version is None
    assert result.version_expression == "1.20.0-1.21.4"
    assert result.assertion_fields == ("version_expression",)


def test_incomplete_claim_with_bounds_is_unsupported_and_keeps_field_provenance():
    result = _build(
        _draft(
            parser_status=ClaimParserStatus.INCOMPLETE,
            version_scheme="package-test-v1",
            lower_version="1.0",
            lower_inclusive=True,
            upper_version="2.0",
            upper_inclusive=False,
        ),
        rules=(_rule(kind=ScopeKind.RANGE),),
    )

    assert result.kind is ScopeKind.UNSUPPORTED
    assert result.reason_code == "claim_parser_status_not_parsed"
    assert result.interpretation_rule_id is None
    assert result.point_version is None
    assert result.lower_bound is None
    assert result.upper_bound is None
    assert result.assertion_fields == (
        "lower_version", "lower_inclusive", "upper_version", "upper_inclusive",
    )


def test_non_parsed_claim_without_assertion_fields_stays_unspecified():
    # The UNSPECIFIED branch precedes the parser gate: there is no assertion to
    # interpret, and the scope contract forbids UNSUPPORTED without fields.
    result = _build(_draft(parser_status=ClaimParserStatus.INCOMPLETE))

    assert result.kind is ScopeKind.UNSPECIFIED
    assert result.reason_code == "version_assertion_absent"
    assert result.assertion_fields == ()


def test_parsed_claim_without_expression_under_point_rule_is_unsupported():
    result = _build(
        _draft(
            version_scheme="package-test-v1",
            cpe_2_3="cpe:2.3:a:vendor:product:1.2:*:*:*:*:*:*:*",
        ),
        rules=(_rule(),),
    )

    assert result.kind is ScopeKind.UNSUPPORTED
    assert result.reason_code == "point_assertion_incomplete_or_incompatible"
    assert result.point_version is None


def test_cisa_claim_with_vendor_and_product_has_unspecified_scope():
    extracted = CisaKevAffectedProductExtractor().extract(
        {
            "cveID": "CVE-2026-12345",
            "vendorProject": "Example Vendor",
            "product": "Example Product",
            "requiredAction": "Upgrade to 9.9.",
            "shortDescription": "Products before 10.0 may be affected.",
            "notes": "fixed in 11.0",
        }
    )
    result = _build(
        extracted.claims[0],
        source_code="cisa_kev",
        extractor_code="cisa-kev",
        extractor_version="1",
    )

    assert result.kind is ScopeKind.UNSPECIFIED
    assert result.assertion_fields == ()
    assert result.reason_code == "version_assertion_absent"


def test_scope_preserves_claim_and_source_revision_provenance():
    selected, context = _selected(
        _draft(version_scheme="package-test-v1", version_expression="1.2"),
        source_code="source-a",
        extractor_code="extractor-a",
        extractor_version="4.2",
        claim_id=91,
        record_id=92,
        revision_id=93,
        extraction_id=94,
    )
    result = ClaimVersionScopeBuilder(
        VersionInterpretationPolicy(
            POLICY_VERSION,
            (_rule(source_code="source-a", extractor_code="extractor-a", extractor_version="4.2"),),
        )
    ).build(ClaimVersionScopeInput(selected, context, POLICY_VERSION))

    assert result.claim_id == 91
    assert result.source_code == "source-a"
    assert result.source_record_id == 92
    assert result.source_record_revision_id == 93
    assert result.extraction_id == 94
    assert result.extractor_code == "extractor-a"
    assert result.extractor_version == "4.2"
    assert result.source_locator == "/product"
    assert result.policy_version == POLICY_VERSION
    assert result.interpretation_rule_id == "rule-test-v1"


def test_policy_version_change_is_preserved_in_scope_result():
    draft = _draft(version_scheme="package-test-v1", version_expression="1.2")
    first = _build(draft, rules=(_rule(),), policy_version="assessment-policy-v1")
    second = _build(draft, rules=(_rule(),), policy_version="assessment-policy-v2")

    assert first.policy_version == "assessment-policy-v1"
    assert second.policy_version == "assessment-policy-v2"
    assert first != second


def test_input_rejects_context_for_another_revision_or_claim():
    selected, _ = _selected(_draft(version_expression="1.2"))
    _, other_context = _selected(
        _draft(version_expression="1.2"), revision_id=99, claim_id=99
    )

    with pytest.raises(ValueError, match="exact selected Claim"):
        ClaimVersionScopeInput(selected, other_context, POLICY_VERSION)


def test_policy_rejects_duplicate_exact_source_extractor_keys():
    with pytest.raises(ValueError, match="duplicate source/extractor keys"):
        VersionInterpretationPolicy(POLICY_VERSION, (_rule(), _rule()))


def test_interpretation_rule_rejects_plain_string_scope_kind():
    with pytest.raises(TypeError, match="kind must be a ScopeKind"):
        _rule(kind="POINT")


def test_policy_and_scope_collections_are_immutable_and_deterministic():
    rules = [_rule(source_code="z-source"), _rule(source_code="a-source")]
    policy = VersionInterpretationPolicy(POLICY_VERSION, rules)

    rules.clear()
    assert tuple(rule.source_code for rule in policy.rules) == ("a-source", "z-source")
    with pytest.raises(FrozenInstanceError):
        policy.policy_version = "other"  # type: ignore[misc]
    scope = _valid_scope()
    with pytest.raises(FrozenInstanceError):
        scope.point_version = "2.0"  # type: ignore[misc]


@pytest.mark.parametrize(
    "changes",
    [
        {"point_version": None},
        {"lower_bound": "1.0"},
        {"lower_inclusive": True},
    ],
)
def test_point_scope_rejects_missing_value_or_range_data(changes):
    with pytest.raises(ValueError):
        _valid_scope(**changes)


@pytest.mark.parametrize(
    "changes",
    [
        {"kind": ScopeKind.RANGE, "point_version": None},
        {
            "kind": ScopeKind.RANGE,
            "point_version": None,
            "lower_bound": "1.0",
            "lower_inclusive": None,
        },
        {
            "kind": ScopeKind.RANGE,
            "point_version": None,
            "lower_inclusive": True,
        },
    ],
)
def test_range_scope_rejects_missing_bounds_or_invalid_inclusivity(changes):
    with pytest.raises(ValueError):
        _valid_scope(**changes)


def test_unspecified_and_unsupported_scope_invariants():
    with pytest.raises(ValueError, match="UNSPECIFIED and UNSUPPORTED"):
        _valid_scope(
            kind=ScopeKind.UNSPECIFIED,
            point_version="1.2",
            interpretation_rule_id=None,
            assertion_fields=(),
        )

    with pytest.raises(ValueError, match="UNSUPPORTED scope must identify"):
        _valid_scope(
            kind=ScopeKind.UNSUPPORTED,
            point_version=None,
            interpretation_rule_id=None,
            assertion_fields=(),
        )


def test_unspecified_scope_rejects_version_bounds():
    with pytest.raises(ValueError, match="UNSPECIFIED and UNSUPPORTED"):
        _valid_scope(
            kind=ScopeKind.UNSPECIFIED,
            point_version=None,
            lower_bound="1.0",
            interpretation_rule_id=None,
            assertion_fields=(),
        )


def test_scope_rejects_conflicting_cpe_domain_and_scheme():
    with pytest.raises(ValueError, match="CPE_2_3 domain requires"):
        _valid_scope(domain=VersionDomain.CPE_2_3)


def test_unsupported_scope_has_no_fabricated_point_or_range():
    result = _build(_draft(version_expression="raw expression"))

    assert result.kind is ScopeKind.UNSUPPORTED
    assert result.point_version is None
    assert result.lower_bound is None
    assert result.upper_bound is None


def test_policy_tuple_order_does_not_change_selected_rule_or_scope():
    draft = _draft(version_scheme="package-test-v1", version_expression="1.2")
    selected, context = _selected(draft)
    matching = _rule()
    unrelated = _rule(source_code="other-source")
    first = ClaimVersionScopeBuilder(
        VersionInterpretationPolicy(POLICY_VERSION, (matching, unrelated))
    ).build(ClaimVersionScopeInput(selected, context, POLICY_VERSION))
    second = ClaimVersionScopeBuilder(
        VersionInterpretationPolicy(POLICY_VERSION, (unrelated, matching))
    ).build(ClaimVersionScopeInput(selected, context, POLICY_VERSION))

    assert first == second

