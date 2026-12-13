"""Unit tests for the Ubuntu OVAL affected-products extractor."""

import copy

import pytest

from security_agent.assessment.claim_selection import SelectedClaim
from security_agent.assessment.claim_source_context import ClaimSourceContext
from security_agent.assessment.claim_version_scope import (
    ClaimVersionScopeBuilder,
    ClaimVersionScopeInput,
    ScopeKind,
    VersionDomain,
    VersionInterpretationPolicy,
    VersionInterpretationRule,
)
from security_agent.assessment.selection_coverage import ClaimSemanticRole
from security_agent.vulnerability.affected_product_drafts import (
    AffectedProductClaimDraft,
    ClaimParserStatus,
)
from security_agent.vulnerability.ubuntu_oval_affected_products import (
    UBUNTU_OVAL_ECOSYSTEM,
    UbuntuOvalAffectedProductExtractionError,
    UbuntuOvalAffectedProductExtractionResult,
    UbuntuOvalAffectedProductExtractor,
    UbuntuOvalExtractionDiagnostic,
)


EXTRACTOR_CODE = "ubuntu-oval-affected-products"
EXTRACTOR_VERSION = "1"
DEFINITION_ID = "oval:com.ubuntu.resolute:def:2025000100000000"
PLATFORM = "Ubuntu 26.04 LTS (resolute)"
SOURCE_PACKAGE_COMMENT = (
    "curl source package in resolute, might be affected and may need fixing."
)
_MISSING = object()


def _reference(source, ref_id, url=None):
    return {
        "source": source,
        "ref_id": ref_id,
        "ref_url": url if url is not None else "https://example.invalid/" + ref_id,
    }


def _default_references():
    return [
        _reference(
            "CVE",
            "CVE-2025-1234",
            "https://www.cve.org/CVERecord?id=CVE-2025-1234",
        ),
        _reference("USN", "USN-1234-1"),
        _reference("USN", "USN-1234-2"),
    ]


def _package(
    name="curl",
    fixed_version="1:2.39-0ubuntu8.2",
    operation="less than",
    comment=SOURCE_PACKAGE_COMMENT,
    **extra
):
    package = {
        "name": name,
        "fixed_version": fixed_version,
        "operation": operation,
        "comment": comment,
    }
    package.update(extra)
    return package


def _payload(packages=None, *, references=None, **overrides):
    payload = {
        "definition_id": DEFINITION_ID,
        "version": "1780000000",
        "title": "CVE-2025-1234 on Ubuntu 26.04 LTS (resolute) - medium",
        "platform": PLATFORM,
        "references": (
            _default_references() if references is None else references
        ),
        "description": "It is recommended that users update curl packages.",
        "advisory": {
            "from": "security@ubuntu.com",
            "severity": "medium",
            "rights": "Copyright Ubuntu",
            "public_date": "2025-06-15T10:30:00Z",
            "bug": ["https://launchpad.net/bugs/1"],
            "cve": {"href": "https://ubuntu.com/security/CVE-2025-1234"},
        },
        "packages": [_package()] if packages is None else packages,
    }
    payload.update(overrides)
    return payload


def _extract(payload):
    return UbuntuOvalAffectedProductExtractor().extract(payload)


# -- fixed criteria ------------------------------------------------------------


def test_fixed_package_produces_exclusive_upper_bound_draft():
    result = _extract(_payload())

    assert isinstance(result, UbuntuOvalAffectedProductExtractionResult)
    assert len(result.claims) == 1
    claim = result.claims[0]
    assert isinstance(claim, AffectedProductClaimDraft)
    assert claim.vendor == "Canonical"
    assert claim.product == "curl"
    assert claim.vulnerable is True
    assert claim.cpe_2_3 is None
    assert claim.ecosystem == UBUNTU_OVAL_ECOSYSTEM == "ubuntu:26.04"
    assert claim.package_identifier is None
    assert claim.version_scheme == "dpkg"
    assert claim.version_expression is None
    assert claim.lower_version is None
    assert claim.lower_inclusive is None
    # The resolved dpkginfo_state/evr value becomes an exclusive upper bound.
    assert claim.upper_version == "1:2.39-0ubuntu8.2"
    assert claim.upper_inclusive is False
    assert claim.fixed_versions is None
    assert claim.parser_status is ClaimParserStatus.PARSED
    assert claim.source_locator == "/packages/0"
    assert result.diagnostics == ()


def test_epoch_values_are_preserved_verbatim():
    evrs = [
        "1:2.39-0ubuntu8.2",
        "2:1.0-0ubuntu1~exp1",
        "1:1.2.3-0ubuntu1",
        "0:4.4-2ubuntu1",
        "10:9.8.1-1",
    ]
    payload = _payload(
        packages=[
            _package(name="pkg{}".format(index), fixed_version=evr)
            for index, evr in enumerate(evrs)
        ]
    )
    result = _extract(payload)

    assert [claim.upper_version for claim in result.claims] == evrs
    assert all(claim.upper_inclusive is False for claim in result.claims)


def test_version_without_epoch_is_preserved_verbatim():
    result = _extract(
        _payload(packages=[_package(fixed_version="2.39-0ubuntu8.2")])
    )
    assert result.claims[0].upper_version == "2.39-0ubuntu8.2"


def test_fixed_package_with_absent_operation_key_still_binds_upper_bound():
    # The collector pairs a resolved EVR with operation "less than"; a missing
    # operation key carries the same meaning as null and stays acceptable.
    package = _package()
    del package["operation"]
    result = _extract(_payload(packages=[package]))
    assert result.claims[0].upper_version == "1:2.39-0ubuntu8.2"
    assert result.claims[0].upper_inclusive is False


def test_same_name_with_different_versions_keeps_distinct_claims():
    payload = _payload(
        packages=[
            _package(fixed_version="1:2.39-0ubuntu8.2"),
            _package(fixed_version="1:2.40-0ubuntu1"),
        ]
    )
    result = _extract(payload)
    assert [claim.upper_version for claim in result.claims] == [
        "1:2.39-0ubuntu8.2",
        "1:2.40-0ubuntu1",
    ]
    assert [claim.source_locator for claim in result.claims] == [
        "/packages/0",
        "/packages/1",
    ]


# -- unfixed criteria -----------------------------------------------------------


def test_unfixed_package_has_no_version_assertion():
    result = _extract(
        _payload(
            packages=[
                _package(
                    name="aria2",
                    fixed_version=None,
                    operation=None,
                    comment="aria2 source package in resolute, might be affected "
                    "and may need fixing.",
                )
            ]
        )
    )
    claim = result.claims[0]
    assert claim.upper_version is None
    assert claim.upper_inclusive is None
    assert claim.lower_version is None
    assert claim.lower_inclusive is None
    assert claim.version_expression is None
    assert claim.fixed_versions is None
    # Scheme and ecosystem stay set; only the assertion fields are absent.
    assert claim.version_scheme == "dpkg"
    assert claim.ecosystem == "ubuntu:26.04"
    assert claim.parser_status is ClaimParserStatus.PARSED
    assert claim.vulnerable is True
    assert claim.product == "aria2"
    assert result.diagnostics == ()


def test_package_entry_missing_optional_keys_reads_as_unfixed():
    package = {"name": "wget"}
    result = _extract(_payload(packages=[package]))
    claim = result.claims[0]
    assert claim.upper_version is None
    assert claim.upper_inclusive is None
    assert claim.parser_status is ClaimParserStatus.PARSED
    context = claim.configuration_context
    assert context["source_package"] is None
    assert context["criterion_comment"] is None


def test_mixed_fixed_and_unfixed_packages_keep_order_and_locators():
    payload = _payload(
        packages=[
            _package(name="fixed-one"),
            _package(name="free-one", fixed_version=None, operation=None),
            _package(name="fixed-two", fixed_version="1:0.1-2"),
        ]
    )
    result = _extract(payload)
    assert [claim.product for claim in result.claims] == [
        "fixed-one",
        "free-one",
        "fixed-two",
    ]
    assert [claim.upper_version for claim in result.claims] == [
        "1:2.39-0ubuntu8.2",
        None,
        "1:0.1-2",
    ]
    assert [claim.source_locator for claim in result.claims] == [
        "/packages/0",
        "/packages/1",
        "/packages/2",
    ]
    assert all(claim.ecosystem == "ubuntu:26.04" for claim in result.claims)
    assert all(claim.version_scheme == "dpkg" for claim in result.claims)


def test_unfixed_claim_builds_unspecified_scope_that_evaluates_unknown():
    # Guarantees the "unfixed evaluates to UNKNOWN" requirement at the scope
    # contract level: no assertion fields -> UNSPECIFIED, which the evaluator
    # resolves to UNKNOWN before any version comparison.
    result = _extract(
        _payload(packages=[_package(fixed_version=None, operation=None)])
    )
    scope = _build_scope(result.claims[0], VersionInterpretationPolicy("test-policy"))
    assert scope.kind is ScopeKind.UNSPECIFIED
    assert scope.assertion_fields == ()
    assert scope.reason_code == "version_scheme_without_assertion"
    assert scope.version_scheme == "dpkg"
    assert scope.interpretation_rule_id is None


def test_fixed_claim_maps_to_range_scope_under_dpkg_interpretation_rule():
    # Test-local rule configuration proves the draft shape maps onto the
    # intended RANGE interpretation; production policy wiring is out of scope.
    rule = VersionInterpretationRule(
        interpretation_rule_id="test-ubuntu-oval-dpkg-range",
        source_code="ubuntu_oval",
        extractor_code=EXTRACTOR_CODE,
        extractor_version=EXTRACTOR_VERSION,
        kind=ScopeKind.RANGE,
        domain=VersionDomain.DISTRIBUTION,
        version_scheme="dpkg",
    )
    policy = VersionInterpretationPolicy("test-policy", rules=(rule,))
    result = _extract(_payload())
    scope = _build_scope(result.claims[0], policy)
    assert scope.kind is ScopeKind.RANGE
    assert scope.domain is VersionDomain.DISTRIBUTION
    assert scope.version_scheme == "dpkg"
    assert scope.upper_bound == "1:2.39-0ubuntu8.2"
    assert scope.upper_inclusive is False
    assert scope.lower_bound is None
    assert scope.lower_inclusive is None
    assert scope.point_version is None
    assert scope.assertion_fields == ("upper_version", "upper_inclusive")
    assert scope.reason_code == "version_range_interpreted_by_policy"


def _build_scope(claim, policy):
    selected = SelectedClaim(
        claim_id=1,
        vulnerability_id=1,
        source_record_id=1,
        source_record_revision_id=1,
        extraction_id=1,
        claim=claim,
    )
    context = ClaimSourceContext(
        selected_claim=selected,
        source_code="ubuntu_oval",
        revision_number=1,
        extractor_code=EXTRACTOR_CODE,
        extractor_version=EXTRACTOR_VERSION,
        semantic_role=ClaimSemanticRole.PRODUCT_VERSION_APPLICABILITY_ASSERTION,
    )
    builder = ClaimVersionScopeBuilder(policy=policy)
    return builder.build(
        ClaimVersionScopeInput(
            selected_claim=selected,
            source_context=context,
            policy_version=policy.policy_version,
        )
    )


# -- comments never carry versions -----------------------------------------------


def test_fixed_version_is_never_inferred_from_comment_text():
    misleading = (
        "curl source package in resolute, fixed in 9.9.9-0ubuntu1 supposedly."
    )
    result = _extract(
        _payload(packages=[_package(fixed_version=None, operation=None, comment=misleading)])
    )
    claim = result.claims[0]
    assert claim.upper_version is None
    assert claim.upper_inclusive is None
    assert claim.version_expression is None
    # The comment itself is preserved verbatim as provenance.
    assert claim.configuration_context["criterion_comment"] == misleading


def test_kernel_style_comment_texts_are_not_special_cased():
    # Kernel criteria never reach the extractor; a package entry whose comment
    # merely mentions a kernel still extracts normally via its own fields.
    result = _extract(
        _payload(
            packages=[
                _package(
                    comment="'linux' kernel in resolute was vulnerable but has "
                    "been fixed (note: '7.0.0-38.38')."
                )
            ]
        )
    )
    claim = result.claims[0]
    assert claim.upper_version == "1:2.39-0ubuntu8.2"
    assert claim.configuration_context["source_package"] is None


# -- provenance -------------------------------------------------------------------


def test_configuration_context_preserves_all_required_provenance():
    result = _extract(_payload())
    claim = result.claims[0]
    assert claim.configuration_context == {
        "source": "ubuntu_oval",
        "definition_id": DEFINITION_ID,
        "definition_version": "1780000000",
        "platform": PLATFORM,
        "ecosystem": "ubuntu:26.04",
        "cve": "CVE-2025-1234",
        "usn_references": (
            {
                "source": "USN",
                "ref_id": "USN-1234-1",
                "ref_url": "https://example.invalid/USN-1234-1",
            },
            {
                "source": "USN",
                "ref_id": "USN-1234-2",
                "ref_url": "https://example.invalid/USN-1234-2",
            },
        ),
        "other_references": (),
        "package_index": 0,
        "package_name": "curl",
        "source_package": "curl",
        "criterion_comment": SOURCE_PACKAGE_COMMENT,
    }


def test_cve_reference_id_is_preserved_without_normalization():
    references = [
        _reference("CVE", "CVE-2019-0001", "https://www.cve.org/CVERecord?id=CVE-2019-0001"),
        _reference("USN", "USN-1"),
    ]
    result = _extract(_payload(references=references))
    assert result.claims[0].configuration_context["cve"] == "CVE-2019-0001"
    assert result.diagnostics == ()


def test_missing_cve_reference_is_diagnosed_and_usn_references_survive():
    references = [_reference("USN", "USN-77-1")]
    result = _extract(_payload(references=references))
    assert result.claims[0].configuration_context["cve"] is None
    assert result.diagnostics == (
        UbuntuOvalExtractionDiagnostic(
            "ubuntu_oval_cve_reference_missing", "/references"
        ),
    )
    context = result.claims[0].configuration_context
    assert len(context["usn_references"]) == 1
    assert context["other_references"] == ()


def test_multiple_cve_references_are_ambiguous_but_lossless():
    references = [
        _reference("CVE", "CVE-2025-1"),
        _reference("CVE", "CVE-2025-2"),
        _reference("USN", "USN-9"),
    ]
    result = _extract(_payload(references=references))
    context = result.claims[0].configuration_context
    assert context["cve"] is None
    assert result.diagnostics == (
        UbuntuOvalExtractionDiagnostic(
            "ubuntu_oval_cve_references_ambiguous", "/references"
        ),
    )
    # Both CVE entries stay discoverable in other_references.
    assert tuple(item["ref_id"] for item in context["other_references"]) == (
        "CVE-2025-1",
        "CVE-2025-2",
    )


def test_non_cve_non_usn_references_are_preserved_verbatim():
    references = [
        _reference("CVE", "CVE-2025-1234"),
        _reference("USN", "USN-1234-1"),
        _reference("BUG", "LP-1001", "https://launchpad.net/bugs/1001"),
    ]
    result = _extract(_payload(references=references))
    context = result.claims[0].configuration_context
    assert context["other_references"] == (
        {
            "source": "BUG",
            "ref_id": "LP-1001",
            "ref_url": "https://launchpad.net/bugs/1001",
        },
    )


def test_source_package_parsed_from_comment_template():
    template_comment = "xen source package in resolute, might be affected and may need fixing."
    result = _extract(
        _payload(
            packages=[
                _package(name="libxencall1", comment=template_comment),
                _package(
                    name="libxendevicemodel1",
                    fixed_version=None,
                    operation=None,
                    comment=" xen source package in resolute ",
                ),
                _package(
                    name="odd-one",
                    fixed_version=None,
                    operation=None,
                    comment="some free-form note about versions 1.2.3",
                ),
            ]
        )
    )
    contexts = [claim.configuration_context for claim in result.claims]
    assert contexts[0]["source_package"] == "xen"
    # Surrounding whitespace is tolerated for matching; the raw comment text
    # itself stays preserved verbatim.
    assert contexts[1]["source_package"] == "xen"
    assert contexts[1]["criterion_comment"] == " xen source package in resolute "
    assert contexts[2]["source_package"] is None
    unparsed = [
        diagnostic
        for diagnostic in result.diagnostics
        if diagnostic.code == "ubuntu_oval_source_package_unparsed"
    ]
    assert [diagnostic.source_locator for diagnostic in unparsed] == [
        "/packages/2/comment",
    ]


# -- malformed payloads ------------------------------------------------------------


@pytest.mark.parametrize("payload", [[], "payload", None, 5, object()])
def test_non_object_payload_is_rejected(payload):
    with pytest.raises(
        UbuntuOvalAffectedProductExtractionError, match="ubuntu_oval_payload_not_object"
    ):
        _extract(payload)


@pytest.mark.parametrize(
    ("field", "values"),
    [
        ("definition_id", [_MISSING, "", "   ", 5]),
        ("version", [_MISSING, "", 7]),
        ("platform", [_MISSING, "", None, []]),
    ],
)
def test_required_scalar_fields_are_validated(field, values):
    for value in values:
        payload = _payload()
        if value is _MISSING:
            del payload[field]
        else:
            payload[field] = value
        with pytest.raises(UbuntuOvalAffectedProductExtractionError):
            _extract(payload)


@pytest.mark.parametrize(
    "references",
    [
        _MISSING,
        {},
        "CVE-2025-1234",
        [{"source": "CVE"}],
        [{"source": "", "ref_id": "x", "ref_url": "y"}],
        [{"source": "CVE", "ref_id": "", "ref_url": "y"}],
        [{"source": "CVE", "ref_id": "x", "ref_url": 5}],
        ["CVE-2025-1234"],
    ],
)
def test_invalid_references_are_rejected(references):
    payload = _payload()
    if references is _MISSING:
        del payload["references"]
    else:
        payload["references"] = references
    with pytest.raises(UbuntuOvalAffectedProductExtractionError):
        _extract(payload)


@pytest.mark.parametrize(
    "packages",
    [
        _MISSING,
        {},
        "curl",
        [],
        ["curl"],
        [None],
        [{"fixed_version": "1:2.39"}],
        [{"name": ""}],
        [{"name": 5}],
        [{"name": "curl", "fixed_version": 5}],
        [{"name": "curl", "fixed_version": []}],
        [{"name": "curl", "fixed_version": ""}],
        [{"name": "curl", "fixed_version": "1:2.39", "operation": 5}],
        [{"name": "curl", "fixed_version": "1:2.39", "comment": 5}],
        [{"name": "curl", "fixed_version": "1:2.39", "operation": "equal"}],
        [{"name": "curl", "fixed_version": "1:2.39", "operation": "greater than"}],
        [{"name": "curl", "fixed_version": None, "operation": "less than"}],
    ],
)
def test_invalid_packages_are_rejected(packages):
    payload = _payload()
    if packages is _MISSING:
        del payload["packages"]
    else:
        payload["packages"] = packages
    with pytest.raises(UbuntuOvalAffectedProductExtractionError):
        _extract(payload)


def test_error_carries_safe_diagnostic_and_locator_format():
    payload = _payload(packages=[{"name": "curl", "fixed_version": 5}])
    with pytest.raises(UbuntuOvalAffectedProductExtractionError) as exc_info:
        _extract(payload)
    error = exc_info.value
    assert str(error) == "ubuntu_oval_fixed_version_invalid at /packages/0/fixed_version"
    assert error.diagnostic == UbuntuOvalExtractionDiagnostic(
        "ubuntu_oval_fixed_version_invalid", "/packages/0/fixed_version"
    )


def test_unknown_payload_and_package_fields_are_diagnosed_without_dropping_claims():
    payload = _payload(
        packages=[_package(extra_field="drift")],
        unexpected_top_level="also drift",
    )
    result = _extract(payload)
    assert len(result.claims) == 1
    codes = {(item.code, item.source_locator) for item in result.diagnostics}
    assert ("ubuntu_oval_payload_field_unsupported", "/unexpected_top_level") in codes
    assert (
        "ubuntu_oval_package_field_unsupported",
        "/packages/0/extra_field",
    ) in codes


def test_known_but_unused_fields_do_not_produce_diagnostics():
    # title/description/advisory are known schema fields the extractor does
    # not read; they must not trigger unsupported-field diagnostics.
    result = _extract(_payload())
    assert result.diagnostics == ()
    assert len(result.claims) == 1


# -- determinism and isolation ------------------------------------------------------


def test_repeated_extraction_of_same_payload_is_identical():
    payload = _payload(
        packages=[
            _package(),
            _package(name="wget", fixed_version=None, operation=None),
        ]
    )
    first = _extract(payload)
    second = _extract(payload)
    assert first == second
    assert first.claims[0].configuration_context == (
        second.claims[0].configuration_context
    )


def test_extraction_does_not_mutate_the_input_payload():
    payload = _payload(
        packages=[_package(), _package(name="wget", fixed_version=None, operation=None)]
    )
    before = copy.deepcopy(payload)
    _extract(payload)
    assert payload == before