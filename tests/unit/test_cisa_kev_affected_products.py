from dataclasses import FrozenInstanceError

import pytest

from security_agent.vulnerability.affected_product_drafts import (
    AffectedProductClaimDraft,
    ClaimParserStatus,
)
from security_agent.vulnerability.cisa_kev_affected_products import (
    CisaKevAffectedProductExtractionError,
    CisaKevAffectedProductExtractionResult,
    CisaKevAffectedProductExtractor,
    CisaKevExtractionDiagnostic,
)


def _payload(**overrides):
    payload = {
        "cveID": "CVE-2026-12345",
        "vendorProject": " Example Vendor ",
        "product": "Example Product",
        "requiredAction": "Apply updates.",
    }
    payload.update(overrides)
    return payload


def test_extracts_source_vendor_and_product_without_normalizing_values():
    result = CisaKevAffectedProductExtractor().extract(_payload())

    assert isinstance(result, CisaKevAffectedProductExtractionResult)
    assert len(result.claims) == 1
    claim = result.claims[0]
    assert isinstance(claim, AffectedProductClaimDraft)
    assert claim.vendor == " Example Vendor "
    assert claim.product == "Example Product"
    assert claim.parser_status is ClaimParserStatus.PARSED
    assert claim.source_locator == "/product"
    assert dict(claim.configuration_context) == {"source": "cisa_kev"}
    assert result.diagnostics == ()


def test_claim_does_not_infer_version_or_vulnerable_fields():
    result = CisaKevAffectedProductExtractor().extract(
        _payload(
            requiredAction="Upgrade to version 9.9 immediately.",
            shortDescription="Products before 10.0 may be affected.",
            notes="fixed in 11.0",
        )
    )

    claim = result.claims[0]
    assert claim.vulnerable is None
    assert claim.cpe_2_3 is None
    assert claim.ecosystem is None
    assert claim.package_identifier is None
    assert claim.version_scheme is None
    assert claim.version_expression is None
    assert claim.lower_version is None
    assert claim.lower_inclusive is None
    assert claim.upper_version is None
    assert claim.upper_inclusive is None
    assert claim.fixed_versions is None


@pytest.mark.parametrize(
    ("present_field", "present_value", "absent_field", "vendor", "product", "diagnostic"),
    [
        (
            "vendorProject",
            "Vendor",
            "product",
            "Vendor",
            None,
            "cisa_product_missing",
        ),
        (
            "product",
            "Product",
            "vendorProject",
            None,
            "Product",
            "cisa_vendor_project_missing",
        ),
    ],
)
def test_one_usable_product_field_produces_incomplete_claim(
    present_field, present_value, absent_field, vendor, product, diagnostic
):
    payload = _payload(**{present_field: present_value})
    payload.pop(absent_field)
    result = CisaKevAffectedProductExtractor().extract(payload)

    assert len(result.claims) == 1
    assert result.claims[0].vendor == vendor
    assert result.claims[0].product == product
    assert result.claims[0].parser_status is ClaimParserStatus.INCOMPLETE
    assert result.diagnostics[0].code == diagnostic


@pytest.mark.parametrize(
    ("field", "value", "code"),
    [
        ("vendorProject", None, "cisa_vendor_project_not_string"),
        ("vendorProject", 7, "cisa_vendor_project_not_string"),
        ("vendorProject", " \t ", "cisa_vendor_project_empty"),
        ("product", None, "cisa_product_not_string"),
        ("product", [], "cisa_product_not_string"),
        ("product", "  ", "cisa_product_empty"),
    ],
)
def test_unusable_field_has_specific_diagnostic_and_preserves_other_claim_data(
    field, value, code
):
    result = CisaKevAffectedProductExtractor().extract(_payload(**{field: value}))

    assert len(result.claims) == 1
    assert result.claims[0].parser_status is ClaimParserStatus.INCOMPLETE
    assert result.diagnostics == (
        CisaKevExtractionDiagnostic(code, "/" + field),
    )


@pytest.mark.parametrize(
    ("field", "code"),
    [
        ("vendorProject", "cisa_vendor_project_missing"),
        ("product", "cisa_product_missing"),
    ],
)
def test_missing_field_has_specific_diagnostic(field, code):
    payload = _payload()
    payload.pop(field)
    result = CisaKevAffectedProductExtractor().extract(payload)

    assert result.claims[0].parser_status is ClaimParserStatus.INCOMPLETE
    assert result.diagnostics[0].code == code


def test_two_unusable_fields_return_successful_empty_result_with_diagnostics():
    result = CisaKevAffectedProductExtractor().extract(
        _payload(vendorProject="", product=False)
    )

    assert result.claims == ()
    assert result.diagnostics == (
        CisaKevExtractionDiagnostic("cisa_vendor_project_empty", "/vendorProject"),
        CisaKevExtractionDiagnostic("cisa_product_not_string", "/product"),
    )


@pytest.mark.parametrize(
    "payload",
    [
        None,
        [],
        "not an object",
        {},
        {"vulnerabilities": []},
        {"cveID": None, "vendorProject": "Vendor", "product": "Product"},
    ],
)
def test_non_record_payload_raises_typed_error(payload):
    with pytest.raises(CisaKevAffectedProductExtractionError):
        CisaKevAffectedProductExtractor().extract(payload)


def test_unknown_additional_fields_are_ignored_without_changing_claim_status():
    result = CisaKevAffectedProductExtractor().extract(
        _payload(futureField={"condition": "unknown"})
    )

    assert result.claims[0].parser_status is ClaimParserStatus.PARSED
    assert result.diagnostics == ()


def test_result_claims_and_diagnostics_are_immutable_tuples():
    payload = _payload()
    payload.pop("vendorProject")
    result = CisaKevAffectedProductExtractor().extract(payload)

    assert isinstance(result.claims, tuple)
    assert isinstance(result.diagnostics, tuple)
    with pytest.raises(FrozenInstanceError):
        result.claims = ()
    with pytest.raises(FrozenInstanceError):
        result.diagnostics[0].code = "changed"
