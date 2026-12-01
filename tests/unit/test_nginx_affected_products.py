from dataclasses import FrozenInstanceError

import pytest

from security_agent.vulnerability.affected_product_drafts import (
    AffectedProductClaimDraft,
    ClaimParserStatus,
)
from security_agent.vulnerability.nginx_affected_products import (
    NginxAffectedProductExtractionError,
    NginxAffectedProductExtractionResult,
    NginxAffectedProductExtractor,
    NginxExtractionDiagnostic,
)


def _payload(attributes=None, *, patches=None):
    payload = {
        "name": "Example advisory",
        "attributes": {} if attributes is None else attributes,
        "patches": [] if patches is None else patches,
    }
    return payload


def test_two_assertions_produce_ordered_raw_unsupported_drafts():
    vulnerable = "  1.21.4-1.31.9  "
    good = "1.31.10+, 1.30.8+"

    result = NginxAffectedProductExtractor().extract(
        _payload({"vulnerable": vulnerable, "good": good})
    )

    assert isinstance(result, NginxAffectedProductExtractionResult)
    assert isinstance(result.claims, tuple)
    assert all(isinstance(claim, AffectedProductClaimDraft) for claim in result.claims)
    assert [claim.version_expression for claim in result.claims] == [vulnerable, good]
    assert [claim.source_locator for claim in result.claims] == [
        "/attributes/vulnerable",
        "/attributes/good",
    ]
    assert [claim.configuration_context for claim in result.claims] == [
        {"source": "nginx_security", "assertion_field": "vulnerable"},
        {"source": "nginx_security", "assertion_field": "good"},
    ]
    assert all(claim.parser_status is ClaimParserStatus.UNSUPPORTED for claim in result.claims)
    assert result.diagnostics == ()


def test_all_uninterpreted_claim_fields_remain_none():
    result = NginxAffectedProductExtractor().extract(
        _payload({"good": "raw good assertion", "vulnerable": "raw vulnerable assertion"})
    )

    for claim in result.claims:
        assert claim.vendor is None
        assert claim.product is None
        assert claim.vulnerable is None
        assert claim.cpe_2_3 is None
        assert claim.ecosystem is None
        assert claim.package_identifier is None
        assert claim.version_scheme is None
        assert claim.lower_version is None
        assert claim.lower_inclusive is None
        assert claim.upper_version is None
        assert claim.upper_inclusive is None
        assert claim.fixed_versions is None


@pytest.mark.parametrize("attributes", [{}, {"name": "title", "cve": "CVE-2026-1"}])
def test_missing_assertions_return_successful_empty_result(attributes):
    result = NginxAffectedProductExtractor().extract(_payload(attributes))

    assert result.claims == ()
    assert result.diagnostics == ()


def test_empty_attributes_is_a_valid_empty_result():
    result = NginxAffectedProductExtractor().extract(_payload({}))

    assert result == NginxAffectedProductExtractionResult((), ())


@pytest.mark.parametrize("field", ["vulnerable", "good"])
@pytest.mark.parametrize("value", ["", " \t\n"])
def test_empty_assertion_is_diagnosed_without_creating_a_claim(field, value):
    result = NginxAffectedProductExtractor().extract(_payload({field: value}))

    assert result.claims == ()
    assert result.diagnostics == (
        NginxExtractionDiagnostic("nginx_assertion_empty", f"/attributes/{field}"),
    )


@pytest.mark.parametrize("field", ["vulnerable", "good"])
def test_non_string_assertion_is_diagnosed_and_other_field_is_processed(field):
    valid_field = "good" if field == "vulnerable" else "vulnerable"
    attributes = {field: None, valid_field: "raw assertion"}

    result = NginxAffectedProductExtractor().extract(_payload(attributes))

    assert len(result.claims) == 1
    assert result.claims[0].version_expression == "raw assertion"
    assert result.claims[0].source_locator == f"/attributes/{valid_field}"
    assert result.diagnostics == (
        NginxExtractionDiagnostic(
            "nginx_assertion_value_not_string", f"/attributes/{field}"
        ),
    )


@pytest.mark.parametrize(
    ("payload", "code", "locator"),
    [
        (None, "nginx_payload_not_object", ""),
        ([], "nginx_payload_not_object", ""),
        ({}, "nginx_attributes_missing", "/attributes"),
        ({"attributes": None}, "nginx_attributes_not_object", "/attributes"),
        ({"attributes": []}, "nginx_attributes_not_object", "/attributes"),
    ],
)
def test_invalid_payload_structure_raises_typed_extraction_error(
    payload, code, locator
):
    with pytest.raises(NginxAffectedProductExtractionError) as exc_info:
        NginxAffectedProductExtractor().extract(payload)

    assert exc_info.value.diagnostic == NginxExtractionDiagnostic(code, locator)


def test_unknown_attributes_are_diagnosed_without_blocking_assertions():
    result = NginxAffectedProductExtractor().extract(
        _payload({"good": "raw good", "futureField": "secret-value"})
    )

    assert [claim.version_expression for claim in result.claims] == ["raw good"]
    assert result.diagnostics == (
        NginxExtractionDiagnostic(
            "nginx_attribute_unsupported", "/attributes/futureField"
        ),
    )
    assert "secret-value" not in repr(result.diagnostics)


def test_known_service_attributes_do_not_create_diagnostics():
    result = NginxAffectedProductExtractor().extract(
        _payload(
            {
                "name": "title",
                "cve": "2026-1234",
                "core": "CORE-2026-1",
                "advisory": "https://example.invalid/advisory",
                "href": "https://example.invalid/href",
                "url": "https://example.invalid/url",
                "good": "raw good",
            }
        )
    )

    assert len(result.claims) == 1
    assert result.claims[0].version_expression == "raw good"
    assert result.diagnostics == ()


def test_patches_are_ignored_and_do_not_create_claims():
    payload = _payload(
        {},
        patches=[{"name": "patch.fix.txt", "versions": "1.2.3"}],
    )

    result = NginxAffectedProductExtractor().extract(payload)

    assert result.claims == ()
    assert result.diagnostics == ()
    assert payload["patches"] == [{"name": "patch.fix.txt", "versions": "1.2.3"}]


def test_unknown_attribute_locator_uses_json_pointer_escaping():
    result = NginxAffectedProductExtractor().extract(
        _payload({"future~/field": "not copied to diagnostics"})
    )

    assert result.diagnostics == (
        NginxExtractionDiagnostic(
            "nginx_attribute_unsupported", "/attributes/future~0~1field"
        ),
    )


def test_extractor_does_not_mutate_input_payload():
    payload = _payload(
        {"vulnerable": " raw ", "unknown": "value"},
        patches=[{"name": "patch.txt", "versions": "1.0"}],
    )
    before = {
        "name": payload["name"],
        "attributes": dict(payload["attributes"]),
        "patches": [dict(patch) for patch in payload["patches"]],
    }

    NginxAffectedProductExtractor().extract(payload)

    assert payload == before


def test_result_and_diagnostics_are_immutable():
    result = NginxAffectedProductExtractor().extract(
        _payload({"good": "value", "unknown": "ignored"})
    )

    with pytest.raises(FrozenInstanceError):
        result.claims = ()
    with pytest.raises(FrozenInstanceError):
        result.diagnostics[0].code = "changed"
    assert isinstance(result.diagnostics, tuple)
