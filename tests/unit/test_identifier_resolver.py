from copy import deepcopy

import pytest

from security_agent.vulnerability.resolver import (
    IdentifierResolution,
    IdentifierResolver,
    ResolutionStatus,
    ResolvedIdentifier,
)


@pytest.fixture
def resolver():
    return IdentifierResolver()


@pytest.mark.parametrize(
    ("source_code", "payload"),
    [
        ("nvd", {"id": "CVE-2026-12345"}),
        ("cisa_kev", {"cveID": "CVE-2026-12345"}),
        ("nginx_security", {"attributes": {"cve": "CVE-2026-12345"}}),
    ],
)
def test_supported_sources_resolve_cve_to_exact_normalized_result(
    resolver, source_code, payload
):
    assert resolver.resolve(source_code, payload) == IdentifierResolution(
        status=ResolutionStatus.RESOLVED,
        identifiers=(ResolvedIdentifier("cve", "CVE-2026-12345"),),
    )


@pytest.mark.parametrize("source_code,payload", [
    ("nvd", {"id": "cve-2026-12345"}),
    ("cisa_kev", {"cveID": "  Cve-2026-12345  "}),
    ("nginx_security", {"attributes": {"cve": " 2026-12345 "}}),
])
def test_cve_case_and_outer_whitespace_are_normalized(
    resolver, source_code, payload
):
    assert resolver.resolve(source_code, payload) == IdentifierResolution(
        status=ResolutionStatus.RESOLVED,
        identifiers=(ResolvedIdentifier("cve", "CVE-2026-12345"),),
    )


@pytest.mark.parametrize(
    "value",
    [
        "CVE-2026-12 345",
        "CVE-2026-123",
        "CVE-2026-1234-extra",
        "GHSA-ABCD-EFGH-IJKL",
        "CVE--2026-1234",
        "   ",
    ],
)
def test_invalid_cve_values_return_exact_failure(resolver, value):
    assert resolver.resolve("nvd", {"id": value}) == IdentifierResolution(
        status=ResolutionStatus.INVALID_IDENTIFIER,
        issues=("identifier_format_invalid",),
    )


def test_cve_number_with_more_than_nineteen_digits_is_accepted(resolver):
    value = "CVE-2026-1234567890123456789012345"
    assert resolver.resolve("cisa_kev", {"cveID": value}) == IdentifierResolution(
        status=ResolutionStatus.RESOLVED,
        identifiers=(ResolvedIdentifier("cve", value),),
    )


@pytest.mark.parametrize(
    "payload",
    [
        {"attributes": {}},
        {"attributes": {"core": "CORE:1234"}},
        {"attributes": {"href": "https://example.invalid/advisory"}},
    ],
)
def test_nginx_missing_cve_and_fallback_ids_return_no_identifier(resolver, payload):
    assert resolver.resolve("nginx_security", payload) == IdentifierResolution(
        status=ResolutionStatus.NO_IDENTIFIER
    )


@pytest.mark.parametrize(
    ("source_code", "payload"),
    [
        ("nvd", {}),
        ("cisa_kev", {}),
        ("nginx_security", {}),
    ],
)
def test_absent_identifier_field_returns_no_identifier(resolver, source_code, payload):
    assert resolver.resolve(source_code, payload) == IdentifierResolution(
        status=ResolutionStatus.NO_IDENTIFIER
    )


@pytest.mark.parametrize(
    ("source_code", "payload", "issue"),
    [
        ("nvd", None, "payload_must_be_object"),
        ("nvd", {"id": None}, "identifier_must_be_string_or_sequence"),
        ("nvd", {"id": ["CVE-2026-12345"]}, None),
        ("nginx_security", {"attributes": None}, "nginx_attributes_must_be_object"),
        ("nginx_security", {"attributes": []}, "nginx_attributes_must_be_object"),
        ("nginx_security", {"attributes": {"cve": 42}}, "identifier_must_be_string_or_sequence"),
    ],
)
def test_malformed_payload_structure_returns_exact_result(
    resolver, source_code, payload, issue
):
    result = resolver.resolve(source_code, payload)
    if issue is None:
        assert result == IdentifierResolution(
            status=ResolutionStatus.RESOLVED,
            identifiers=(ResolvedIdentifier("cve", "CVE-2026-12345"),),
        )
    else:
        assert result == IdentifierResolution(
            status=ResolutionStatus.INVALID_IDENTIFIER,
            issues=(issue,),
        )


def test_unknown_source_is_reported_as_unsupported(resolver):
    assert resolver.resolve("other_source", {"id": "CVE-2026-12345"}) == (
        IdentifierResolution(status=ResolutionStatus.UNSUPPORTED_SOURCE)
    )


def test_payload_namespace_cannot_enable_unknown_identifier_namespaces(resolver):
    assert resolver.resolve(
        "nvd", {"namespace": "ghsa", "id": "CVE-2026-12345"}
    ) == IdentifierResolution(
        status=ResolutionStatus.RESOLVED,
        identifiers=(ResolvedIdentifier("cve", "CVE-2026-12345"),),
    )
    assert resolver.resolve("nvd", {"id": "GHSA-ABCD-EFGH-IJKL"}) == (
        IdentifierResolution(
            status=ResolutionStatus.INVALID_IDENTIFIER,
            issues=("identifier_format_invalid",),
        )
    )


def test_multiple_cves_are_returned_separately_and_in_input_order(resolver):
    assert resolver.resolve(
        "nvd",
        {"id": ["CVE-2026-12345", "CVE-2027-54321", "CVE-2026-12345"]},
    ) == IdentifierResolution(
        status=ResolutionStatus.RESOLVED,
        identifiers=(
            ResolvedIdentifier("cve", "CVE-2026-12345"),
            ResolvedIdentifier("cve", "CVE-2027-54321"),
        ),
    )


def test_mixed_valid_and_invalid_identifiers_fail_as_a_whole(resolver):
    assert resolver.resolve(
        "cisa_kev", {"cveID": ["CVE-2026-12345", "CVE-2026-123"]}
    ) == IdentifierResolution(
        status=ResolutionStatus.INVALID_IDENTIFIER,
        issues=("identifier_format_invalid",),
    )


def test_resolver_does_not_mutate_source_payload(resolver):
    payload = {
        "attributes": {
            "cve": ["  cve-2026-12345 ", "CVE-2026-54321"],
            "core": "CORE:1234",
        },
        "patches": [{"name": "stable"}],
    }
    before = deepcopy(payload)

    result = resolver.resolve("nginx_security", payload)

    assert result == IdentifierResolution(
        status=ResolutionStatus.RESOLVED,
        identifiers=(
            ResolvedIdentifier("cve", "CVE-2026-12345"),
            ResolvedIdentifier("cve", "CVE-2026-54321"),
        ),
    )
    assert payload == before


# --- ubuntu_oval_cve_resolute: CVE references drive identifier resolution ---


_UBUNTU = "ubuntu_oval_cve_resolute"


def _ubuntu_ref(source, ref_id):
    return {"source": source, "ref_id": ref_id, "ref_url": "https://example.invalid/x"}


def test_ubuntu_cve_reference_resolves_and_ignores_other_references(resolver):
    payload = {
        "definition_id": "oval:com.ubuntu.resolute:def:1",
        "references": [
            _ubuntu_ref("USN", "USN-1234-1"),
            _ubuntu_ref("CVE", "CVE-2026-12345"),
            _ubuntu_ref("BUG", "LP-1001"),
        ],
    }
    assert resolver.resolve(_UBUNTU, payload) == IdentifierResolution(
        status=ResolutionStatus.RESOLVED,
        identifiers=(ResolvedIdentifier("cve", "CVE-2026-12345"),),
    )


def test_ubuntu_cve_reference_is_normalized(resolver):
    payload = {"references": [_ubuntu_ref("CVE", "  cve-2026-12345  ")]}
    assert resolver.resolve(_UBUNTU, payload) == IdentifierResolution(
        status=ResolutionStatus.RESOLVED,
        identifiers=(ResolvedIdentifier("cve", "CVE-2026-12345"),),
    )


def test_ubuntu_multiple_cve_references_resolve_in_input_order(resolver):
    payload = {
        "references": [
            _ubuntu_ref("CVE", "CVE-2026-12345"),
            _ubuntu_ref("CVE", "CVE-2027-54321"),
            _ubuntu_ref("CVE", "CVE-2026-12345"),
        ]
    }
    assert resolver.resolve(_UBUNTU, payload) == IdentifierResolution(
        status=ResolutionStatus.RESOLVED,
        identifiers=(
            ResolvedIdentifier("cve", "CVE-2026-12345"),
            ResolvedIdentifier("cve", "CVE-2027-54321"),
        ),
    )


def test_ubuntu_mixed_valid_and_invalid_cve_fails_as_a_whole(resolver):
    payload = {
        "references": [
            _ubuntu_ref("CVE", "CVE-2026-12345"),
            _ubuntu_ref("CVE", "CVE-2026-123"),
        ]
    }
    assert resolver.resolve(_UBUNTU, payload) == IdentifierResolution(
        status=ResolutionStatus.INVALID_IDENTIFIER,
        issues=("identifier_format_invalid",),
    )


def test_ubuntu_non_object_reference_fails_closed(resolver):
    assert resolver.resolve(
        _UBUNTU, {"references": [_ubuntu_ref("CVE", "CVE-2026-12345"), "junk"]}
    ) == IdentifierResolution(
        status=ResolutionStatus.INVALID_IDENTIFIER,
        issues=("reference_must_be_object",),
    )
    # Structural corruption fails closed even with no surviving candidate.
    assert resolver.resolve(_UBUNTU, {"references": ["junk"]}) == (
        IdentifierResolution(
            status=ResolutionStatus.INVALID_IDENTIFIER,
            issues=("reference_must_be_object",),
        )
    )


def test_ubuntu_cve_reference_without_ref_id_is_invalid(resolver):
    payload = {"references": [{"source": "CVE", "ref_url": "https://example.invalid"}]}
    assert resolver.resolve(_UBUNTU, payload) == IdentifierResolution(
        status=ResolutionStatus.INVALID_IDENTIFIER,
        issues=("identifier_must_be_string",),
    )


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"references": []},
        {"references": [_ubuntu_ref("USN", "USN-1")]},
    ],
)
def test_ubuntu_without_cve_reference_returns_no_identifier(resolver, payload):
    assert resolver.resolve(_UBUNTU, payload) == IdentifierResolution(
        status=ResolutionStatus.NO_IDENTIFIER
    )


def test_ubuntu_references_must_be_a_sequence(resolver):
    assert resolver.resolve(_UBUNTU, {"references": "CVE-2026-12345"}) == (
        IdentifierResolution(
            status=ResolutionStatus.INVALID_IDENTIFIER,
            issues=("references_must_be_sequence",),
        )
    )
