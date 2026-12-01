from dataclasses import FrozenInstanceError

import pytest

from security_agent.vulnerability.affected_product_drafts import (
    AffectedProductClaimDraft,
    ClaimParserStatus,
)
from security_agent.vulnerability.nvd_cpe import (
    Cpe23ParseError,
    NvdCpeExtractionError,
    NvdCpeExtractor,
    parse_cpe23_criteria,
)


CRITERIA = "cpe:2.3:a:acme:widget:1.2:*:*:*:*:*:*:*"
MATCH_ID = "01234567-89ab-cdef-0123-456789abcdef"


def make_match(**overrides: object) -> dict[str, object]:
    match: dict[str, object] = {
        "vulnerable": True,
        "criteria": CRITERIA,
        "matchCriteriaId": MATCH_ID,
    }
    match.update(overrides)
    return match


def make_payload(
    *matches: object,
    configuration: dict[str, object] | None = None,
) -> dict[str, object]:
    selected_configuration = configuration or {
        "operator": "OR",
        "nodes": [{"operator": "OR", "cpeMatch": list(matches)}],
    }
    return {"configurations": [selected_configuration]}


def test_parser_handles_escaped_separator_and_retains_component_lexemes() -> None:
    parsed = parse_cpe23_criteria(
        r"cpe:2.3:a:vendor\:division:product\!name:1.0:*:*:*:*:*:*:*"
    )

    assert parsed.vendor == r"vendor\:division"
    assert parsed.product == r"product\!name"


@pytest.mark.parametrize(
    ("component", "expected"),
    [("*", "*"), ("-", "-"), (r"\*", r"\*")],
)
def test_wildcard_and_na_tokens_are_preserved(component: str, expected: str) -> None:
    parsed = parse_cpe23_criteria(
        f"cpe:2.3:a:{component}:{component}:1:*:*:*:*:*:*:*"
    )

    assert parsed.vendor == expected
    assert parsed.product == expected


@pytest.mark.parametrize(
    "component",
    ["*", "-", "foo*", "*foo", "*foo*", "?foo", "foo?", "??foo", "foo??", r"\*", r"\?"],
)
def test_cpe_component_accepts_valid_wildcard_positions(component: str) -> None:
    parsed = parse_cpe23_criteria(
        f"cpe:2.3:a:{component}:{component}:1:*:*:*:*:*:*:*"
    )

    assert parsed.vendor == component
    assert parsed.product == component


@pytest.mark.parametrize("component", ["foo*bar", "foo?bar"])
def test_cpe_component_rejects_embedded_unquoted_wildcards(component: str) -> None:
    with pytest.raises(Cpe23ParseError):
        parse_cpe23_criteria(
            f"cpe:2.3:a:{component}:widget:1:*:*:*:*:*:*:*"
        )


@pytest.mark.parametrize(
    ("component", "expected"),
    [
        (r"vendor\:division", r"vendor\:division"),
        (r"product\!name", r"product\!name"),
        (r"foo\*bar", r"foo\*bar"),
        (r"foo\?bar", r"foo\?bar"),
        (r"foo\\bar", r"foo\\bar"),
    ],
)
def test_component_accepts_nist_quoted_characters_and_preserves_lexeme(
    component: str, expected: str
) -> None:
    parsed = parse_cpe23_criteria(
        f"cpe:2.3:a:{component}:widget:1:*:*:*:*:*:*:*"
    )

    assert parsed.vendor == expected


@pytest.mark.parametrize(
    "component",
    [r"foo\_bar", r"foo\-bar", r"foo\.bar", "foo\\ bar", "foo\\\x01bar", "foo\\"],
)
def test_component_rejects_invalid_quoted_characters(component: str) -> None:
    with pytest.raises(Cpe23ParseError):
        parse_cpe23_criteria(
            f"cpe:2.3:a:{component}:widget:1:*:*:*:*:*:*:*"
        )


@pytest.mark.parametrize("language", ["en", "eng", "en-US", "en-001", "*", "-"])
def test_language_component_accepts_langtag_or_logical_value(language: str) -> None:
    components = ["a", "acme", "widget", "1.2", "*", "*", language, "*", "*", "*", "*"]

    parsed = parse_cpe23_criteria("cpe:2.3:" + ":".join(components))

    assert parsed.language == language


@pytest.mark.parametrize("language", ["1.2", "english", "e", "en-USA", "en-01"])
def test_language_component_rejects_invalid_langtag(language: str) -> None:
    components = ["a", "acme", "widget", "1.2", "*", "*", language, "*", "*", "*", "*"]

    with pytest.raises(Cpe23ParseError, match="cpe_language_invalid"):
        parse_cpe23_criteria("cpe:2.3:" + ":".join(components))


def test_language_restriction_does_not_apply_to_other_components() -> None:
    parsed = parse_cpe23_criteria(
        "cpe:2.3:a:english:1.2:version:*:*:en:*:*:*:*"
    )

    assert parsed.vendor == "english"
    assert parsed.product == "1.2"
    assert parsed.language == "en"


def test_single_match_produces_immutable_draft_and_complete_context() -> None:
    result = NvdCpeExtractor().extract(make_payload(make_match()))

    assert len(result.claims) == 1
    claim = result.claims[0]
    assert isinstance(claim, AffectedProductClaimDraft)
    assert claim.parser_status is ClaimParserStatus.PARSED
    assert (claim.vendor, claim.product, claim.vulnerable) == (
        "acme",
        "widget",
        True,
    )
    assert claim.source_locator == "/configurations/0/nodes/0/cpeMatch/0"
    assert claim.configuration_context == {
        "configuration_index": 0,
        "node_index": 0,
        "node_operator": "OR",
        "cpe_match_index": 0,
        "configuration_operator": "OR",
        "match_criteria_id": MATCH_ID,
    }
    with pytest.raises(FrozenInstanceError):
        claim.vendor = "changed"  # type: ignore[misc]


@pytest.mark.parametrize("operator", ["AND", "OR"])
@pytest.mark.parametrize("negate", [False, True])
def test_logical_operators_and_negate_are_preserved(
    operator: str, negate: bool
) -> None:
    configuration = {
        "operator": operator,
        "negate": negate,
        "nodes": [
            {
                "operator": operator,
                "negate": negate,
                "cpeMatch": [make_match()],
            }
        ],
    }

    claim = NvdCpeExtractor().extract(
        make_payload(configuration=configuration)
    ).claims[0]

    assert claim.parser_status is ClaimParserStatus.PARSED
    assert claim.configuration_context == {
        "configuration_index": 0,
        "node_index": 0,
        "node_operator": operator,
        "cpe_match_index": 0,
        "configuration_operator": operator,
        "configuration_negate": negate,
        "node_negate": negate,
        "match_criteria_id": MATCH_ID,
    }


def test_multiple_matches_keep_independent_stable_locators() -> None:
    payload = make_payload(make_match(), make_match(criteria=CRITERIA.replace("1.2", "2.0")))
    extractor = NvdCpeExtractor()

    first = extractor.extract(payload)
    second = extractor.extract(payload)

    assert [claim.source_locator for claim in first.claims] == [
        "/configurations/0/nodes/0/cpeMatch/0",
        "/configurations/0/nodes/0/cpeMatch/1",
    ]
    assert first == second


def test_multiple_configurations_and_nodes_preserve_path_indices() -> None:
    payload = {
        "configurations": [
            {"operator": "AND", "nodes": [{"operator": "OR", "cpeMatch": [make_match()]}]},
            {"operator": "OR", "nodes": [{"operator": "AND", "cpeMatch": [make_match()]}]},
        ]
    }

    result = NvdCpeExtractor().extract(payload)

    assert [claim.source_locator for claim in result.claims] == [
        "/configurations/0/nodes/0/cpeMatch/0",
        "/configurations/1/nodes/0/cpeMatch/0",
    ]
    assert [claim.configuration_context["configuration_index"] for claim in result.claims] == [0, 1]


def test_missing_optional_fields_are_omitted_without_incomplete_status() -> None:
    payload = {
        "configurations": [
            {"nodes": [{"operator": "OR", "cpeMatch": [make_match()]}]}
        ]
    }

    claim = NvdCpeExtractor().extract(payload).claims[0]

    assert claim.parser_status is ClaimParserStatus.PARSED
    assert "configuration_operator" not in claim.configuration_context
    assert "configuration_negate" not in claim.configuration_context
    assert "node_negate" not in claim.configuration_context


def test_missing_configuration_operator_with_multiple_nodes_is_incomplete() -> None:
    payload = {
        "configurations": [
            {
                "nodes": [
                    {"operator": "OR", "cpeMatch": [make_match()]},
                    {"operator": "AND", "cpeMatch": [make_match()]},
                ]
            }
        ]
    }

    result = NvdCpeExtractor().extract(payload)

    assert [claim.parser_status for claim in result.claims] == [
        ClaimParserStatus.INCOMPLETE,
        ClaimParserStatus.INCOMPLETE,
    ]
    assert all(
        diagnostic.code == "configuration_operator_missing_multiple_nodes"
        for diagnostic in result.diagnostics
    )


@pytest.mark.parametrize(
    ("configuration", "code"),
    [
        ({"operator": None, "nodes": [{"operator": "OR", "cpeMatch": [make_match()]}]}, "configuration_operator_null"),
        ({"negate": None, "nodes": [{"operator": "OR", "cpeMatch": [make_match()]}]}, "configuration_negate_null"),
        ({"nodes": [{"operator": "OR", "negate": None, "cpeMatch": [make_match()]}]}, "node_negate_null"),
    ],
)
def test_explicit_null_optional_logical_value_is_unsupported(
    configuration: dict[str, object], code: str
) -> None:
    result = NvdCpeExtractor().extract(make_payload(configuration=configuration))

    assert result.claims[0].parser_status is ClaimParserStatus.UNSUPPORTED
    assert code in {diagnostic.code for diagnostic in result.diagnostics}


@pytest.mark.parametrize("operator_value", [None, "<missing>"])
def test_missing_or_null_required_node_operator_is_structural_error(
    operator_value: object,
) -> None:
    node: dict[str, object] = {"cpeMatch": [make_match()]}
    if operator_value != "<missing>":
        node["operator"] = operator_value

    with pytest.raises(NvdCpeExtractionError) as exc_info:
        NvdCpeExtractor().extract({"configurations": [{"nodes": [node]}]})

    assert exc_info.value.diagnostic.code == "node_operator_required"
    assert exc_info.value.diagnostic.source_locator == "/configurations/0/nodes/0/operator"


@pytest.mark.parametrize("boundary,inclusive", [("versionStartIncluding", True), ("versionStartExcluding", False), ("versionEndIncluding", True), ("versionEndExcluding", False)])
def test_version_boundary_value_and_inclusivity_are_retained(
    boundary: str, inclusive: bool
) -> None:
    claim = NvdCpeExtractor().extract(
        make_payload(make_match(**{boundary: "2.4"}))
    ).claims[0]

    assert claim.parser_status is ClaimParserStatus.PARSED
    if boundary.startswith("versionStart"):
        assert (claim.lower_version, claim.lower_inclusive) == ("2.4", inclusive)
    else:
        assert (claim.upper_version, claim.upper_inclusive) == ("2.4", inclusive)


def test_conflicting_version_boundaries_are_unsupported() -> None:
    claim = NvdCpeExtractor().extract(
        make_payload(make_match(versionStartIncluding="1", versionStartExcluding="2"))
    ).claims[0]

    assert claim.parser_status is ClaimParserStatus.UNSUPPORTED
    assert claim.lower_version is None
    assert claim.lower_inclusive is None


@pytest.mark.parametrize(
    ("boundary", "version_attribute"),
    [
        ("versionStartIncluding", "lower_version"),
        ("versionStartExcluding", "lower_version"),
        ("versionEndIncluding", "upper_version"),
        ("versionEndExcluding", "upper_version"),
    ],
)
def test_whitespace_only_version_boundary_is_incomplete_but_keeps_claim_data(
    boundary: str, version_attribute: str
) -> None:
    claim = NvdCpeExtractor().extract(
        make_payload(make_match(**{boundary: " \t\n"}))
    ).claims[0]

    assert claim.parser_status is ClaimParserStatus.INCOMPLETE
    assert getattr(claim, version_attribute) is None
    assert (claim.vendor, claim.product, claim.vulnerable, claim.cpe_2_3) == (
        "acme",
        "widget",
        True,
        CRITERIA,
    )


@pytest.mark.parametrize("vulnerable", [True, False])
def test_explicit_vulnerable_boolean_is_preserved(vulnerable: bool) -> None:
    claim = NvdCpeExtractor().extract(
        make_payload(make_match(vulnerable=vulnerable))
    ).claims[0]

    assert claim.vulnerable is vulnerable
    assert claim.parser_status is ClaimParserStatus.PARSED


def test_missing_vulnerable_is_incomplete_and_null() -> None:
    match = make_match()
    del match["vulnerable"]

    claim = NvdCpeExtractor().extract(make_payload(match)).claims[0]

    assert claim.vulnerable is None
    assert claim.parser_status is ClaimParserStatus.INCOMPLETE


@pytest.mark.parametrize(
    ("payload", "code"),
    [
        ({}, "configurations_missing"),
        ({"configurations": []}, "configurations_empty"),
    ],
)
def test_missing_and_empty_configurations_are_successful_empty_results(
    payload: dict[str, object], code: str
) -> None:
    result = NvdCpeExtractor().extract(payload)

    assert result.claims == ()
    assert result.diagnostics[0].code == code


@pytest.mark.parametrize(
    ("payload", "code"),
    [
        ({"configurations": None}, "configurations_not_array"),
        ({"configurations": [None]}, "configuration_not_object"),
        ({"configurations": [{}]}, "configuration_nodes_not_array"),
        ({"configurations": [{"nodes": [None]}]}, "node_not_object"),
        ({"configurations": [{"nodes": [{"operator": "OR"}]}]}, "node_cpe_match_not_array"),
    ],
)
def test_malformed_structure_fails_extraction(
    payload: dict[str, object], code: str
) -> None:
    with pytest.raises(NvdCpeExtractionError) as exc_info:
        NvdCpeExtractor().extract(payload)

    assert exc_info.value.diagnostic.code == code


def test_node_children_are_explicitly_unsupported() -> None:
    payload = {
        "configurations": [
            {"nodes": [{"operator": "OR", "children": [], "cpeMatch": [make_match()]}]}
        ]
    }

    with pytest.raises(NvdCpeExtractionError) as exc_info:
        NvdCpeExtractor().extract(payload)

    assert exc_info.value.diagnostic.code == "children_not_supported_in_nvd_api_2"


@pytest.mark.parametrize(
    ("configuration", "diagnostic_code"),
    [
        (
            {"children": [], "nodes": [{"operator": "OR", "cpeMatch": [make_match()]}]},
            "configuration_field_unsupported",
        ),
        (
            {"nodes": [{"operator": "OR", "cpeMatch": [make_match(children=[])]}]},
            "cpe_match_field_unsupported",
        ),
    ],
)
def test_children_outside_node_use_unknown_field_policy(
    configuration: dict[str, object], diagnostic_code: str
) -> None:
    result = NvdCpeExtractor().extract(make_payload(configuration=configuration))

    assert len(result.claims) == 1
    assert result.claims[0].parser_status is ClaimParserStatus.UNSUPPORTED
    assert any(diagnostic.code == diagnostic_code for diagnostic in result.diagnostics)


def test_non_object_match_item_has_diagnostic_and_valid_sibling_is_retained() -> None:
    result = NvdCpeExtractor().extract(make_payload(None, make_match()))

    assert len(result.claims) == 1
    assert result.claims[0].source_locator.endswith("/1")
    assert result.diagnostics == (
        type(result.diagnostics[0])(
            "cpe_match_item_not_object", "/configurations/0/nodes/0/cpeMatch/0"
        ),
    )


def test_malformed_criteria_is_unsupported_and_raw_value_is_retained() -> None:
    raw = "not-a-cpe"
    claim = NvdCpeExtractor().extract(make_payload(make_match(criteria=raw))).claims[0]

    assert claim.cpe_2_3 == raw
    assert claim.parser_status is ClaimParserStatus.UNSUPPORTED
    assert claim.vendor is None


def test_missing_criteria_is_incomplete() -> None:
    match = make_match()
    del match["criteria"]

    claim = NvdCpeExtractor().extract(make_payload(match)).claims[0]

    assert claim.parser_status is ClaimParserStatus.INCOMPLETE
    assert claim.cpe_2_3 is None


def test_unknown_match_field_is_retained_as_unsupported_diagnostic() -> None:
    claim_result = NvdCpeExtractor().extract(make_payload(make_match(futureField="x")))

    assert claim_result.claims[0].parser_status is ClaimParserStatus.UNSUPPORTED
    assert claim_result.diagnostics[-1].code == "cpe_match_field_unsupported"


def test_cpe_parser_rejects_wrong_shape() -> None:
    with pytest.raises(Cpe23ParseError):
        parse_cpe23_criteria("cpe:2.3:a:vendor:product:1")
