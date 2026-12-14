import dataclasses

import pytest

from security_agent.inventory.discovery.os_release import (
    OS_RELEASE_REQUIRED_KEYS,
    OsReleaseFacts,
    OsReleaseIdentity,
    OsReleaseParseStatus,
    parse_os_release,
)


UBUNTU_26_04 = """\
PRETTY_NAME="Ubuntu 26.04 LTS"
NAME="Ubuntu"
ID=ubuntu
VERSION_ID="26.04"
VERSION_CODENAME=resolute
"""


def _facts(**overrides):
    values = {
        "status": OsReleaseParseStatus.PARSED,
        "identity": OsReleaseIdentity.UBUNTU,
        "distribution_id": "ubuntu",
        "version_id": "26.04",
        "codename": "resolute",
        "missing_fields": (),
    }
    values.update(overrides)
    return OsReleaseFacts(**values)


def test_ubuntu_os_release_is_parsed_and_normalized():
    result = parse_os_release(UBUNTU_26_04)

    assert result == _facts()
    assert result.status is OsReleaseParseStatus.PARSED
    assert result.identity is OsReleaseIdentity.UBUNTU
    assert result.missing_fields == ()


def test_unquoted_values_are_parsed():
    content = "\n".join(
        [
            "ID=ubuntu",
            "VERSION_ID=26.04",
            "VERSION_CODENAME=resolute",
            "",
        ]
    )

    result = parse_os_release(content)

    assert result == _facts()


def test_single_quoted_values_are_parsed_verbatim():
    content = "ID='ubuntu'\nVERSION_ID='26.04'\nVERSION_CODENAME='resolute'\n"

    result = parse_os_release(content)

    assert result == _facts()


def test_mixed_quoting_and_comment_blank_lines_are_handled():
    content = """\
# Leading comment

  # Indented comment
ID=ubuntu
VERSION_ID="26.04"   # trailing content is malformed, so this line is skipped
VERSION_CODENAME=resolute
"""
    # The VERSION_ID line carries trailing content after the closing quote,
    # which is ambiguous; only the remaining fields are kept.
    result = parse_os_release(content)

    assert result.status is OsReleaseParseStatus.INCOMPLETE
    assert result.distribution_id == "ubuntu"
    assert result.version_id is None
    assert result.codename == "resolute"
    assert result.missing_fields == ("VERSION_ID",)
    assert result.identity is OsReleaseIdentity.UBUNTU


def test_double_quote_escapes_resolve_only_for_backslash_and_quote():
    content = (
        'ID="ubuntu"\n'
        'VERSION_ID="26.04"\n'
        r'VERSION_CODENAME="res\\olute"'
        "\n"
    )

    result = parse_os_release(content)

    assert result.status is OsReleaseParseStatus.PARSED
    assert result.codename == r"res\olute"


def test_unsupported_escape_fails_closed():
    content = (
        'ID="ubuntu"\n'
        'VERSION_ID="26.04"\n'
        r'VERSION_CODENAME="res\$olute"'
        "\n"
    )

    result = parse_os_release(content)

    assert result.status is OsReleaseParseStatus.INCOMPLETE
    assert result.codename is None
    assert result.missing_fields == ("VERSION_CODENAME",)


@pytest.mark.parametrize(
    "malformed_line",
    [
        "this line has no assignment",
        "1BAD=ubuntu",
        "bad-key=ubuntu",
        'ID="unterminated',
        "ID=ubuntu extra",
        "ID=",
        'VERSION_ID=""',
    ],
)
def test_malformed_or_empty_values_are_skipped_and_never_guessed(malformed_line):
    content = "\n".join(
        [
            malformed_line,
            "ID=ubuntu",
            "VERSION_ID=26.04",
            "VERSION_CODENAME=resolute",
            "",
        ]
    )

    result = parse_os_release(content)

    # Malformed lines are skipped, so the following valid assignments win.
    assert result.status is OsReleaseParseStatus.PARSED
    assert result.distribution_id == "ubuntu"
    assert result.version_id == "26.04"
    assert result.codename == "resolute"


def test_blank_required_value_is_treated_as_missing():
    content = "ID=ubuntu\nVERSION_ID=26.04\nVERSION_CODENAME=   \n"

    result = parse_os_release(content)

    assert result.status is OsReleaseParseStatus.INCOMPLETE
    assert result.codename is None
    assert result.missing_fields == ("VERSION_CODENAME",)


def test_missing_codename_produces_explicit_incomplete_result():
    content = "ID=ubuntu\nVERSION_ID=26.04\n"

    result = parse_os_release(content)

    assert result == _facts(
        status=OsReleaseParseStatus.INCOMPLETE,
        codename=None,
        missing_fields=("VERSION_CODENAME",),
    )


def test_empty_content_produces_explicit_incomplete_result_with_unknown_identity():
    result = parse_os_release("")

    assert result.status is OsReleaseParseStatus.INCOMPLETE
    assert result.identity is OsReleaseIdentity.UNKNOWN
    assert result.distribution_id is None
    assert result.version_id is None
    assert result.codename is None
    assert result.missing_fields == OS_RELEASE_REQUIRED_KEYS


def test_whitespace_only_content_is_incomplete():
    result = parse_os_release("   \n\t\n")

    assert result.status is OsReleaseParseStatus.INCOMPLETE
    assert result.missing_fields == OS_RELEASE_REQUIRED_KEYS


def test_non_ubuntu_distribution_is_parsed_but_not_ubuntu():
    content = "ID=debian\nVERSION_ID=13\nVERSION_CODENAME=trixie\n"

    result = parse_os_release(content)

    assert result.status is OsReleaseParseStatus.PARSED
    assert result.identity is OsReleaseIdentity.NOT_UBUNTU
    assert result.distribution_id == "debian"
    assert result.version_id == "13"
    assert result.codename == "trixie"


def test_ubuntu_identity_is_case_insensitive_but_values_are_preserved():
    content = 'ID="Ubuntu"\nVERSION_ID="26.04"\nVERSION_CODENAME="resolute"\n'

    result = parse_os_release(content)

    assert result.identity is OsReleaseIdentity.UBUNTU
    assert result.distribution_id == "Ubuntu"


def test_unknown_identity_when_id_missing_even_with_other_fields():
    content = "VERSION_ID=26.04\nVERSION_CODENAME=resolute\n"

    result = parse_os_release(content)

    assert result.identity is OsReleaseIdentity.UNKNOWN
    assert result.status is OsReleaseParseStatus.INCOMPLETE
    assert result.missing_fields == ("ID",)


def test_missing_fields_follow_required_key_order():
    content = "VERSION_CODENAME=resolute\n"

    result = parse_os_release(content)

    assert result.missing_fields == ("ID", "VERSION_ID")


def test_duplicate_keys_resolve_last_wins():
    content = (
        "ID=debian\n"
        "ID=ubuntu\n"
        "VERSION_ID=26.04\n"
        "VERSION_CODENAME=resolute\n"
    )

    result = parse_os_release(content)

    assert result.distribution_id == "ubuntu"
    assert result.identity is OsReleaseIdentity.UBUNTU


def test_crlf_line_endings_are_parsed():
    content = "ID=ubuntu\r\nVERSION_ID=26.04\r\nVERSION_CODENAME=resolute\r\n"

    result = parse_os_release(content)

    assert result == _facts()


def test_leading_bom_is_ignored():
    content = "\ufeff" + UBUNTU_26_04

    result = parse_os_release(content)

    assert result == _facts()


def test_quoted_values_keep_inner_content_verbatim():
    content = 'ID=ubuntu\nVERSION_ID="26.04"\nVERSION_CODENAME="resolute LTS"\n'

    result = parse_os_release(content)

    assert result.status is OsReleaseParseStatus.PARSED
    assert result.codename == "resolute LTS"


def test_parsing_is_deterministic_and_side_effect_free():
    first = parse_os_release(UBUNTU_26_04)
    second = parse_os_release(UBUNTU_26_04)

    assert first == second
    assert hash(first) == hash(second)


def test_non_string_content_is_rejected():
    with pytest.raises(TypeError, match="content must be a string"):
        parse_os_release(None)


def test_required_key_order_is_stable():
    assert OS_RELEASE_REQUIRED_KEYS == ("ID", "VERSION_ID", "VERSION_CODENAME")


def test_parse_status_and_identity_have_exact_values():
    assert frozenset(
        status.value for status in OsReleaseParseStatus
    ) == {"parsed", "incomplete"}
    assert frozenset(identity.value for identity in OsReleaseIdentity) == {
        "ubuntu",
        "not_ubuntu",
        "unknown",
    }


def test_parsed_result_requires_all_fields_present():
    with pytest.raises(ValueError, match="PARSED results must not list missing"):
        _facts(codename=None, missing_fields=("VERSION_CODENAME",))

    with pytest.raises(ValueError, match="INCOMPLETE results must list missing"):
        _facts(status=OsReleaseParseStatus.INCOMPLETE)


def test_missing_fields_must_match_none_values():
    with pytest.raises(ValueError, match="missing_fields must match exactly"):
        _facts(codename=None)  # PARSED with a None value and no missing field

    with pytest.raises(ValueError, match="missing_fields must follow"):
        _facts(
            status=OsReleaseParseStatus.INCOMPLETE,
            codename=None,
            missing_fields=("VERSION_CODENAME", "ID"),
        )

    with pytest.raises(ValueError, match="must not contain duplicates"):
        _facts(
            status=OsReleaseParseStatus.INCOMPLETE,
            distribution_id=None,
            missing_fields=("ID", "ID"),
        )

    with pytest.raises(ValueError, match="may only name os-release required keys"):
        _facts(
            status=OsReleaseParseStatus.INCOMPLETE,
            codename=None,
            missing_fields=("PRETTY_NAME",),
        )


def test_identity_must_match_distribution_id():
    with pytest.raises(ValueError, match="identity must match"):
        _facts(identity=OsReleaseIdentity.UNKNOWN)

    with pytest.raises(ValueError, match="identity must match"):
        _facts(distribution_id="debian", identity=OsReleaseIdentity.UBUNTU)


def test_result_fields_reject_wrong_types_and_blank_values():
    with pytest.raises(TypeError, match="distribution_id must be a non-empty"):
        _facts(distribution_id="   ")

    with pytest.raises(TypeError, match="status must be an OsReleaseParseStatus"):
        _facts(status="parsed")

    with pytest.raises(TypeError, match="missing_fields must be a tuple"):
        _facts(missing_fields=["ID"])


def test_result_is_immutable():
    result = _facts()

    with pytest.raises(dataclasses.FrozenInstanceError):
        result.codename = "other"