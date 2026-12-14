import dataclasses

import pytest

from security_agent.inventory.discovery.nginx_package import (
    NGINX_PACKAGE_NAME,
    NginxPackageFacts,
    NginxPackageState,
    parse_nginx_package_output,
)
from security_agent.inventory.discovery.runner import (
    CommandOutcome,
    CommandResult,
    DiscoveryCommand,
)


INSTALLED_STATUS = "install ok installed"
VALID_LISTING = (
    "adduser\t{status}\t3.118ubuntu5\n"
    "apt\t{status}\t2.4.8\n"
).format(status=INSTALLED_STATUS)


def _record(name, status, version):
    return "{}\t{}\t{}\n".format(name, status, version)


def _facts(**overrides):
    values = {
        "state": NginxPackageState.UNKNOWN,
        "reason": "empty_input",
        "package_version": None,
        "upstream_version": None,
    }
    values.update(overrides)
    return NginxPackageFacts(**values)


def test_installed_record_is_parsed_with_derived_upstream():
    content = VALID_LISTING + _record("nginx", INSTALLED_STATUS, "1.24.0-2ubuntu7")

    result = parse_nginx_package_output(content)

    assert result == NginxPackageFacts(
        state=NginxPackageState.INSTALLED,
        reason=None,
        package_version="1.24.0-2ubuntu7",
        upstream_version="1.24.0",
    )


def test_real_vps_nginx_record_derives_the_upstream_part():
    # Stage 6.6.2 VPS observation: the verified Ubuntu 26.04 host reported
    # the installed nginx package with this exact version string; the
    # Debian Policy 5.6.12 grammar resolves revision "1~resolute".
    content = _record("nginx", INSTALLED_STATUS, "1.30.9-1~resolute")

    result = parse_nginx_package_output(content)

    assert result == NginxPackageFacts(
        state=NginxPackageState.INSTALLED,
        reason=None,
        package_version="1.30.9-1~resolute",
        upstream_version="1.30.9",
    )


def test_held_installed_record_is_installed_and_preserves_the_version():
    content = _record("nginx", "hold ok installed", "1.18.6-1ubuntu1.8")

    result = parse_nginx_package_output(content)

    assert result.state is NginxPackageState.INSTALLED
    assert result.package_version == "1.18.6-1ubuntu1.8"
    assert result.upstream_version == "1.18.6"


@pytest.mark.parametrize(
    "status",
    [
        "deinstall ok config-files",
        "purge ok config-files",
        "remove ok config-files",
    ],
)
def test_config_files_records_are_not_installed(status):
    content = VALID_LISTING + _record("nginx", status, "1.24.0-2ubuntu7")

    result = parse_nginx_package_output(content)

    assert result == _facts(
        state=NginxPackageState.NOT_INSTALLED,
        reason="explicit_not_installed_status",
    )


@pytest.mark.parametrize(
    "status",
    [
        "purge ok not-installed",
        "deinstall ok not-installed",
    ],
)
def test_explicit_not_installed_records_are_not_installed(status):
    content = _record("nginx", status, "")

    result = parse_nginx_package_output(content)

    assert result == _facts(
        state=NginxPackageState.NOT_INSTALLED,
        reason="explicit_not_installed_status",
    )


@pytest.mark.parametrize(
    "status",
    [
        "install ok unpacked",
        "install ok half-installed",
        "install ok triggers-pending",
        "install ok pending-unpack",
        "install ok trigger-pending",
        "deinstall ok unpacked",
        "hold ok unpacked",
    ],
)
def test_partial_and_transitional_states_are_unknown(status):
    content = _record("nginx", status, "1.24.0-2ubuntu7")

    result = parse_nginx_package_output(content)

    assert result == _facts(
        state=NginxPackageState.UNKNOWN,
        reason="unconfirmed_package_state",
    )


def test_unknown_want_is_never_non_installed_evidence():
    # Regression: ``unknown ok not-installed`` must stay UNKNOWN; a
    # ``unknown`` want does not confirm absence in either direction.
    content = _record("nginx", "unknown ok not-installed", "")

    result = parse_nginx_package_output(content)

    assert result == _facts(
        state=NginxPackageState.UNKNOWN, reason="unconfirmed_package_state"
    )


@pytest.mark.parametrize(
    "status",
    [
        "install ok not-installed",
        "install ok config-files",
        "purge ok installed",
        "hold ok config-files",
        "unknown ok installed",
        "deinstall ok installed",
        "unknown ok config-files",
    ],
)
def test_contradictory_status_combinations_are_unknown(status):
    content = _record("nginx", status, "1.24.0-2ubuntu7")

    result = parse_nginx_package_output(content)

    assert result == _facts(
        state=NginxPackageState.UNKNOWN,
        reason="unconfirmed_package_state",
    )


@pytest.mark.parametrize(
    "status",
    [
        "bogus",
        "install installed",
        "install ok",
        "",
        "INSTALL OK INSTALLED",
        "install ok installed extra",
        "ok installed",
    ],
)
def test_malformed_statuses_are_unknown(status):
    content = _record("nginx", status, "1.24.0-2ubuntu7")

    result = parse_nginx_package_output(content)

    assert result == _facts(
        state=NginxPackageState.UNKNOWN, reason="malformed_status"
    )


def test_duplicate_nginx_records_are_unknown():
    cases = [
        _record("nginx", INSTALLED_STATUS, "1.24.0-2ubuntu7")
        + _record("nginx", INSTALLED_STATUS, "1.24.0-2ubuntu7"),
        _record("nginx", INSTALLED_STATUS, "1.24.0-2ubuntu7")
        + _record("nginx", "deinstall ok config-files", "1.18.6-1ubuntu1.8"),
        _record("nginx", "purge ok not-installed", "")
        + _record("nginx", "purge ok not-installed", ""),
    ]

    for content in cases:
        result = parse_nginx_package_output(content)

        assert result == _facts(
            state=NginxPackageState.UNKNOWN, reason="duplicate_nginx_records"
        )


def test_variant_packages_never_match_the_nginx_alias():
    content = (
        _record("nginx-full", INSTALLED_STATUS, "1.24.0-2ubuntu7")
        + _record("nginx-core", INSTALLED_STATUS, "1.24.0-2ubuntu7")
        + _record("nginx-rtmp-module", INSTALLED_STATUS, "1.0-1")
    )

    result = parse_nginx_package_output(content)

    assert result == _facts(
        state=NginxPackageState.NOT_INSTALLED,
        reason="no_nginx_record_in_listing",
    )


def test_package_name_match_is_exact_and_case_sensitive():
    content = (
        "Nginx\t{}\t1.24.0-2ubuntu7\n".format(INSTALLED_STATUS)
        + _record("nginxing", INSTALLED_STATUS, "1.0-1")
        + _record("nginx-rtmp", INSTALLED_STATUS, "1.0-1")
    )

    result = parse_nginx_package_output(content)

    assert result.state is NginxPackageState.NOT_INSTALLED
    assert result.reason == "no_nginx_record_in_listing"


def test_upper_case_name_only_listing_has_no_valid_records():
    content = "Nginx\t{}\t1.24.0-2ubuntu7\n".format(INSTALLED_STATUS)

    result = parse_nginx_package_output(content)

    assert result == _facts(state=NginxPackageState.UNKNOWN, reason="no_valid_records")


def test_empty_input_is_unknown_and_never_absence():
    result = parse_nginx_package_output("")

    assert result == _facts(state=NginxPackageState.UNKNOWN, reason="empty_input")


def test_whitespace_only_input_is_unknown():
    result = parse_nginx_package_output("  \n\t\n")

    assert result.state is NginxPackageState.UNKNOWN
    assert result.reason == "empty_input"


def test_listing_without_valid_records_is_unknown():
    content = "Desired=Unknown/Install/Remove/Purge/Held\nnot a listing line\n"

    result = parse_nginx_package_output(content)

    assert result == _facts(state=NginxPackageState.UNKNOWN, reason="no_valid_records")


def test_legacy_two_field_listing_is_unknown_not_absence():
    # Stage 6.3 two-field output must never be read as an absence under
    # the Stage 6.4 status-aware contract.
    content = "adduser\t3.118ubuntu5\napt\t2.4.8\n"

    result = parse_nginx_package_output(content)

    assert result == _facts(state=NginxPackageState.UNKNOWN, reason="no_valid_records")


def test_nginx_record_missing_its_status_field_is_ambiguous():
    content = VALID_LISTING + "nginx\t1.24.0-2ubuntu7\n"

    result = parse_nginx_package_output(content)

    assert result == _facts(
        state=NginxPackageState.UNKNOWN, reason="ambiguous_nginx_record"
    )


@pytest.mark.parametrize(
    "nginx_line",
    [
        "nginx",
        "nginx ",
        "nginx\tinstall ok installed",
        "nginx\tinstall ok installed\t1.24.0-2ubuntu7\textra",
    ],
)
def test_unclassifiable_nginx_shaped_lines_fail_closed(nginx_line):
    content = VALID_LISTING + nginx_line + "\n"

    result = parse_nginx_package_output(content)

    assert result == _facts(
        state=NginxPackageState.UNKNOWN, reason="ambiguous_nginx_record"
    )


def test_installed_record_without_version_is_unknown():
    for version in ("", "   "):
        content = _record("nginx", INSTALLED_STATUS, version)

        result = parse_nginx_package_output(content)

        assert result == _facts(
            state=NginxPackageState.UNKNOWN,
            reason="installed_record_without_version",
        )


@pytest.mark.parametrize(
    "version, upstream",
    [
        ("1.24.0-2ubuntu7", "1.24.0"),
        ("1.18.6-1ubuntu1.8", "1.18.6"),
        ("1.24.0", "1.24.0"),
        ("1:1.18.6-1ubuntu1.8", "1.18.6"),
        ("2:1.0-1", "1.0"),
        ("1.24.0-2ubuntu7.1", "1.24.0"),
        ("1.0-2-3", "1.0-2"),
    ],
)
def test_unambiguous_debian_versions_derive_the_upstream_part(version, upstream):
    content = _record("nginx", INSTALLED_STATUS, version)

    result = parse_nginx_package_output(content)

    assert result.state is NginxPackageState.INSTALLED
    assert result.package_version == version
    assert result.upstream_version == upstream


@pytest.mark.parametrize(
    "version",
    [
        "abc-1",
        "-1",
        "1.0-",
        "1.0-1!",
        "x:1.0-1",
        "1:x1.0-1",
        "99999999999:1.0-1",
        "1.0:",
    ],
)
def test_ambiguous_versions_keep_the_package_but_do_not_derive_upstream(version):
    content = _record("nginx", INSTALLED_STATUS, version)

    result = parse_nginx_package_output(content)

    assert result.state is NginxPackageState.INSTALLED
    assert result.package_version == version
    assert result.upstream_version is None


def test_valid_nginx_record_survives_unrelated_malformed_lines():
    content = "garbage line\n" + _record("nginx", INSTALLED_STATUS, "1.24.0-2ubuntu7") + "more garbage\t\n"

    result = parse_nginx_package_output(content)

    assert result.state is NginxPackageState.INSTALLED
    assert result.package_version == "1.24.0-2ubuntu7"


def test_crlf_listings_are_parsed():
    content = "adduser\t{}\t3.118ubuntu5\r\nnginx\t{}\t1.24.0-2ubuntu7\r\n".format(
        INSTALLED_STATUS, INSTALLED_STATUS
    )

    result = parse_nginx_package_output(content)

    assert result.state is NginxPackageState.INSTALLED
    assert result.package_version == "1.24.0-2ubuntu7"


def test_parsing_is_deterministic_and_side_effect_free():
    content = VALID_LISTING + _record("nginx", INSTALLED_STATUS, "1.24.0-2ubuntu7")

    first = parse_nginx_package_output(content)
    second = parse_nginx_package_output(content)

    assert first == second
    assert hash(first) == hash(second)


def test_non_string_content_is_rejected():
    with pytest.raises(TypeError, match="content must be a string"):
        parse_nginx_package_output(None)


def test_state_has_exact_values():
    assert frozenset(state.value for state in NginxPackageState) == {
        "installed",
        "not_installed",
        "unknown",
    }
    assert NGINX_PACKAGE_NAME == "nginx"


def test_installed_requires_version_and_forbids_reason():
    with pytest.raises(ValueError, match="INSTALLED results must carry"):
        NginxPackageFacts(
            state=NginxPackageState.INSTALLED,
            reason=None,
            package_version=None,
            upstream_version=None,
        )

    with pytest.raises(ValueError, match="INSTALLED results must not carry"):
        NginxPackageFacts(
            state=NginxPackageState.INSTALLED,
            reason="something",
            package_version="1.24.0-2ubuntu7",
            upstream_version=None,
        )


def test_negative_results_require_reason_and_forbid_package_fields():
    with pytest.raises(ValueError, match="must carry an explicit reason"):
        NginxPackageFacts(
            state=NginxPackageState.NOT_INSTALLED,
            reason=None,
            package_version=None,
            upstream_version=None,
        )

    with pytest.raises(ValueError, match="must be omitted"):
        NginxPackageFacts(
            state=NginxPackageState.UNKNOWN,
            reason="empty_input",
            package_version="1.24.0",
            upstream_version=None,
        )


def test_result_fields_reject_wrong_types_and_blank_values():
    with pytest.raises(TypeError, match="package_version must be a non-empty"):
        NginxPackageFacts(
            state=NginxPackageState.INSTALLED,
            reason=None,
            package_version="  ",
            upstream_version=None,
        )

    with pytest.raises(TypeError, match="state must be an NginxPackageState"):
        NginxPackageFacts(
            state="installed",
            reason=None,
            package_version="1.24.0",
            upstream_version=None,
        )


def test_result_is_immutable():
    result = NginxPackageFacts(
        state=NginxPackageState.INSTALLED,
        reason=None,
        package_version="1.24.0-2ubuntu7",
        upstream_version="1.24.0",
    )

    with pytest.raises(dataclasses.FrozenInstanceError):
        result.package_version = "other"


def test_parser_is_independent_of_the_command_runner():
    # The parser accepts plain strings only; a runner CommandResult is not
    # an input, and discovery wiring (a later stage) owns the mapping.
    command_result = CommandResult(
        command=DiscoveryCommand.INSTALLED_PACKAGES,
        outcome=CommandOutcome.SUCCESS,
        exit_code=0,
        stdout="nginx\tinstall ok installed\t1.24.0-2ubuntu7\n",
        stderr="",
        stdout_truncated=False,
        stderr_truncated=False,
    )

    with pytest.raises(TypeError, match="content must be a string"):
        parse_nginx_package_output(command_result)