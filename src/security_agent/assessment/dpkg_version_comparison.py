"""Debian package version ordering compatible with dpkg.

Implements the epoch/upstream/revision rules from Debian Policy 5.6.12 and
dpkg's version comparison algorithm. The comparator is deliberately strict:
versions that dpkg only warns about (for example an upstream version that
does not start with a digit, or characters outside the Debian Policy set)
are reported as INVALID_VERSION so ambiguous input never produces an ordering.
"""

from dataclasses import dataclass

from security_agent.assessment.version_comparison import (
    VersionComparisonOutcome,
    VersionComparisonReason,
    VersionComparisonResult,
    VersionValue,
)

DPKG_VERSION_SCHEME = "dpkg"

_EPOCH_MAX = 2**31 - 1
_UPSTREAM_EXTRA_CHARACTERS = ".+-:~"
_REVISION_EXTRA_CHARACTERS = ".+~"
_ASCII_WHITESPACE = " \t\n\r\v\f"


@dataclass(frozen=True)
class _DebianVersion:
    epoch: int
    upstream: str
    revision: str


class DpkgVersionComparator:
    """Compare Debian package versions using dpkg ordering."""

    scheme = DPKG_VERSION_SCHEME

    def compare(
        self, left: VersionValue, right: VersionValue
    ) -> VersionComparisonResult:
        if left.scheme != self.scheme or right.scheme != self.scheme:
            return VersionComparisonResult(
                VersionComparisonOutcome.UNSUPPORTED,
                VersionComparisonReason.UNSUPPORTED_SCHEME,
                "The dpkg comparator only compares '{}' versions.".format(self.scheme),
            )

        left_version = _parse_version(left.value)
        if left_version is None:
            return _invalid_version_result("Left")
        right_version = _parse_version(right.value)
        if right_version is None:
            return _invalid_version_result("Right")

        ordering = _compare_parsed_versions(left_version, right_version)
        if ordering < 0:
            return VersionComparisonResult(
                VersionComparisonOutcome.LESS,
                None,
                "Left version sorts before right version under Debian ordering.",
            )
        if ordering > 0:
            return VersionComparisonResult(
                VersionComparisonOutcome.GREATER,
                None,
                "Left version sorts after right version under Debian ordering.",
            )
        return VersionComparisonResult(
            VersionComparisonOutcome.EQUAL,
            None,
            "Left version sorts equal to right version under Debian ordering.",
        )


def _invalid_version_result(side: str) -> VersionComparisonResult:
    return VersionComparisonResult(
        VersionComparisonOutcome.UNSUPPORTED,
        VersionComparisonReason.INVALID_VERSION,
        "{} version is not a valid Debian version.".format(side),
    )


def _parse_version(text: str) -> _DebianVersion | None:
    version = text.strip(_ASCII_WHITESPACE)
    if not version:
        return None

    epoch = 0
    epoch_separator = version.find(":")
    if epoch_separator != -1:
        epoch_text = version[:epoch_separator]
        if not epoch_text or not _is_ascii_digits(epoch_text):
            return None
        epoch = int(epoch_text)
        if epoch > _EPOCH_MAX:
            return None
        version = version[epoch_separator + 1 :]

    revision_separator = version.rfind("-")
    if revision_separator == -1:
        upstream = version
        revision = ""
    else:
        upstream = version[:revision_separator]
        revision = version[revision_separator + 1 :]
        if not revision:
            return None

    if not _is_valid_upstream(upstream):
        return None
    if revision and not _is_valid_revision(revision):
        return None

    return _DebianVersion(epoch=epoch, upstream=upstream, revision=revision)


def _is_valid_upstream(value: str) -> bool:
    if not value or not _is_ascii_digit(value[0]):
        return False
    return all(
        _is_ascii_digit(character)
        or _is_ascii_alpha(character)
        or character in _UPSTREAM_EXTRA_CHARACTERS
        for character in value
    )


def _is_valid_revision(value: str) -> bool:
    return all(
        _is_ascii_digit(character)
        or _is_ascii_alpha(character)
        or character in _REVISION_EXTRA_CHARACTERS
        for character in value
    )


def _is_ascii_digits(value: str) -> bool:
    return bool(value) and all(_is_ascii_digit(character) for character in value)


def _is_ascii_digit(character: str) -> bool:
    return "0" <= character <= "9"


def _is_ascii_alpha(character: str) -> bool:
    return "a" <= character <= "z" or "A" <= character <= "Z"


def _compare_parsed_versions(left: _DebianVersion, right: _DebianVersion) -> int:
    if left.epoch != right.epoch:
        return -1 if left.epoch < right.epoch else 1

    upstream_ordering = _compare_version_parts(left.upstream, right.upstream)
    if upstream_ordering != 0:
        return upstream_ordering
    return _compare_version_parts(left.revision, right.revision)


def _compare_version_parts(left: str, right: str) -> int:
    """Port of dpkg's ``verrevcmp`` for one upstream part or revision."""

    left_index = 0
    right_index = 0
    left_length = len(left)
    right_length = len(right)

    while left_index < left_length or right_index < right_length:
        first_difference = 0

        while (
            left_index < left_length and not _is_ascii_digit(left[left_index])
        ) or (
            right_index < right_length and not _is_ascii_digit(right[right_index])
        ):
            left_order = (
                _character_order(left[left_index]) if left_index < left_length else 0
            )
            right_order = (
                _character_order(right[right_index]) if right_index < right_length else 0
            )
            if left_order != right_order:
                return -1 if left_order < right_order else 1
            left_index += 1
            right_index += 1

        while left_index < left_length and left[left_index] == "0":
            left_index += 1
        while right_index < right_length and right[right_index] == "0":
            right_index += 1

        while (
            left_index < left_length
            and right_index < right_length
            and _is_ascii_digit(left[left_index])
            and _is_ascii_digit(right[right_index])
        ):
            if first_difference == 0:
                first_difference = ord(left[left_index]) - ord(right[right_index])
            left_index += 1
            right_index += 1

        if left_index < left_length and _is_ascii_digit(left[left_index]):
            return 1
        if right_index < right_length and _is_ascii_digit(right[right_index]):
            return -1
        if first_difference != 0:
            return -1 if first_difference < 0 else 1

    return 0


def _character_order(character: str) -> int:
    if _is_ascii_digit(character):
        return 0
    if _is_ascii_alpha(character):
        return ord(character)
    if character == "~":
        return -1
    return ord(character) + 256


__all__ = ["DPKG_VERSION_SCHEME", "DpkgVersionComparator"]
