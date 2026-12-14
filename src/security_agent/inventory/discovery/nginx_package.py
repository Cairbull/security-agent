"""Status-aware parser for dpkg-query package listings (nginx discovery).

Stage 6.3/6.4 building block: pure string parsing. The parser never
invokes the CommandRunner, never runs subprocesses and never reads files.
The expected input is one record per line in the shape produced by the
Stage 6.4 ``installed_packages`` probe:
``<package><TAB><status><TAB><version>`` where ``<status>`` is the dpkg
status triple ``<want> ok <state>`` (for example ``install ok installed``).

Evidence rules (fail closed, never guess):

- ``INSTALLED`` requires the exact package name ``nginx`` and a status of
  ``install ok installed`` or ``hold ok installed`` plus a non-empty
  version; the version is preserved verbatim.
- ``NOT_INSTALLED`` requires either an explicit non-installed record
  (``deinstall``, ``purge`` or ``remove`` want with a ``not-installed`` or
  ``config-files`` state, for example ``deinstall ok config-files`` or
  ``purge ok not-installed``) or a valid listing containing no ``nginx``
  record. An ``unknown`` want is never non-installed evidence:
  ``unknown ok not-installed`` stays UNKNOWN. Variant packages
  (nginx-full, nginx-core, ...) are separate packages and never match.
- ``UNKNOWN`` covers empty input, listings without any valid record,
  malformed or missing statuses, transitional or contradictory states
  (for example ``install ok unpacked`` or ``purge ok installed``),
  installed records without a version, duplicate ``nginx`` records, and
  malformed lines whose first field is ``nginx`` (such a line may hide a
  record the parser cannot classify).

Parser precondition (wiring contract): a missing nginx record means
``NOT_INSTALLED`` only when the caller has verified successful, complete,
untruncated output (``CommandResult.outcome`` SUCCESS and no stream
truncation). A pure string parser cannot see command failure, timeout or
truncation; two-field legacy listings parse as ``UNKNOWN``
(``no_valid_records`` or ``ambiguous_nginx_record``), never as a wrong
conclusion.

Stage 6.6.3 scope note: the production ``installed_packages`` probe is
scoped to the exact ``nginx`` package, so real input is a single ``nginx``
record (any dpkg state) or a failed command whose output never reaches
this parser. The ``no_nginx_record_in_listing`` conclusion is retained for
robustness but is unreachable from the scoped probe.

The upstream Nginx version is derived only when the package version is a
valid Debian Policy 5.6.12 version — the same grammar the registered dpkg
comparator enforces (optional ``epoch:``, upstream before the last ``-``
when a revision exists). Otherwise ``upstream_version`` stays ``None``.
"""

import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Final

NGINX_PACKAGE_NAME: Final = "nginx"

# Debian Policy package-name grammar (lower-case letters, digits and
# hyphen/dot/plus separators). A name outside it makes the line malformed.
_PACKAGE_NAME_PATTERN = re.compile(r"^[a-z0-9][a-z0-9+.-]*$")

_EPOCH_MAX = 2**31 - 1
_UPSTREAM_EXTRA_CHARACTERS = ".+-:~"
_REVISION_EXTRA_CHARACTERS = ".+~"

# Exact (want, state) pairs that confirm an installed package.
_INSTALLED_STATUS_PAIRS: Final = frozenset(
    {("install", "installed"), ("hold", "installed")}
)
# Wants that, combined with a non-installed state, confirm absence. An
# ``unknown`` want is deliberately excluded: it is not installation
# evidence in either direction, so ``unknown ok not-installed`` stays
# UNKNOWN instead of confirming absence.
_NON_INSTALLED_WANTS: Final = frozenset({"deinstall", "purge", "remove"})
_NON_INSTALLED_STATES: Final = frozenset({"not-installed", "config-files"})


class NginxPackageState(StrEnum):
    """Classification of the nginx package evidence in one listing."""

    INSTALLED = "installed"
    NOT_INSTALLED = "not_installed"
    UNKNOWN = "unknown"


# Explicit reason codes carried by NOT_INSTALLED and UNKNOWN results.
REASON_EMPTY_INPUT = "empty_input"
REASON_NO_VALID_RECORDS = "no_valid_records"
REASON_NO_NGINX_RECORD_IN_LISTING = "no_nginx_record_in_listing"
REASON_AMBIGUOUS_NGINX_RECORD = "ambiguous_nginx_record"
REASON_DUPLICATE_NGINX_RECORDS = "duplicate_nginx_records"
REASON_MALFORMED_STATUS = "malformed_status"
REASON_UNCONFIRMED_PACKAGE_STATE = "unconfirmed_package_state"
REASON_INSTALLED_RECORD_WITHOUT_VERSION = "installed_record_without_version"
REASON_EXPLICIT_NOT_INSTALLED_STATUS = "explicit_not_installed_status"


@dataclass(frozen=True)
class NginxPackageFacts:
    """Immutable nginx package facts parsed from one dpkg-query listing.

    ``package_version`` and ``upstream_version`` are set only for
    ``INSTALLED`` results; ``upstream_version`` is set only when the
    package version is unambiguously a Debian version. NOT_INSTALLED and
    UNKNOWN results always carry an explicit reason.
    """

    state: NginxPackageState
    reason: str | None
    package_version: str | None
    upstream_version: str | None

    def __post_init__(self) -> None:
        if not isinstance(self.state, NginxPackageState):
            raise TypeError("state must be an NginxPackageState.")
        if self.reason is not None and (
            not isinstance(self.reason, str) or not self.reason.strip()
        ):
            raise TypeError("reason must be a non-empty string or None.")
        for field_name in ("package_version", "upstream_version"):
            value = getattr(self, field_name)
            if value is not None and (not isinstance(value, str) or not value.strip()):
                raise TypeError(
                    "{} must be a non-empty string or None.".format(field_name)
                )
        if self.state is NginxPackageState.INSTALLED:
            if self.reason is not None:
                raise ValueError("INSTALLED results must not carry a reason.")
            if self.package_version is None:
                raise ValueError("INSTALLED results must carry package_version.")
        else:
            if self.reason is None:
                raise ValueError(
                    "{} results must carry an explicit reason.".format(
                        self.state.value
                    )
                )
            if self.package_version is not None or self.upstream_version is not None:
                raise ValueError(
                    "Package fields must be omitted when the package is not "
                    "installed."
                )


def parse_nginx_package_output(content: str) -> NginxPackageFacts:
    """Classify the nginx package evidence in one status-aware listing.

    Only records with exactly three tab-separated fields and a valid
    package name count toward the listing; records of other packages are
    never inspected beyond that gate. See the module docstring for the
    caller precondition on completeness.
    """
    if not isinstance(content, str):
        raise TypeError("content must be a string.")
    if not content.strip():
        return _facts(NginxPackageState.UNKNOWN, REASON_EMPTY_INPUT)

    nginx_records: list[tuple[tuple[str, str] | None, str]] = []
    ambiguous = False
    valid_record_count = 0
    for line in content.splitlines():
        if not line.strip():
            continue
        fields = line.split("\t")
        if len(fields) != 3:
            if fields[0].strip() == NGINX_PACKAGE_NAME:
                # A line shaped like an nginx record but not classifiable
                # may hide real evidence; fail closed instead of ignoring it.
                ambiguous = True
            continue
        name = fields[0].strip()
        if not _PACKAGE_NAME_PATTERN.match(name):
            continue
        status = _parse_status(fields[1])
        version = fields[2].strip()
        valid_record_count += 1
        if name == NGINX_PACKAGE_NAME:
            nginx_records.append((status, version))

    if ambiguous:
        return _facts(NginxPackageState.UNKNOWN, REASON_AMBIGUOUS_NGINX_RECORD)
    if not nginx_records:
        if valid_record_count == 0:
            return _facts(NginxPackageState.UNKNOWN, REASON_NO_VALID_RECORDS)
        return _facts(
            NginxPackageState.NOT_INSTALLED,
            REASON_NO_NGINX_RECORD_IN_LISTING,
        )
    if len(nginx_records) > 1:
        return _facts(NginxPackageState.UNKNOWN, REASON_DUPLICATE_NGINX_RECORDS)

    status, version = nginx_records[0]
    if status is None:
        return _facts(NginxPackageState.UNKNOWN, REASON_MALFORMED_STATUS)
    want, state = status
    if (want, state) in _INSTALLED_STATUS_PAIRS:
        if not version:
            return _facts(
                NginxPackageState.UNKNOWN, REASON_INSTALLED_RECORD_WITHOUT_VERSION
            )
        return NginxPackageFacts(
            state=NginxPackageState.INSTALLED,
            reason=None,
            package_version=version,
            upstream_version=_derive_upstream_version(version),
        )
    if want in _NON_INSTALLED_WANTS and state in _NON_INSTALLED_STATES:
        return _facts(
            NginxPackageState.NOT_INSTALLED, REASON_EXPLICIT_NOT_INSTALLED_STATUS
        )
    return _facts(
        NginxPackageState.UNKNOWN, REASON_UNCONFIRMED_PACKAGE_STATE
    )


def _facts(state: NginxPackageState, reason: str) -> NginxPackageFacts:
    return NginxPackageFacts(
        state=state, reason=reason, package_version=None, upstream_version=None
    )


def _parse_status(text: str) -> tuple[str, str] | None:
    """Parse ``<want> ok <state>`` strictly; None when malformed."""
    parts = text.split()
    if len(parts) != 3 or parts[1] != "ok":
        return None
    return parts[0], parts[2]


def _derive_upstream_version(version: str) -> str | None:
    """Return the Debian Policy 5.6.12 upstream part, or None.

    Mirrors the grammar enforced by the registered dpkg comparator
    (assessment/dpkg_version_comparison.py): optional numeric epoch before
    the first ``:``, then upstream before the last ``-`` when a revision
    exists. Anything the grammar does not resolve unambiguously yields
    ``None``; the package version itself is preserved regardless.
    """
    text = version.strip()
    if not text:
        return None
    epoch_separator = text.find(":")
    if epoch_separator != -1:
        epoch_text = text[:epoch_separator]
        if not epoch_text or not _is_ascii_digits(epoch_text):
            return None
        if int(epoch_text) > _EPOCH_MAX:
            return None
        text = text[epoch_separator + 1 :]
    revision_separator = text.rfind("-")
    if revision_separator == -1:
        upstream = text
    else:
        upstream = text[:revision_separator]
        revision = text[revision_separator + 1 :]
        if not revision or not _is_valid_revision(revision):
            return None
    if not _is_valid_upstream(upstream):
        return None
    return upstream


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


__all__ = [
    "NGINX_PACKAGE_NAME",
    "NginxPackageFacts",
    "NginxPackageState",
    "REASON_AMBIGUOUS_NGINX_RECORD",
    "REASON_DUPLICATE_NGINX_RECORDS",
    "REASON_EMPTY_INPUT",
    "REASON_EXPLICIT_NOT_INSTALLED_STATUS",
    "REASON_INSTALLED_RECORD_WITHOUT_VERSION",
    "REASON_MALFORMED_STATUS",
    "REASON_NO_NGINX_RECORD_IN_LISTING",
    "REASON_NO_VALID_RECORDS",
    "REASON_UNCONFIRMED_PACKAGE_STATE",
    "parse_nginx_package_output",
]