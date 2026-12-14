"""Deterministic parser for /etc/os-release content.

Stage 6.3 building block: pure string parsing. The parser never reads
files and never invokes the CommandRunner; discovery wiring supplies the
content captured by the Stage 6.2 ``os_release`` probe. The required
fields are ``ID``, ``VERSION_ID`` and ``VERSION_CODENAME``. Missing or
invalid required fields produce an explicit INCOMPLETE result listing the
missing keys; present values are preserved verbatim and are never
guessed. Ubuntu identity is normalized case-insensitively for recognition
only; source values stay untouched.

Value syntax follows the os-release shell-variable fragment conventions:
single- and double-quoted values (double quotes support ``\\\\`` and
``\\"`` escapes and nothing else), unquoted single-token values, ``#``
comments and blank lines. Malformed lines are skipped safely and can
never produce values; content after an unquoted value is malformed.
Duplicate keys resolve last-wins, matching shell reassignment semantics.

Downstream mapping (not performed here): ``ID`` -> Inventory
``distribution_name``, ``VERSION_ID`` -> ``distribution_version``,
``VERSION_CODENAME`` -> ``distribution_codename``.
"""

import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Final

OS_RELEASE_REQUIRED_KEYS: Final = ("ID", "VERSION_ID", "VERSION_CODENAME")

_KEY_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_UBUNTU_ID = "ubuntu"


class OsReleaseParseStatus(StrEnum):
    """Parsing outcome of one os-release content string."""

    PARSED = "parsed"
    INCOMPLETE = "incomplete"


class OsReleaseIdentity(StrEnum):
    """Normalized distribution identity recognized from ``ID``."""

    UBUNTU = "ubuntu"
    NOT_UBUNTU = "not_ubuntu"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class OsReleaseFacts:
    """Immutable facts parsed from one os-release content string.

    Field values are ``None`` exactly for the keys listed in
    ``missing_fields``; an INCOMPLETE result never substitutes guesses.
    """

    status: OsReleaseParseStatus
    identity: OsReleaseIdentity
    distribution_id: str | None
    version_id: str | None
    codename: str | None
    missing_fields: tuple[str, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.status, OsReleaseParseStatus):
            raise TypeError("status must be an OsReleaseParseStatus.")
        if not isinstance(self.identity, OsReleaseIdentity):
            raise TypeError("identity must be an OsReleaseIdentity.")
        for field_name in ("distribution_id", "version_id", "codename"):
            value = getattr(self, field_name)
            if value is not None and (not isinstance(value, str) or not value.strip()):
                raise TypeError(
                    "{} must be a non-empty string or None.".format(field_name)
                )
        self._validate_missing_fields()
        self._validate_identity()

    def _validate_missing_fields(self) -> None:
        if (
            not isinstance(self.missing_fields, tuple)
            or not all(isinstance(field, str) for field in self.missing_fields)
        ):
            raise TypeError("missing_fields must be a tuple of strings.")
        if len(set(self.missing_fields)) != len(self.missing_fields):
            raise ValueError("missing_fields must not contain duplicates.")
        if any(field not in OS_RELEASE_REQUIRED_KEYS for field in self.missing_fields):
            raise ValueError(
                "missing_fields may only name os-release required keys."
            )
        ordered = tuple(
            field for field in OS_RELEASE_REQUIRED_KEYS if field in self.missing_fields
        )
        if ordered != self.missing_fields:
            raise ValueError("missing_fields must follow the required-key order.")
        values = {
            "ID": self.distribution_id,
            "VERSION_ID": self.version_id,
            "VERSION_CODENAME": self.codename,
        }
        for key in OS_RELEASE_REQUIRED_KEYS:
            if (values[key] is None) != (key in self.missing_fields):
                raise ValueError(
                    "missing_fields must match exactly the missing required fields."
                )
        if self.status is OsReleaseParseStatus.PARSED and self.missing_fields:
            raise ValueError("PARSED results must not list missing fields.")
        if self.status is OsReleaseParseStatus.INCOMPLETE and not self.missing_fields:
            raise ValueError("INCOMPLETE results must list missing fields.")

    def _validate_identity(self) -> None:
        if self.distribution_id is None:
            expected = OsReleaseIdentity.UNKNOWN
        elif self.distribution_id.strip().casefold() == _UBUNTU_ID:
            expected = OsReleaseIdentity.UBUNTU
        else:
            expected = OsReleaseIdentity.NOT_UBUNTU
        if self.identity is not expected:
            raise ValueError("identity must match the parsed distribution ID.")


def parse_os_release(content: str) -> OsReleaseFacts:
    """Parse os-release content into explicit, never-guessed facts."""
    if not isinstance(content, str):
        raise TypeError("content must be a string.")
    assignments = _parse_assignments(content)
    values: dict[str, str | None] = {}
    missing: list[str] = []
    for key in OS_RELEASE_REQUIRED_KEYS:
        value = assignments.get(key)
        if value is None or not value.strip():
            missing.append(key)
            values[key] = None
        else:
            values[key] = value
    distribution_id = values["ID"]
    if distribution_id is None:
        identity = OsReleaseIdentity.UNKNOWN
    elif distribution_id.strip().casefold() == _UBUNTU_ID:
        identity = OsReleaseIdentity.UBUNTU
    else:
        identity = OsReleaseIdentity.NOT_UBUNTU
    status = (
        OsReleaseParseStatus.PARSED
        if not missing
        else OsReleaseParseStatus.INCOMPLETE
    )
    return OsReleaseFacts(
        status=status,
        identity=identity,
        distribution_id=distribution_id,
        version_id=values["VERSION_ID"],
        codename=values["VERSION_CODENAME"],
        missing_fields=tuple(missing),
    )


def _parse_assignments(content: str) -> dict[str, str]:
    values: dict[str, str] = {}
    text = content.removeprefix("\ufeff")
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            continue
        key, _, rest = line.partition("=")
        key = key.strip()
        if not _KEY_PATTERN.match(key):
            continue
        value = _parse_value(rest.strip())
        if value is None:
            continue
        values[key] = value
    return values


def _parse_value(text: str) -> str | None:
    if not text:
        return None
    first = text[0]
    if first == '"' or first == "'":
        return _parse_quoted(text, first)
    if any(character.isspace() for character in text):
        # An unquoted multi-token value is not a valid shell assignment;
        # the line is malformed and must never produce a value.
        return None
    return text


def _parse_quoted(text: str, quote: str) -> str | None:
    result: list[str] = []
    index = 1
    length = len(text)
    while index < length:
        character = text[index]
        if character == "\\" and quote == '"':
            index += 1
            if index >= length:
                return None
            escaped = text[index]
            if escaped not in ("\\", '"'):
                # Unsupported escapes are ambiguous; fail closed.
                return None
            result.append(escaped)
            index += 1
            continue
        if character == quote:
            if text[index + 1 :].strip():
                # Content after the closing quote is ambiguous.
                return None
            return "".join(result)
        result.append(character)
        index += 1
    return None


__all__ = [
    "OS_RELEASE_REQUIRED_KEYS",
    "OsReleaseFacts",
    "OsReleaseIdentity",
    "OsReleaseParseStatus",
    "parse_os_release",
]