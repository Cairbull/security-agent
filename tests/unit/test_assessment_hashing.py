from datetime import date, datetime, timezone
from decimal import Decimal
from enum import StrEnum
from uuid import UUID

import pytest

from security_agent.assessment.exceptions import AssessmentHashError
from security_agent.assessment.hashing import CanonicalJSON


class ExampleValue(StrEnum):
    READY = "ready"


def test_canonical_json_sorts_keys_preserves_unicode_and_compacts():
    assert CanonicalJSON.dumps({"z": [2, "é"], "a": True}) == '{"a":true,"z":[2,"é"]}'
    assert CanonicalJSON.bytes({"ключ": "значение"}).decode("utf-8") == '{"ключ":"значение"}'


def test_canonical_json_normalizes_datetime_date_uuid_enum_and_decimal():
    value = {
        "datetime": datetime(2026, 1, 1, tzinfo=timezone.utc),
        "date": date(2026, 1, 2),
        "uuid": UUID("12345678-1234-5678-1234-567812345678"),
        "enum": ExampleValue.READY,
        "decimal": Decimal("12.34000"),
        "precise_decimal": Decimal("123456789012345678901234567890.12345678901234567890"),
        "negative_zero": Decimal("-0.000"),
    }
    assert CanonicalJSON.normalize(value) == {
        "datetime": "2026-01-01T00:00:00.000000Z",
        "date": "2026-01-02",
        "uuid": "12345678-1234-5678-1234-567812345678",
        "enum": "ready",
        "decimal": "12.34",
        "precise_decimal": "123456789012345678901234567890.1234567890123456789",
        "negative_zero": "0",
    }


@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf"), Decimal("NaN"), Decimal("Infinity")])
def test_canonical_json_rejects_non_finite_numbers(value):
    with pytest.raises(AssessmentHashError):
        CanonicalJSON.dumps(value)


def test_canonical_json_rejects_naive_datetime_non_string_keys_cycles_and_unknown_types():
    with pytest.raises(AssessmentHashError, match="timezone-aware"):
        CanonicalJSON.dumps(datetime(2026, 1, 1))
    with pytest.raises(AssessmentHashError, match="keys must be strings"):
        CanonicalJSON.dumps({1: "bad"})
    cyclic = []
    cyclic.append(cyclic)
    with pytest.raises(AssessmentHashError, match="cycles"):
        CanonicalJSON.dumps(cyclic)
    with pytest.raises(AssessmentHashError, match="Unsupported"):
        CanonicalJSON.dumps(object())


def test_canonical_json_digest_is_sha256_of_canonical_utf8_bytes():
    import hashlib

    payload = CanonicalJSON.bytes({"x": 1})
    assert CanonicalJSON.digest({"x": 1}) == hashlib.sha256(payload).hexdigest()
