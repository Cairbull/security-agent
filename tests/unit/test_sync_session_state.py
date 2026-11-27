from dataclasses import FrozenInstanceError
from datetime import datetime, timedelta, timezone
import json

import pytest

from security_agent.sync.session_state import (
    SESSION_FORMAT_VERSION,
    ActiveSyncSession,
    SyncSessionFormatError,
    deserialize_active_sync_session,
    serialize_active_sync_session,
)


NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


def _session(**overrides):
    values = {
        "version": SESSION_FORMAT_VERSION,
        "session_id": "session-1",
        "mode": "initial",
        "phase": "initial_history",
        "window_index": 0,
        "window_start": NOW,
        "window_end": NOW + timedelta(days=30),
        "created_at": NOW,
        "historical_start": NOW,
        "history_upper_bound": NOW + timedelta(days=30),
    }
    values.update(overrides)
    return ActiveSyncSession(**values)


def _json_payload(**overrides):
    payload = {
        "version": SESSION_FORMAT_VERSION,
        "session_id": "session-1",
        "mode": "initial",
        "phase": "initial_history",
        "window_index": 0,
        "window_start": "2026-01-01T00:00:00Z",
        "window_end": "2026-01-31T00:00:00Z",
        "created_at": "2026-01-01T00:00:00Z",
        "historical_start": "2026-01-01T00:00:00Z",
        "history_upper_bound": "2026-01-31T00:00:00Z",
        "catchup_start": None,
        "catchup_upper_bound": None,
        "target_watermark": None,
        "incremental_start": None,
        "incremental_overlap_days": None,
        "reconciliation_upper_bound": None,
        "reconciliation_start": None,
        "reconciliation_overlap_days": None,
    }
    payload.update(overrides)
    return payload


@pytest.mark.parametrize(
    "values",
    [
        {},
        {
            "mode": "initial",
            "phase": "initial_catchup",
            "historical_start": NOW,
            "history_upper_bound": NOW + timedelta(days=90),
            "catchup_start": NOW,
            "catchup_upper_bound": NOW + timedelta(days=100),
        },
        {
            "mode": "incremental",
            "phase": "incremental",
            "historical_start": None,
            "history_upper_bound": None,
            "target_watermark": NOW + timedelta(days=30),
            "incremental_start": NOW,
            "incremental_overlap_days": 7,
        },
        {
            "mode": "reconciliation",
            "phase": "reconciliation",
            "historical_start": None,
            "history_upper_bound": None,
            "reconciliation_start": NOW,
            "reconciliation_upper_bound": NOW + timedelta(days=30),
            "reconciliation_overlap_days": 7,
        },
    ],
)
def test_session_round_trips_each_supported_phase(values):
    session = _session(**values)

    decoded = deserialize_active_sync_session(serialize_active_sync_session(session))

    assert decoded == session


def test_serialization_is_deterministic_and_uses_canonical_utc_timestamps():
    offset = timezone(timedelta(hours=7))
    session = _session(
        window_start=datetime(2026, 1, 1, 7, tzinfo=offset),
        window_end=datetime(2026, 1, 31, 7, tzinfo=offset),
        created_at=datetime(2026, 1, 1, 7, tzinfo=offset),
        historical_start=datetime(2026, 1, 1, 7, tzinfo=offset),
        history_upper_bound=datetime(2026, 1, 31, 7, tzinfo=offset),
    )

    serialized = serialize_active_sync_session(session)
    assert serialized == serialize_active_sync_session(session)
    assert '"window_start":"2026-01-01T00:00:00.000000Z"' in serialized
    assert json.loads(serialized)["window_end"] == "2026-01-31T00:00:00.000000Z"


def test_full_snapshot_session_round_trips_without_date_windows():
    session = ActiveSyncSession(
        version=SESSION_FORMAT_VERSION,
        session_id="cisa-session",
        mode="full_snapshot",
        phase="full_snapshot",
        window_index=0,
        window_start=None,
        window_end=None,
        created_at=NOW,
    )

    decoded = deserialize_active_sync_session(serialize_active_sync_session(session))

    assert decoded == session
    assert session.window_start is None
    assert session.window_end is None


def test_incremental_serialization_is_deterministic_with_expanded_fields():
    session = _session(
        mode="incremental",
        phase="incremental",
        historical_start=None,
        history_upper_bound=None,
        target_watermark=NOW + timedelta(days=30),
        incremental_start=NOW,
        incremental_overlap_days=7,
    )

    serialized = serialize_active_sync_session(session)

    assert serialized == serialize_active_sync_session(session)
    assert json.loads(serialized)["incremental_start"] == "2026-01-01T00:00:00.000000Z"
    assert json.loads(serialized)["incremental_overlap_days"] == 7


def test_session_is_immutable():
    session = _session()

    with pytest.raises(FrozenInstanceError):
        session.phase = "incremental"


@pytest.mark.parametrize("payload", ["", "{", "[]", "null", "1"])
def test_deserializer_rejects_malformed_or_non_object_json(payload):
    with pytest.raises(SyncSessionFormatError):
        deserialize_active_sync_session(payload)


def test_deserializer_rejects_duplicate_keys():
    payload = serialize_active_sync_session(_session())
    duplicate = payload[:-1] + ',"mode":"initial"}'

    with pytest.raises(SyncSessionFormatError, match="duplicate"):
        deserialize_active_sync_session(duplicate)


@pytest.mark.parametrize(
    "mutation,match",
    [
        ({"version": 2}, "Unsupported"),
        ({"version": True}, "version"),
        ({"window_index": True}, "window_index"),
        ({"window_index": -1}, "window_index"),
        ({"window_index": 1.5}, "window_index"),
        ({"mode": "incremental"}, "phase"),
        ({"phase": "unknown"}, "phase"),
        ({"window_start": "2026-01-01T00:00:00"}, "timezone-aware"),
        ({"window_start": "bad-time"}, "ISO 8601"),
        ({"window_start": "2026-02-01T00:00:00Z"}, "window_start"),
        ({"window_end": "2026-05-02T00:00:00Z"}, "120 days"),
        ({"extra": "field"}, "unexpected"),
        ({"history_upper_bound": None}, "required"),
        ({"target_watermark": "2026-02-01T00:00:00Z"}, "not valid for phase"),
    ],
)
def test_deserializer_rejects_invalid_values(mutation, match):
    payload = _json_payload(**mutation)

    with pytest.raises(SyncSessionFormatError, match=match):
        deserialize_active_sync_session(json.dumps(payload))


@pytest.mark.parametrize(
    "missing",
    [
        "version",
        "window_index",
        "created_at",
        "incremental_start",
        "incremental_overlap_days",
    ],
)
def test_deserializer_rejects_missing_fields(missing):
    payload = _json_payload()
    del payload[missing]

    with pytest.raises(SyncSessionFormatError, match="missing fields"):
        deserialize_active_sync_session(json.dumps(payload))


@pytest.mark.parametrize(
    "overrides,match",
    [
        ({"mode": "incremental", "phase": "initial_history"}, "phase"),
        (
            {"mode": "incremental", "phase": "incremental"},
            "incremental_start",
        ),
        (
            {"mode": "reconciliation", "phase": "reconciliation"},
            "reconciliation_start",
        ),
        (
            {
                "mode": "initial",
                "phase": "initial_catchup",
                "catchup_start": NOW,
                "catchup_upper_bound": None,
            },
            "catchup_upper_bound",
        ),
        (
            {
                "mode": "incremental",
                "phase": "incremental",
                "target_watermark": NOW + timedelta(days=30),
                "incremental_start": NOW,
                "incremental_overlap_days": 7,
                "history_upper_bound": NOW + timedelta(days=30),
            },
            "not valid for phase",
        ),
    ],
)
def test_constructor_enforces_phase_specific_fields(overrides, match):
    with pytest.raises(SyncSessionFormatError, match=match):
        _session(**overrides)


@pytest.mark.parametrize(
    "value",
    [
        datetime(2026, 1, 1),
        "2026-01-01T00:00:00",
    ],
)
def test_session_rejects_naive_timestamps(value):
    if isinstance(value, datetime):
        with pytest.raises(SyncSessionFormatError, match="timezone-aware"):
            _session(window_start=value)
    else:
        payload = _json_payload(window_start=value)
        with pytest.raises(SyncSessionFormatError, match="timezone-aware"):
            deserialize_active_sync_session(json.dumps(payload))


def test_deserializer_normalizes_aware_timestamp_offsets_to_utc():
    payload = _json_payload(
        window_start="2026-01-01T07:00:00+07:00",
        window_end="2026-01-31T07:00:00+07:00",
        historical_start="2026-01-01T07:00:00+07:00",
        history_upper_bound="2026-01-31T07:00:00+07:00",
    )

    session = deserialize_active_sync_session(json.dumps(payload))

    assert session.window_start == NOW
    assert session.window_start.utcoffset() == timedelta(0)


def test_constructor_rejects_invalid_indexes_and_reversed_phase_bounds():
    with pytest.raises(SyncSessionFormatError, match="window_index"):
        _session(window_index=True)
    with pytest.raises(SyncSessionFormatError, match="historical_start"):
        _session(
            historical_start=NOW + timedelta(days=31),
            history_upper_bound=NOW + timedelta(days=30),
        )


@pytest.mark.parametrize(
    "overrides,match",
    [
        ({"window_start": NOW - timedelta(days=1)}, "precedes"),
        ({"window_end": NOW + timedelta(days=31)}, "exceeds"),
        (
            {
                "mode": "initial",
                "phase": "initial_catchup",
                "catchup_start": NOW + timedelta(days=1),
                "catchup_upper_bound": NOW + timedelta(days=40),
                "window_start": NOW + timedelta(days=1),
            },
            "creation time",
        ),
    ],
)
def test_session_rejects_current_window_outside_fixed_phase(overrides, match):
    if overrides.get("phase") == "initial_catchup":
        overrides = {
            "historical_start": NOW,
            "history_upper_bound": NOW + timedelta(days=100),
            **overrides,
        }
    with pytest.raises(SyncSessionFormatError, match=match):
        _session(**overrides)


def test_deserializer_rejects_invalid_reconciliation_overlap():
    payload = _json_payload(
        mode="reconciliation",
        phase="reconciliation",
        historical_start=None,
        history_upper_bound=None,
        reconciliation_start=NOW.isoformat().replace("+00:00", "Z"),
        reconciliation_upper_bound=(NOW + timedelta(days=30)).isoformat().replace(
            "+00:00", "Z"
        ),
        reconciliation_overlap_days=True,
    )

    with pytest.raises(SyncSessionFormatError, match="reconciliation_overlap_days"):
        deserialize_active_sync_session(json.dumps(payload))


def _incremental_payload(**overrides):
    values = _json_payload(
        mode="incremental",
        phase="incremental",
        historical_start=None,
        history_upper_bound=None,
        target_watermark="2026-01-31T00:00:00Z",
        incremental_start="2026-01-01T00:00:00Z",
        incremental_overlap_days=7,
    )
    values.update(overrides)
    return values


def test_incremental_session_round_trips():
    session = _session(
        mode="incremental",
        phase="incremental",
        historical_start=None,
        history_upper_bound=None,
        target_watermark=NOW + timedelta(days=30),
        incremental_start=NOW,
        incremental_overlap_days=7,
    )

    assert deserialize_active_sync_session(
        serialize_active_sync_session(session)
    ) == session


def test_incremental_fields_are_rejected_in_non_incremental_phase():
    with pytest.raises(SyncSessionFormatError, match="not valid for phase"):
        _session(incremental_start=NOW, incremental_overlap_days=0)


@pytest.mark.parametrize(
    "missing_field",
    ["incremental_start", "incremental_overlap_days"],
)
def test_incremental_phase_requires_both_incremental_fields(missing_field):
    values = {
        "mode": "incremental",
        "phase": "incremental",
        "historical_start": None,
        "history_upper_bound": None,
        "target_watermark": NOW + timedelta(days=30),
        "incremental_start": NOW,
        "incremental_overlap_days": 7,
    }
    values[missing_field] = None

    with pytest.raises(SyncSessionFormatError, match=missing_field):
        _session(**values)


@pytest.mark.parametrize("overlap", [-1, True, 1.0, "7"])
def test_incremental_overlap_must_be_nonnegative_integer(overlap):
    payload = _incremental_payload(incremental_overlap_days=overlap)

    with pytest.raises(SyncSessionFormatError, match="incremental_overlap_days"):
        deserialize_active_sync_session(json.dumps(payload))


def test_zero_incremental_overlap_is_valid():
    payload = _incremental_payload(incremental_overlap_days=0)

    session = deserialize_active_sync_session(json.dumps(payload))
    assert session.incremental_overlap_days == 0


def test_incremental_start_must_precede_target_watermark():
    payload = _incremental_payload(incremental_start="2026-01-31T00:00:00Z")

    with pytest.raises(SyncSessionFormatError, match="incremental_start"):
        deserialize_active_sync_session(json.dumps(payload))


def test_incremental_window_must_stay_inside_persisted_range():
    before_start = _incremental_payload(
        window_start="2025-12-31T00:00:00Z",
        window_end="2026-01-30T00:00:00Z",
    )
    after_end = _incremental_payload(
        window_end="2026-02-01T00:00:00Z"
    )

    with pytest.raises(SyncSessionFormatError, match="precedes"):
        deserialize_active_sync_session(json.dumps(before_start))
    with pytest.raises(SyncSessionFormatError, match="exceeds"):
        deserialize_active_sync_session(json.dumps(after_end))


def test_incremental_start_normalizes_aware_timestamp_to_utc():
    payload = _incremental_payload(
        incremental_start="2026-01-01T07:00:00+07:00"
    )

    session = deserialize_active_sync_session(json.dumps(payload))

    assert session.incremental_start == NOW
    assert session.incremental_start.utcoffset() == timedelta(0)


def test_incremental_start_rejects_naive_timestamp():
    payload = _incremental_payload(incremental_start="2026-01-01T00:00:00")

    with pytest.raises(SyncSessionFormatError, match="timezone-aware"):
        deserialize_active_sync_session(json.dumps(payload))
