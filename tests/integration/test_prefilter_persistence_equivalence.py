"""Persistence-equivalence tests for the prefilter flag.

Enabled and disabled execution on equivalent temporary database copies must
produce logical equivalent persistence: Assessment statuses and reasons,
chain heads and structure, input references and evidence, receipt diagnostics
and Outbox keys with logical contents. Generated IDs and wall-clock
timestamps are excluded from the comparison.
"""

import json
from datetime import datetime, timedelta, timezone

from sqlalchemy import text

from security_agent import application
from security_agent.db import create_sqlite_engine
from security_agent.sync.session_state import (
    SESSION_FORMAT_VERSION,
    ActiveSyncSession,
)
from test_post_sync_assessment_state import _seed_ubuntu_vulnerability
from test_ubuntu_assessment_runner import _set_inventory, _upgrade


SOURCE_CODE = "ubuntu_oval_cve_resolute"
SESSION_CREATED = datetime(2026, 2, 3, 3, 5, 6, tzinfo=timezone.utc)


def _session(session_id):
    window_start = SESSION_CREATED - timedelta(hours=2)
    target_watermark = SESSION_CREATED + timedelta(hours=1)
    return ActiveSyncSession(
        version=SESSION_FORMAT_VERSION,
        session_id=session_id,
        mode="incremental",
        phase="incremental",
        window_index=0,
        window_start=window_start,
        window_end=target_watermark,
        created_at=SESSION_CREATED,
        incremental_start=window_start,
        target_watermark=target_watermark,
        incremental_overlap_days=1,
    )


def _seed_database(database):
    _upgrade(database)
    engine = create_sqlite_engine(database)
    ids = []
    with engine.begin() as connection:
        for index in range(3):
            ids.append(
                _seed_ubuntu_vulnerability(
                    connection,
                    cve_id="CVE-2026-9350{}".format(index),
                    external_id="oval:9350{}".format(index),
                )
            )
    _set_inventory(engine, nginx_version="1.2.3")
    # Pin the seal timestamp so both arms share one deterministic
    # inventory_snapshot_at identity (the seal time is wall-clock otherwise).
    # The seal immutability trigger is dropped on these disposable databases.
    with engine.begin() as connection:
        connection.exec_driver_sql("DROP TRIGGER inventory_snapshot_seal_no_update")
        connection.execute(
            text(
                "UPDATE inventory_snapshot_seal "
                "SET sealed_at = '2026-02-03T00:00:00.000000Z'"
            )
        )
    return engine, ids


def _run_phase(engine, ids, *, prefilter_enabled, session_id):
    return application._run_post_sync_ubuntu_assessment(
        engine,
        source_code=SOURCE_CODE,
        session=_session(session_id),
        terminal_vulnerability_ids=tuple(ids),
        prefilter_enabled=prefilter_enabled,
    )


def _bump_vulnerability(engine, vulnerability_id):
    with engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE vulnerability SET updated_at = :now WHERE id = :id"
            ),
            {"now": "2026-02-04T00:00:00.123456Z", "id": vulnerability_id},
        )


def _logical_state(engine):
    """Project the persisted state, excluding generated IDs and timestamps."""
    with engine.connect() as connection:
        assessment_rows = connection.execute(
            text(
                "SELECT id, status, reason_code, summary, input_fingerprint, "
                "supersedes_assessment_id FROM assessment ORDER BY id"
            )
        ).mappings().all()
        position_by_id = {
            row["id"]: index for index, row in enumerate(assessment_rows)
        }
        assessments = [
            {
                "position": index,
                "status": row["status"],
                "reason_code": row["reason_code"],
                "summary": row["summary"],
                "input_fingerprint": row["input_fingerprint"],
                "predecessor_position": (
                    None
                    if row["supersedes_assessment_id"] is None
                    else position_by_id[row["supersedes_assessment_id"]]
                ),
            }
            for index, row in enumerate(assessment_rows)
        ]

        input_rows = connection.execute(
            text(
                "SELECT assessment_id, input_type, content_hash, hash_scheme, "
                "selection_reason FROM assessment_input "
                "ORDER BY assessment_id, id"
            )
        ).mappings().all()
        inputs_by_position: dict[int, list] = {}
        for row in input_rows:
            inputs_by_position.setdefault(
                position_by_id[row["assessment_id"]], []
            ).append(
                {
                    "input_type": row["input_type"],
                    "content_hash": row["content_hash"],
                    "hash_scheme": row["hash_scheme"],
                    "selection_reason": row["selection_reason"],
                }
            )

        evidence_rows = connection.execute(
            text(
                "SELECT assessment_id, evidence_type, polarity, explanation "
                "FROM assessment_evidence ORDER BY assessment_id, id"
            )
        ).mappings().all()
        evidence_by_position: dict[int, list] = {}
        for row in evidence_rows:
            evidence_by_position.setdefault(
                position_by_id[row["assessment_id"]], []
            ).append(
                {
                    "evidence_type": row["evidence_type"],
                    "polarity": row["polarity"],
                    "explanation": row["explanation"],
                }
            )

        receipt_rows = connection.execute(
            text(
                "SELECT assessment_id, vulnerability_id, inventory_snapshot_id, "
                "schema_version, semantics_digest, manifest_digest "
                "FROM assessment_state_receipt ORDER BY id"
            )
        ).mappings().all()
        receipts = [
            {
                "position": position_by_id[row["assessment_id"]],
                "vulnerability_id": row["vulnerability_id"],
                "inventory_snapshot_id": row["inventory_snapshot_id"],
                "schema_version": row["schema_version"],
                "semantics_digest": row["semantics_digest"],
                "manifest_digest": row["manifest_digest"],
            }
            for row in receipt_rows
        ]

        outbox_rows = connection.execute(
            text(
                "SELECT event_key, event_type, channel, status, payload_json "
                "FROM outbox_message ORDER BY id"
            )
        ).mappings().all()
        outbox = []
        for row in outbox_rows:
            payload = json.loads(row["payload_json"])
            # Logical contents: the identity-bearing fields only; evaluated_at,
            # event_key and delivery internals are excluded.
            outbox.append(
                {
                    "event_key": row["event_key"],
                    "event_type": row["event_type"],
                    "channel": row["channel"],
                    "status": row["status"],
                    "identity": {
                        key: payload.get(key)
                        for key in (
                            "vulnerability_id",
                            "inventory_snapshot_id",
                            "status",
                            "reason_code",
                            "summary",
                            "input_fingerprint",
                            "cve_id",
                            "source",
                            "inventory_snapshot_at",
                        )
                    },
                }
            )

    return {
        "assessments": assessments,
        "inputs_by_position": inputs_by_position,
        "evidence_by_position": evidence_by_position,
        "receipts": receipts,
        "outbox": outbox,
    }


def test_enabled_and_disabled_paths_persist_equivalently(tmp_path):
    off_database = tmp_path / "equivalence-off.sqlite3"
    on_database = tmp_path / "equivalence-on.sqlite3"

    off_engine, off_ids = _seed_database(off_database)
    on_engine, on_ids = _seed_database(on_database)
    try:
        # Identical seeds produce identical logical identities.
        assert off_ids == on_ids

        # First pass: both arms persist every candidate.
        off_first = _run_phase(
            off_engine, off_ids, prefilter_enabled=False, session_id="eq-off-1"
        )
        on_first = _run_phase(
            on_engine, on_ids, prefilter_enabled=True, session_id="eq-on-1"
        )
        assert off_first.persisted_assessments == 3
        assert on_first.persisted_assessments == 3
        assert on_first.prefilter_skipped_assessments == 0

        # One candidate changes state in both arms.
        _bump_vulnerability(off_engine, off_ids[1])
        _bump_vulnerability(on_engine, on_ids[1])

        # Second pass: disabled reuses two and refreshes one through the
        # reuse gate; enabled prefilter-skips two and refreshes one. The
        # refresh is notification-equivalent in both arms, so neither appends.
        off_second = _run_phase(
            off_engine, off_ids, prefilter_enabled=False, session_id="eq-off-2"
        )
        on_second = _run_phase(
            on_engine, on_ids, prefilter_enabled=True, session_id="eq-on-2"
        )
        assert off_second.persisted_assessments == 1
        assert off_second.unchanged_assessments == 2
        assert on_second.persisted_assessments == 1
        assert on_second.prefilter_skipped_assessments == 2
        assert off_second.failed_assessments == 0
        assert on_second.failed_assessments == 0

        # Third pass: disabled reuses everything; enabled skips everything.
        off_third = _run_phase(
            off_engine, off_ids, prefilter_enabled=False, session_id="eq-off-3"
        )
        on_third = _run_phase(
            on_engine, on_ids, prefilter_enabled=True, session_id="eq-on-3"
        )
        assert off_third.unchanged_assessments == 3
        assert on_third.prefilter_skipped_assessments == 3

        # Logical persistence is equivalent between the arms.
        off_state = _logical_state(off_engine)
        on_state = _logical_state(on_engine)
        assert off_state == on_state

        # The equivalent refresh never duplicated a notification: three
        # candidates, three events.
        assert len(off_state["outbox"]) == 3
        assert len(on_state["outbox"]) == 3
        # Both arms agree on the chain structure: three roots plus one
        # successor of the refreshed candidate.
        assert len(off_state["assessments"]) == 4
        successors = [
            item for item in off_state["assessments"] if item["predecessor_position"] is not None
        ]
        assert len(successors) == 1
    finally:
        off_engine.dispose()
        on_engine.dispose()


__all__ = []