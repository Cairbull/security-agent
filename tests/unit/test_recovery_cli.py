"""CLI tests for the recovery command group.

Every test runs against a temporary migrated SQLite database seeded directly
(no sync execution, no network, no production data). The confirmation flows
follow the db-upgrade precedent: --yes for non-interactive execution, an
interactive [y/N] prompt on a tty, cancel/exit-1 and refusal/exit-1 semantics.
"""

from datetime import datetime, timezone
import sys

import pytest
from sqlalchemy import text

from security_agent import cli


pytest.importorskip("sqlalchemy")

SOURCE_CODE = "ubuntu_oval_cve_resolute"
REASON = "verified upstream feed fix"
SESSION_ID = "f" * 32
OPAQUE_CURSOR = "OPAQUE-CURSOR-DO-NOT-LEAK"


def _seed_recovery_state(engine, *, cursor=None, needs_review=1):
    """Seed a valid needs_review state directly (no sync execution)."""
    from security_agent.sources.models import (
        SourceRun,
        SourceSyncState,
        SyncPageError,
    )
    from security_agent.sync.page_errors import make_page_error_key
    from security_agent.sync.session_state import (
        SESSION_FORMAT_VERSION,
        ActiveSyncSession,
        serialize_active_sync_session,
    )

    with engine.begin() as connection:
        connection.execute(
            text("UPDATE source SET enabled = 1 WHERE code = :code"),
            {"code": SOURCE_CODE},
        )
        source_id = connection.execute(
            text("SELECT id FROM source WHERE code = :code"), {"code": SOURCE_CODE}
        ).scalar_one()
        run_id = connection.execute(
            SourceRun.__table__.insert()
            .values(
                source_id=source_id,
                started_at="2026-01-10T00:00:00.000000Z",
                status="failed",
                finished_at="2026-01-10T00:01:00.000000Z",
                records_received=0,
                records_processed=0,
                records_created=0,
                records_updated=0,
                error_code="SOURCE_RECORD_INVALID",
            )
            .returning(SourceRun.__table__.c.id)
        ).scalar_one()
        session = ActiveSyncSession(
            version=SESSION_FORMAT_VERSION,
            session_id=SESSION_ID,
            mode="full_snapshot",
            phase="full_snapshot",
            window_index=0,
            window_start=None,
            window_end=None,
            created_at=datetime(2026, 1, 10, tzinfo=timezone.utc),
        )
        connection.execute(
            SourceSyncState.__table__.update()
            .where(SourceSyncState.__table__.c.source_id == source_id)
            .values(
                status="failed",
                last_attempt_at="2026-01-10T00:01:00.000000Z",
                needs_review=needs_review,
                cursor=cursor,
                active_sync_session=serialize_active_sync_session(session),
                last_error_code="SOURCE_RECORD_INVALID",
                consecutive_failures=2,
                updated_at="2026-01-10T00:01:00.000000Z",
            )
        )
        connection.execute(
            SyncPageError.__table__.insert().values(
                source_id=source_id,
                page_error_key=make_page_error_key(
                    session.session_id, session.phase, session.window_index, cursor
                ),
                session_id=session.session_id,
                phase="full_snapshot",
                window_index=0,
                failure_count=2,
                next_retry_at="2026-01-10T00:15:00.000000Z",
                last_error_code="SOURCE_RECORD_INVALID",
                created_at="2026-01-10T00:00:00.000000Z",
                updated_at="2026-01-10T00:15:00.000000Z",
            )
        )
    return source_id, run_id


def _needs_review(engine, source_id):
    with engine.connect() as connection:
        return connection.execute(
            text(
                "SELECT needs_review FROM source_sync_state WHERE source_id = :id"
            ),
            {"id": source_id},
        ).scalar_one()


def _audit_count(engine):
    with engine.connect() as connection:
        return connection.execute(
            text("SELECT COUNT(*) FROM sync_recovery_audit")
        ).scalar_one()


class _FakeStdin:
    def __init__(self):
        self.is_tty = True

    def isatty(self):
        return self.is_tty


def _interactive(monkeypatch, answer):
    monkeypatch.setattr(sys, "stdin", _FakeStdin())
    monkeypatch.setattr("builtins.input", lambda _prompt: answer)


# -- show --------------------------------------------------------------------------


def test_recovery_show_renders_state_without_leaking_the_cursor(
    inventory_database, monkeypatch, capsys
):
    monkeypatch.setenv("SECURITY_AGENT_DATABASE_PATH", str(inventory_database))
    from security_agent.db import create_sqlite_engine
    from security_agent.sync.page_errors import cursor_fingerprint

    engine = create_sqlite_engine(inventory_database)
    try:
        _seed_recovery_state(engine, cursor=OPAQUE_CURSOR)
    finally:
        engine.dispose()

    exit_code = cli.main(["recovery", "show", SOURCE_CODE])
    output = capsys.readouterr().out

    assert exit_code == 0
    assert "Source: {} — ".format(SOURCE_CODE) in output
    assert "Needs review: yes" in output
    assert "Sync status: failed" in output
    assert "Session: {}".format(SESSION_ID) in output
    assert "full_snapshot/full_snapshot" in output
    assert cursor_fingerprint(OPAQUE_CURSOR) in output
    # The raw cursor is never displayed.
    assert OPAQUE_CURSOR not in output
    assert "Failure count: 2" in output
    assert "Next scheduled action: NEEDS_REVIEW" in output
    assert "Findings: none" in output
    assert "Recent recovery events: none" in output


def test_recovery_show_reports_findings_and_exits_zero(
    inventory_database, monkeypatch, capsys
):
    monkeypatch.setenv("SECURITY_AGENT_DATABASE_PATH", str(inventory_database))
    from security_agent.db import create_sqlite_engine

    engine = create_sqlite_engine(inventory_database)
    try:
        source_id, _ = _seed_recovery_state(engine)
        with engine.begin() as connection:
            connection.execute(
                text(
                    "UPDATE source_sync_state "
                    "SET active_sync_session = '{\"broken\": true}' "
                    "WHERE source_id = :source_id"
                ),
                {"source_id": source_id},
            )
    finally:
        engine.dispose()

    exit_code = cli.main(["recovery", "show", SOURCE_CODE])
    output = capsys.readouterr().out

    # Diagnostics exit 0 even when state findings are reported.
    assert exit_code == 0
    assert "Findings:" in output
    assert "active_session_invalid" in output


def test_recovery_show_includes_recent_audit_events(
    inventory_database, monkeypatch, capsys
):
    monkeypatch.setenv("SECURITY_AGENT_DATABASE_PATH", str(inventory_database))
    from security_agent.db import create_sqlite_engine

    engine = create_sqlite_engine(inventory_database)
    try:
        _seed_recovery_state(engine)
    finally:
        engine.dispose()

    assert (
        cli.main(
            ["recovery", "retry", SOURCE_CODE, "--reason", REASON, "--yes"]
        )
        == 0
    )
    exit_code = cli.main(["recovery", "show", SOURCE_CODE])
    output = capsys.readouterr().out

    assert exit_code == 0
    assert "Recent recovery events:" in output
    assert "retry" in output
    assert REASON in output


def test_recovery_show_unknown_source(inventory_database, monkeypatch, capsys):
    monkeypatch.setenv("SECURITY_AGENT_DATABASE_PATH", str(inventory_database))
    exit_code = cli.main(["recovery", "show", "no_such_source"])
    assert exit_code == 2
    assert "Unknown source code." in capsys.readouterr().err


def test_recovery_show_missing_database(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv(
        "SECURITY_AGENT_DATABASE_PATH", str(tmp_path / "missing.sqlite3")
    )
    exit_code = cli.main(["recovery", "show", SOURCE_CODE])
    assert exit_code == 2
    assert "not initialized" in capsys.readouterr().err


# -- retry --------------------------------------------------------------------------


def test_recovery_retry_requires_yes_for_noninteractive(
    inventory_database, monkeypatch, capsys
):
    monkeypatch.setenv("SECURITY_AGENT_DATABASE_PATH", str(inventory_database))
    from security_agent.db import create_sqlite_engine

    engine = create_sqlite_engine(inventory_database)
    try:
        source_id, _ = _seed_recovery_state(engine)
    finally:
        engine.dispose()

    # pytest captures stdin: not a tty, and no --yes.
    exit_code = cli.main(["recovery", "retry", SOURCE_CODE, "--reason", REASON])
    assert exit_code == 2
    assert "Non-interactive recovery requires the explicit --yes flag." in (
        capsys.readouterr().err
    )
    engine = create_sqlite_engine(inventory_database)
    try:
        assert _needs_review(engine, source_id) == 1
        assert _audit_count(engine) == 0
    finally:
        engine.dispose()


def test_recovery_retry_interactive_cancel(
    inventory_database, monkeypatch, capsys
):
    monkeypatch.setenv("SECURITY_AGENT_DATABASE_PATH", str(inventory_database))
    from security_agent.db import create_sqlite_engine

    engine = create_sqlite_engine(inventory_database)
    try:
        source_id, _ = _seed_recovery_state(engine)
        _interactive(monkeypatch, "n")
        exit_code = cli.main(["recovery", "retry", SOURCE_CODE, "--reason", REASON])
        captured = capsys.readouterr()
    finally:
        engine.dispose()

    assert exit_code == 1
    assert "Recovery cancelled." in captured.out
    engine = create_sqlite_engine(inventory_database)
    try:
        assert _needs_review(engine, source_id) == 1
        assert _audit_count(engine) == 0
    finally:
        engine.dispose()


def test_recovery_retry_interactive_accept(
    inventory_database, monkeypatch, capsys
):
    monkeypatch.setenv("SECURITY_AGENT_DATABASE_PATH", str(inventory_database))
    from security_agent.db import create_sqlite_engine

    engine = create_sqlite_engine(inventory_database)
    try:
        source_id, _ = _seed_recovery_state(engine)
        _interactive(monkeypatch, "y")
        exit_code = cli.main(["recovery", "retry", SOURCE_CODE, "--reason", REASON])
        captured = capsys.readouterr()
    finally:
        engine.dispose()

    assert exit_code == 0
    assert "Recovery retry applied." in captured.out
    assert "Needs review cleared." in captured.out
    engine = create_sqlite_engine(inventory_database)
    try:
        assert _needs_review(engine, source_id) == 0
        assert _audit_count(engine) == 1
    finally:
        engine.dispose()


def test_recovery_retry_yes_clears_needs_review_without_leaking_cursor(
    inventory_database, monkeypatch, capsys
):
    monkeypatch.setenv("SECURITY_AGENT_DATABASE_PATH", str(inventory_database))
    from security_agent.db import create_sqlite_engine
    from security_agent.sync.page_errors import cursor_fingerprint

    engine = create_sqlite_engine(inventory_database)
    try:
        source_id, _ = _seed_recovery_state(engine, cursor=OPAQUE_CURSOR)
        exit_code = cli.main(
            ["recovery", "retry", SOURCE_CODE, "--reason", REASON, "--yes"]
        )
        captured = capsys.readouterr()
    finally:
        engine.dispose()

    assert exit_code == 0
    assert "Recovery retry applied." in captured.out
    assert "Cursor fingerprint: {}".format(cursor_fingerprint(OPAQUE_CURSOR)) in (
        captured.out
    )
    assert OPAQUE_CURSOR not in captured.out
    assert OPAQUE_CURSOR not in captured.err
    engine = create_sqlite_engine(inventory_database)
    try:
        assert _needs_review(engine, source_id) == 0
        assert _audit_count(engine) == 1
    finally:
        engine.dispose()


def test_recovery_retry_requires_reason(inventory_database, monkeypatch):
    monkeypatch.setenv("SECURITY_AGENT_DATABASE_PATH", str(inventory_database))
    with pytest.raises(SystemExit) as exc_info:
        cli.main(["recovery", "retry", SOURCE_CODE])
    assert exc_info.value.code == 2


def test_recovery_retry_rejects_invalid_reasons(
    inventory_database, monkeypatch, capsys
):
    monkeypatch.setenv("SECURITY_AGENT_DATABASE_PATH", str(inventory_database))
    from security_agent.db import create_sqlite_engine

    engine = create_sqlite_engine(inventory_database)
    try:
        _seed_recovery_state(engine)
    finally:
        engine.dispose()

    for bad_reason in ("   ", "line\nbreak"):
        exit_code = cli.main(
            ["recovery", "retry", SOURCE_CODE, "--reason", bad_reason, "--yes"]
        )
        assert exit_code == 2
        assert "Invalid recovery reason:" in capsys.readouterr().err


def test_recovery_retry_refused_state_exits_one(
    inventory_database, monkeypatch, capsys
):
    monkeypatch.setenv("SECURITY_AGENT_DATABASE_PATH", str(inventory_database))
    from security_agent.db import create_sqlite_engine

    engine = create_sqlite_engine(inventory_database)
    try:
        # needs_review=0: nothing to recover.
        _seed_recovery_state(engine, needs_review=0)
        exit_code = cli.main(
            ["recovery", "retry", SOURCE_CODE, "--reason", REASON, "--yes"]
        )
        error = capsys.readouterr().err
    finally:
        engine.dispose()

    assert exit_code == 1
    assert "Recovery refused (needs_review_not_set)" in error


def test_recovery_retry_unsupported_source_exits_two(
    inventory_database, monkeypatch, capsys
):
    monkeypatch.setenv("SECURITY_AGENT_DATABASE_PATH", str(inventory_database))
    exit_code = cli.main(
        ["recovery", "retry", "nvd", "--reason", REASON, "--yes"]
    )
    assert exit_code == 2
    assert "recovery lifecycle is not implemented" in capsys.readouterr().err


# -- abandon ------------------------------------------------------------------------


def test_recovery_abandon_yes_clears_the_session(
    inventory_database, monkeypatch, capsys
):
    monkeypatch.setenv("SECURITY_AGENT_DATABASE_PATH", str(inventory_database))
    from security_agent.db import create_sqlite_engine

    engine = create_sqlite_engine(inventory_database)
    try:
        source_id, _ = _seed_recovery_state(engine)
        exit_code = cli.main(
            ["recovery", "abandon", SOURCE_CODE, "--reason", REASON, "--yes"]
        )
        captured = capsys.readouterr()
    finally:
        engine.dispose()

    assert exit_code == 0
    assert "Recovery abandon applied." in captured.out
    engine = create_sqlite_engine(inventory_database)
    try:
        with engine.connect() as connection:
            row = connection.execute(
                text(
                    "SELECT needs_review, active_sync_session, cursor "
                    "FROM source_sync_state WHERE source_id = :id"
                ),
                {"id": source_id},
            ).one()
            assert row[0] == 0
            assert row[1] is None
            assert row[2] is None
            page_errors = connection.execute(
                text("SELECT COUNT(*) FROM sync_page_errors")
            ).scalar_one()
            assert page_errors == 0
        assert _audit_count(engine) == 1
    finally:
        engine.dispose()


def test_recovery_abandon_requires_yes_for_noninteractive(
    inventory_database, monkeypatch, capsys
):
    monkeypatch.setenv("SECURITY_AGENT_DATABASE_PATH", str(inventory_database))
    from security_agent.db import create_sqlite_engine

    engine = create_sqlite_engine(inventory_database)
    try:
        _seed_recovery_state(engine)
    finally:
        engine.dispose()

    exit_code = cli.main(["recovery", "abandon", SOURCE_CODE, "--reason", REASON])
    assert exit_code == 2
    assert "Non-interactive recovery requires the explicit --yes flag." in (
        capsys.readouterr().err
    )


def test_recovery_abandon_interactive_cancel(
    inventory_database, monkeypatch, capsys
):
    monkeypatch.setenv("SECURITY_AGENT_DATABASE_PATH", str(inventory_database))
    from security_agent.db import create_sqlite_engine

    engine = create_sqlite_engine(inventory_database)
    try:
        source_id, _ = _seed_recovery_state(engine)
        _interactive(monkeypatch, "n")
        exit_code = cli.main(["recovery", "abandon", SOURCE_CODE, "--reason", REASON])
        captured = capsys.readouterr()
        assert _needs_review(engine, source_id) == 1
        assert _audit_count(engine) == 0
    finally:
        engine.dispose()

    assert exit_code == 1
    assert "Recovery cancelled." in captured.out


def test_recovery_abandon_requires_reason(inventory_database, monkeypatch):
    monkeypatch.setenv("SECURITY_AGENT_DATABASE_PATH", str(inventory_database))
    with pytest.raises(SystemExit) as exc_info:
        cli.main(["recovery", "abandon", SOURCE_CODE])
    assert exc_info.value.code == 2
