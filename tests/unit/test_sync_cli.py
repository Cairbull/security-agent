import pytest

from security_agent import cli
from security_agent.application import (
    CisaKevSourceNotRegisteredError,
    CisaKevSyncResult,
    NginxSecuritySyncResult,
    NvdSourceNotRegisteredError,
    NvdSyncResult,
    PostSyncAssessmentSummary,
    UbuntuOvalSourceNotRegisteredError,
    UbuntuOvalSyncResult,
)
from security_agent.config import ConfigurationError, Settings
from security_agent.sync.errors import SyncExecutionError
from security_agent.sync.models import SyncResult
from security_agent.sync.scheduler_models import ScheduleAction, ScheduleDecision


def _decision(
    action=ScheduleAction.START_INITIAL,
    *,
    reason="initial_sync_not_completed",
    session_id=None,
    page_error_key=None,
):
    return ScheduleDecision(
        source_id=1,
        action=action,
        reason=reason,
        session_id=session_id,
        page_error_key=page_error_key,
    )


def _cisa_decision(
    action=ScheduleAction.START_INITIAL,
    *,
    reason="initial_full_snapshot_not_completed",
    session_id=None,
):
    return ScheduleDecision(
        source_id=2, action=action, reason=reason, session_id=session_id
    )


def _nginx_decision(
    action=ScheduleAction.START_INITIAL,
    *,
    reason="initial_full_snapshot_not_completed",
    session_id=None,
):
    return ScheduleDecision(
        source_id=3, action=action, reason=reason, session_id=session_id
    )


def _ubuntu_decision(
    action=ScheduleAction.START_INITIAL,
    *,
    reason="initial_ubuntu_oval_snapshot_not_completed",
    session_id=None,
    page_error_key=None,
):
    return ScheduleDecision(
        source_id=4,
        action=action,
        reason=reason,
        session_id=session_id,
        page_error_key=page_error_key,
    )


def _sync_result(**overrides):
    values = {
        "source_code": "nvd",
        "source_run_id": 42,
        "status": "succeeded",
        "records_received": 8,
        "records_processed": 8,
        "records_created": 5,
        "records_updated": 3,
        "next_cursor": None,
        "more_pages": False,
        "session_pending": False,
    }
    values.update(overrides)
    return SyncResult(**values)


def _replace_settings_from_env(monkeypatch, settings):
    calls = []

    def from_env(cls):
        calls.append(True)
        return settings

    monkeypatch.setattr(cli.Settings, "from_env", classmethod(from_env))
    return calls


def _insert_source_run(
    database_path,
    source_code,
    *,
    status="failed",
    counts=(20285, 20285, 20285, 0),
):
    from sqlalchemy import insert, select

    from security_agent.db import create_sqlite_engine
    from security_agent.sources.models import Source, SourceRun

    engine = create_sqlite_engine(database_path)
    try:
        with engine.begin() as connection:
            source_id = connection.execute(
                select(Source.id).where(Source.code == source_code)
            ).scalar_one()
            values = {
                "source_id": source_id,
                "started_at": "2026-12-18T00:00:00.000000Z",
                "finished_at": "2026-12-18T00:05:01.000000Z",
                "status": status,
                "records_received": counts[0],
                "records_processed": counts[1],
                "records_created": counts[2],
                "records_updated": counts[3],
            }
            if status == "failed":
                values["error_code"] = "COLLECTOR_TIMEOUT_ERROR"
            result = connection.execute(insert(SourceRun).values(**values))
            run_id = result.inserted_primary_key[0]
    finally:
        engine.dispose()
    return source_id, run_id


def test_sync_nvd_is_registered_and_nested_subcommand_is_required(capsys):
    parsed = cli._build_parser().parse_args(["sync", "nvd"])
    assert parsed.command == "sync"
    assert parsed.sync_command == "nvd"

    with pytest.raises(SystemExit) as exc_info:
        cli.main(["sync"])

    assert exc_info.value.code == 2
    assert "nvd" in capsys.readouterr().err


@pytest.mark.parametrize(
    "argv",
    [
        ["sync", "unknown"],
        ["sync", "nvd", "--bad"],
        ["sync", "nvd", "--until-complete", "--max-runs", "0"],
    ],
)
def test_sync_nvd_rejects_invalid_arguments(argv, capsys):
    with pytest.raises(SystemExit) as exc_info:
        cli.main(argv)

    assert exc_info.value.code == 2
    assert capsys.readouterr().err


def test_sync_nvd_success_loads_settings_once_and_hides_secrets(
    monkeypatch, capsys
):
    api_key = "api-key-secret"
    cursor = "cursor-secret"
    page_error_key = "page-error-key-secret"
    settings = Settings.from_env({"NVD_API_KEY": api_key})
    settings_calls = _replace_settings_from_env(monkeypatch, settings)
    log_levels = []
    monkeypatch.setattr(cli, "configure_logging", log_levels.append)
    run_calls = []
    decision = _decision(
        ScheduleAction.RETRY_PAGE,
        reason="page_retry_due",
        session_id="session-123",
        page_error_key=page_error_key,
    )
    outcome = NvdSyncResult(
        decision=decision,
        sync_result=_sync_result(
            next_cursor=cursor, more_pages=True, session_pending=True
        ),
    )

    def run_nvd_sync(actual_settings):
        run_calls.append(actual_settings)
        return outcome

    monkeypatch.setattr(cli, "run_nvd_sync", run_nvd_sync)

    result = cli.main(["sync", "nvd"])

    output = capsys.readouterr().out
    assert result == 0
    assert settings_calls == [True]
    assert log_levels == [settings.log_level]
    assert run_calls == [settings]
    assert "Run ID: 42" in output
    assert "pass completed; the active session continues" in output
    assert "Status: succeeded" in output
    assert "Records received: 8" in output
    assert "Records processed: 8" in output
    assert "Created: 5" in output
    assert "Updated: 3" in output
    assert "Session ID: session-123" in output
    assert api_key not in output
    assert cursor not in output
    assert page_error_key not in output


def test_sync_nvd_renders_post_sync_assessment_summary(monkeypatch, capsys):
    settings = Settings.from_env({})
    _replace_settings_from_env(monkeypatch, settings)
    monkeypatch.setattr(cli, "configure_logging", lambda _level: None)
    outcome = NvdSyncResult(
        decision=_decision(),
        sync_result=_sync_result(),
        post_sync_assessment=PostSyncAssessmentSummary(
            status="completed",
            inventory_snapshot_id=7,
            considered_vulnerabilities=3,
            persisted_assessments=1,
            unchanged_assessments=1,
            skipped_assessments=1,
            failed_assessments=0,
        ),
    )
    monkeypatch.setattr(cli, "run_nvd_sync", lambda _settings: outcome)

    result = cli.main(["sync", "nvd"])

    output = capsys.readouterr().out
    assert result == 0
    assert (
        "Post-sync Assessment: completed; snapshot=7; considered=3; "
        "persisted=1; unchanged=1; skipped=1; prefilter_skipped=0; failed=0" in output
    )


def test_sync_nvd_renders_shadow_summary_line(monkeypatch, capsys):
    settings = Settings.from_env({})
    _replace_settings_from_env(monkeypatch, settings)
    monkeypatch.setattr(cli, "configure_logging", lambda _level: None)
    outcome = NvdSyncResult(
        decision=_decision(),
        sync_result=_sync_result(),
        post_sync_assessment=PostSyncAssessmentSummary(
            status="completed",
            inventory_snapshot_id=7,
            considered_vulnerabilities=3,
            persisted_assessments=1,
            unchanged_assessments=1,
            skipped_assessments=1,
            failed_assessments=0,
            shadow_correct_skips=1,
            shadow_correct_assessments=1,
            shadow_conservative_misses=2,
            shadow_false_skips=1,
            shadow_false_skip_inconsistencies=1,
            shadow_assessment_errors_after_would_skip=1,
            shadow_guard_skips=1,
            shadow_assessment_failures=1,
        ),
    )
    monkeypatch.setattr(cli, "run_nvd_sync", lambda _settings: outcome)

    result = cli.main(["sync", "nvd"])

    output = capsys.readouterr().out
    assert result == 0
    assert (
        "Post-sync Assessment shadow: correct_skip=1; correct_assess=1; "
        "miss=2; false_skip=1; false_skip_inconsistent=1; "
        "error_after_would_skip=1; guard_skip=1; assessment_failed=1" in output
    )


@pytest.mark.parametrize(
    ("summary", "expected_line"),
    [
        (
            PostSyncAssessmentSummary(
                status="skipped", reason_code="inventory_snapshot_missing"
            ),
            "Post-sync Assessment: skipped; reason=inventory_snapshot_missing",
        ),
        (
            PostSyncAssessmentSummary(
                status="failed", reason_code="assessment_phase_failed"
            ),
            "Post-sync Assessment: failed; reason=assessment_phase_failed",
        ),
    ],
)
def test_sync_nvd_renders_skipped_and_failed_post_sync_assessment(
    monkeypatch, capsys, summary, expected_line
):
    settings = Settings.from_env({})
    _replace_settings_from_env(monkeypatch, settings)
    monkeypatch.setattr(cli, "configure_logging", lambda _level: None)
    outcome = NvdSyncResult(
        decision=_decision(),
        sync_result=_sync_result(),
        post_sync_assessment=summary,
    )
    monkeypatch.setattr(cli, "run_nvd_sync", lambda _settings: outcome)

    result = cli.main(["sync", "nvd"])

    output = capsys.readouterr().out
    assert result == 0
    assert expected_line in output


def test_sync_nvd_without_post_sync_summary_renders_nothing(monkeypatch, capsys):
    settings = Settings.from_env({})
    _replace_settings_from_env(monkeypatch, settings)
    monkeypatch.setattr(cli, "configure_logging", lambda _level: None)
    outcome = NvdSyncResult(
        decision=_decision(),
        sync_result=_sync_result(session_pending=True),
    )
    monkeypatch.setattr(cli, "run_nvd_sync", lambda _settings: outcome)

    result = cli.main(["sync", "nvd"])

    output = capsys.readouterr().out
    assert result == 0
    assert "Post-sync Assessment" not in output


@pytest.mark.parametrize(
    ("action", "reason"),
    [
        (ScheduleAction.NOT_DUE, "no_schedule_due"),
        (ScheduleAction.SOURCE_DISABLED, "source_disabled"),
        (ScheduleAction.NEEDS_REVIEW, "operator_review_required"),
    ],
)
def test_sync_nvd_scheduler_skip_returns_zero_and_reports_decision(
    monkeypatch, capsys, action, reason
):
    settings = Settings.from_env({})
    _replace_settings_from_env(monkeypatch, settings)
    monkeypatch.setattr(cli, "configure_logging", lambda _level: None)
    outcome = NvdSyncResult(
        decision=_decision(action, reason=reason),
        sync_result=None,
    )
    monkeypatch.setattr(cli, "run_nvd_sync", lambda _settings: outcome)

    result = cli.main(["sync", "nvd"])

    output = capsys.readouterr().out
    assert result == 0
    assert "NVD synchronization skipped" in output
    assert "Action: {}".format(action.value) in output
    assert "Reason: {}".format(reason) in output


def test_sync_nvd_configuration_error_returns_two_without_values(
    monkeypatch, capsys
):
    def invalid_configuration(cls):
        raise ConfigurationError("invalid secret configuration value")

    monkeypatch.setattr(
        cli.Settings, "from_env", classmethod(invalid_configuration)
    )
    monkeypatch.setattr(
        cli,
        "run_nvd_sync",
        lambda _settings: pytest.fail("Application must not run."),
    )

    result = cli.main(["sync", "nvd"])

    captured = capsys.readouterr()
    assert result == 2
    assert "Invalid application configuration" in captured.err
    assert "secret" not in captured.err


def test_sync_nvd_missing_database_returns_two(monkeypatch, capsys):
    settings = Settings.from_env({})
    _replace_settings_from_env(monkeypatch, settings)
    monkeypatch.setattr(cli, "configure_logging", lambda _level: None)
    monkeypatch.setattr(
        cli,
        "run_nvd_sync",
        lambda _settings: (_ for _ in ()).throw(FileNotFoundError("private path")),
    )

    result = cli.main(["sync", "nvd"])

    captured = capsys.readouterr()
    assert result == 2
    assert "database file was not found" in captured.err
    assert "private path" not in captured.err


def test_sync_nvd_unregistered_source_returns_two(monkeypatch, capsys):
    settings = Settings.from_env({})
    _replace_settings_from_env(monkeypatch, settings)
    monkeypatch.setattr(cli, "configure_logging", lambda _level: None)
    monkeypatch.setattr(
        cli,
        "run_nvd_sync",
        lambda _settings: (_ for _ in ()).throw(
            NvdSourceNotRegisteredError("private registry details")
        ),
    )

    result = cli.main(["sync", "nvd"])

    captured = capsys.readouterr()
    assert result == 2
    assert "NVD is not registered" in captured.err
    assert "private registry details" not in captured.err


def test_sync_cisa_kev_is_registered_with_until_complete_options(capsys):
    parsed = cli._build_parser().parse_args(
        ["sync", "cisa_kev", "--until-complete", "--max-runs", "4"]
    )

    assert parsed.command == "sync"
    assert parsed.sync_command == "cisa_kev"
    assert parsed.until_complete is True
    assert parsed.max_runs == 4
    with pytest.raises(SystemExit) as exc_info:
        cli.main(["sync", "cisa_kev", "--max-runs", "0"])
    assert exc_info.value.code == 2
    assert "positive integer" in capsys.readouterr().err


def test_sync_cisa_kev_success_loads_settings_once(monkeypatch, capsys):
    settings = Settings.from_env({})
    calls = _replace_settings_from_env(monkeypatch, settings)
    monkeypatch.setattr(cli, "configure_logging", lambda _level: None)
    outcome = CisaKevSyncResult(
        _cisa_decision(),
        _sync_result(source_code="cisa_kev", session_pending=False),
    )
    run_calls = []

    def run(actual_settings):
        run_calls.append(actual_settings)
        return outcome

    monkeypatch.setattr(cli, "run_cisa_kev_sync", run)

    result = cli.main(["sync", "cisa_kev"])

    output = capsys.readouterr().out
    assert result == 0
    assert calls == [True]
    assert run_calls == [settings]
    assert "CISA KEV synchronization completed" in output
    assert "Run ID: 42" in output
    assert "Session continues: no" in output


@pytest.mark.parametrize(
    ("action", "reason"),
    [
        (ScheduleAction.NOT_DUE, "cisa_kev_full_snapshot_not_due"),
        (ScheduleAction.SOURCE_DISABLED, "source_disabled"),
        (ScheduleAction.NEEDS_REVIEW, "operator_review_required"),
    ],
)
def test_sync_cisa_kev_scheduler_skip_returns_zero(monkeypatch, capsys, action, reason):
    settings = Settings.from_env({})
    _replace_settings_from_env(monkeypatch, settings)
    monkeypatch.setattr(cli, "configure_logging", lambda _level: None)
    monkeypatch.setattr(
        cli,
        "run_cisa_kev_sync",
        lambda _settings: CisaKevSyncResult(_cisa_decision(action, reason=reason), None),
    )

    result = cli.main(["sync", "cisa_kev"])

    output = capsys.readouterr().out
    assert result == 0
    assert "CISA KEV synchronization skipped" in output
    assert "Action: {}".format(action.value) in output
    assert "Reason: {}".format(reason) in output


def test_sync_cisa_kev_unregistered_source_returns_two(monkeypatch, capsys):
    settings = Settings.from_env({})
    _replace_settings_from_env(monkeypatch, settings)
    monkeypatch.setattr(cli, "configure_logging", lambda _level: None)
    monkeypatch.setattr(
        cli,
        "run_cisa_kev_sync",
        lambda _settings: (_ for _ in ()).throw(
            CisaKevSourceNotRegisteredError("private registry detail")
        ),
    )

    result = cli.main(["sync", "cisa_kev"])

    captured = capsys.readouterr()
    assert result == 2
    assert "CISA KEV is not registered" in captured.err
    assert "private registry detail" not in captured.err


def test_cisa_until_complete_runs_until_snapshot_session_is_terminal(monkeypatch, capsys):
    settings = Settings.from_env({})
    _replace_settings_from_env(monkeypatch, settings)
    monkeypatch.setattr(cli, "configure_logging", lambda _level: None)
    monkeypatch.setattr(cli.time, "sleep", lambda _seconds: None)
    outcomes = iter(
        [
            CisaKevSyncResult(
                _cisa_decision(),
                _sync_result(source_code="cisa_kev", records_received=3,
                             records_processed=3, records_created=3,
                             records_updated=0, session_pending=True),
            ),
            CisaKevSyncResult(
                _cisa_decision(
                    ScheduleAction.CONTINUE_SESSION,
                    reason="active_session",
                    session_id="cisa-session",
                ),
                _sync_result(source_code="cisa_kev", records_received=2,
                             records_processed=2, records_created=1,
                             records_updated=1, session_pending=False),
            ),
        ]
    )
    monkeypatch.setattr(cli, "run_cisa_kev_sync", lambda _settings: next(outcomes))

    result = cli.main(["sync", "cisa_kev", "--until-complete", "--max-runs", "2"])

    output = capsys.readouterr().out
    assert result == 0
    assert output.count("CISA KEV synchronization pass ") == 2
    assert "Records received: 5" in output
    assert "Session status: complete" in output


def test_sync_nvd_sync_error_returns_two(monkeypatch, capsys):
    settings = Settings.from_env({})
    _replace_settings_from_env(monkeypatch, settings)
    monkeypatch.setattr(cli, "configure_logging", lambda _level: None)
    monkeypatch.setattr(
        cli,
        "run_nvd_sync",
        lambda _settings: (_ for _ in ()).throw(
            SyncExecutionError("nvd", 42, "COLLECTOR_NETWORK_ERROR")
        ),
    )

    result = cli.main(["sync", "nvd"])

    captured = capsys.readouterr()
    assert result == 2
    assert "NVD synchronization failed" in captured.err
    assert "COLLECTOR_NETWORK_ERROR" in captured.err


def test_sync_nvd_sqlalchemy_error_returns_two_without_database_details(
    monkeypatch, capsys
):
    from sqlalchemy.exc import SQLAlchemyError

    settings = Settings.from_env({})
    _replace_settings_from_env(monkeypatch, settings)
    monkeypatch.setattr(cli, "configure_logging", lambda _level: None)
    monkeypatch.setattr(
        cli,
        "run_nvd_sync",
        lambda _settings: (_ for _ in ()).throw(
            SQLAlchemyError("database secret details")
        ),
    )

    result = cli.main(["sync", "nvd"])

    captured = capsys.readouterr()
    assert result == 2
    assert "database operation failed" in captured.err
    assert "database secret details" not in captured.err


def test_sync_nvd_unexpected_error_keeps_traceback_visible(monkeypatch):
    settings = Settings.from_env({})
    _replace_settings_from_env(monkeypatch, settings)
    monkeypatch.setattr(cli, "configure_logging", lambda _level: None)
    monkeypatch.setattr(
        cli,
        "run_nvd_sync",
        lambda _settings: (_ for _ in ()).throw(RuntimeError("unexpected")),
    )

    with pytest.raises(RuntimeError, match="unexpected"):
        cli.main(["sync", "nvd"])


def test_until_complete_one_pass_finishes_session(monkeypatch, capsys):
    settings = Settings.from_env({})
    settings_calls = _replace_settings_from_env(monkeypatch, settings)
    monkeypatch.setattr(cli, "configure_logging", lambda _level: None)
    run_calls = []
    sleep_calls = []
    monkeypatch.setattr(cli.time, "sleep", sleep_calls.append)

    def run(actual_settings):
        run_calls.append(actual_settings)
        return NvdSyncResult(_decision(), _sync_result(session_pending=False))

    monkeypatch.setattr(cli, "run_nvd_sync", run)

    result = cli.main(["sync", "nvd", "--until-complete"])

    output = capsys.readouterr().out
    assert result == 0
    assert settings_calls == [True]
    assert run_calls == [settings]
    assert sleep_calls == []
    assert "NVD synchronization pass 1." in output
    assert "Session continues: no" in output
    assert "Runs: 1" in output
    assert "Session status: complete" in output
    assert "Received: 8" not in output
    assert "Records received: 8" in output


def test_until_complete_continues_through_history_and_catchup(monkeypatch, capsys):
    settings = Settings.from_env({})
    settings_calls = _replace_settings_from_env(monkeypatch, settings)
    monkeypatch.setattr(cli, "configure_logging", lambda _level: None)
    monkeypatch.setattr(cli.time, "sleep", lambda _seconds: None)
    outcomes = iter(
        [
            NvdSyncResult(
                _decision(ScheduleAction.START_INITIAL),
                _sync_result(source_run_id=101, records_received=10,
                             records_processed=10, records_created=10,
                             records_updated=0, session_pending=True),
            ),
            NvdSyncResult(
                _decision(
                    ScheduleAction.CONTINUE_SESSION,
                    reason="active_session",
                    session_id="initial-session",
                ),
                _sync_result(source_run_id=102, records_received=4,
                             records_processed=4, records_created=3,
                             records_updated=1, session_pending=True),
            ),
            NvdSyncResult(
                _decision(
                    ScheduleAction.CONTINUE_SESSION,
                    reason="active_session",
                    session_id="initial-session",
                ),
                _sync_result(source_run_id=103, records_received=2,
                             records_processed=2, records_created=1,
                             records_updated=1, session_pending=False),
            ),
        ]
    )
    calls = []

    def run(actual_settings):
        calls.append(actual_settings)
        return next(outcomes)

    monkeypatch.setattr(cli, "run_nvd_sync", run)

    result = cli.main(["sync", "nvd", "--until-complete", "--max-runs", "3"])

    output = capsys.readouterr().out
    assert result == 0
    assert settings_calls == [True]
    assert calls == [settings, settings, settings]
    assert output.count("NVD synchronization pass ") == 3
    assert "Run ID: 101" in output
    assert "Run ID: 102" in output
    assert "Run ID: 103" in output
    assert "Runs: 3" in output
    assert "Records received: 16" in output
    assert "Created: 14" in output
    assert "Updated: 2" in output
    assert "Session status: complete" in output


@pytest.mark.parametrize(
    (
        "command",
        "source_code",
        "label",
        "decision_factory",
        "result_factory",
        "runner_name",
    ),
    [
        ("nvd", "nvd", "NVD", _decision, NvdSyncResult, "run_nvd_sync"),
        (
            "cisa_kev",
            "cisa_kev",
            "CISA KEV",
            _cisa_decision,
            CisaKevSyncResult,
            "run_cisa_kev_sync",
        ),
        (
            "nginx_security",
            "nginx_security",
            "NGINX Security",
            _nginx_decision,
            NginxSecuritySyncResult,
            "run_nginx_security_sync",
        ),
        (
            "ubuntu_oval",
            "ubuntu_oval_cve_resolute",
            "Ubuntu OVAL",
            _ubuntu_decision,
            UbuntuOvalSyncResult,
            "run_ubuntu_oval_sync",
        ),
    ],
    ids=["nvd", "cisa_kev", "nginx_security", "ubuntu_oval"],
)
def test_until_complete_stops_after_sync_error_and_excludes_failed_run(
    monkeypatch,
    capsys,
    inventory_database,
    command,
    source_code,
    label,
    decision_factory,
    result_factory,
    runner_name,
):
    settings = Settings.from_env(
        {"SECURITY_AGENT_DATABASE_PATH": str(inventory_database)}
    )
    _replace_settings_from_env(monkeypatch, settings)
    monkeypatch.setattr(cli, "configure_logging", lambda _level: None)
    monkeypatch.setattr(cli.time, "sleep", lambda _seconds: None)
    _, failed_run_id = _insert_source_run(inventory_database, source_code)
    calls = []

    def run(_settings):
        calls.append(True)
        if len(calls) == 1:
            return result_factory(
                decision_factory(),
                _sync_result(
                    source_code=source_code,
                    records_received=7,
                    records_processed=7,
                    records_created=5,
                    records_updated=2,
                    session_pending=True,
                ),
            )
        raise SyncExecutionError(
            source_code, failed_run_id, "COLLECTOR_TIMEOUT_ERROR"
        )

    monkeypatch.setattr(cli, runner_name, run)

    result = cli.main(["sync", command, "--until-complete"])

    captured = capsys.readouterr()
    assert result == 2
    assert calls == [True, True]
    assert "{} synchronization failed".format(label) in captured.err
    summary = "{} synchronization summary.".format(label)
    assert summary in captured.out
    assert "Runs: 1" in captured.out
    assert "Records received: 7" in captured.out
    assert "Records processed: 7" in captured.out
    assert "Created: 5" in captured.out
    assert "Updated: 2" in captured.out
    assert "Session status: incomplete (error)" in captured.out
    assert "Failed run: {}".format(failed_run_id) in captured.out
    assert "Failed run records received: 20285" in captured.out
    assert "Failed run records processed: 20285" in captured.out
    assert "Failed run created: 20285" in captured.out
    assert "Failed run updated: 0" in captured.out
    assert "Records received: 20285" not in captured.out
    assert "Records processed: 20285" not in captured.out
    assert "Created: 20285" not in captured.out
    assert captured.out.index(summary) < captured.out.index("Failed run:")


def test_until_complete_failed_run_lookup_keeps_error_when_database_missing(
    monkeypatch, capsys, tmp_path
):
    settings = Settings.from_env(
        {
            "SECURITY_AGENT_DATABASE_PATH": str(
                tmp_path / "missing-inventory.sqlite3"
            )
        }
    )
    _replace_settings_from_env(monkeypatch, settings)
    monkeypatch.setattr(cli, "configure_logging", lambda _level: None)
    calls = []

    def run(_settings):
        calls.append(True)
        raise SyncExecutionError("nvd", 99, "COLLECTOR_TIMEOUT_ERROR")

    monkeypatch.setattr(cli, "run_nvd_sync", run)

    result = cli.main(["sync", "nvd", "--until-complete"])

    captured = capsys.readouterr()
    assert result == 2
    assert calls == [True]
    assert "NVD synchronization failed" in captured.err
    assert "Session status: incomplete (error)" in captured.out
    assert "Failed run:" not in captured.out


def test_until_complete_failed_run_lookup_keeps_error_when_lookup_fails(
    monkeypatch, capsys, inventory_database
):
    from security_agent.sources import store

    settings = Settings.from_env(
        {"SECURITY_AGENT_DATABASE_PATH": str(inventory_database)}
    )
    _replace_settings_from_env(monkeypatch, settings)
    monkeypatch.setattr(cli, "configure_logging", lambda _level: None)
    _, failed_run_id = _insert_source_run(inventory_database, "nvd")
    calls = []

    def lookup_failure(*_args, **_kwargs):
        raise RuntimeError("failed run lookup exploded")

    monkeypatch.setattr(store, "get_source_run", lookup_failure)

    def run(_settings):
        calls.append(True)
        raise SyncExecutionError(
            "nvd", failed_run_id, "COLLECTOR_TIMEOUT_ERROR"
        )

    monkeypatch.setattr(cli, "run_nvd_sync", run)

    result = cli.main(["sync", "nvd", "--until-complete"])

    captured = capsys.readouterr()
    assert result == 2
    assert calls == [True]
    assert "NVD synchronization failed" in captured.err
    assert "Session status: incomplete (error)" in captured.out
    assert "Failed run:" not in captured.out
    assert "lookup exploded" not in captured.out
    assert "lookup exploded" not in captured.err


def test_until_complete_does_not_render_non_failed_source_run(
    monkeypatch, capsys, inventory_database
):
    settings = Settings.from_env(
        {"SECURITY_AGENT_DATABASE_PATH": str(inventory_database)}
    )
    _replace_settings_from_env(monkeypatch, settings)
    monkeypatch.setattr(cli, "configure_logging", lambda _level: None)
    _, run_id = _insert_source_run(
        inventory_database, "nvd", status="succeeded", counts=(1, 1, 1, 0)
    )

    def run(_settings):
        raise SyncExecutionError("nvd", run_id, "COLLECTOR_TIMEOUT_ERROR")

    monkeypatch.setattr(cli, "run_nvd_sync", run)

    result = cli.main(["sync", "nvd", "--until-complete"])

    captured = capsys.readouterr()
    assert result == 2
    assert "NVD synchronization failed" in captured.err
    assert "Failed run:" not in captured.out


@pytest.mark.parametrize(
    ("action", "reason"),
    [
        (ScheduleAction.NEEDS_REVIEW, "operator_review_required"),
        (ScheduleAction.SOURCE_DISABLED, "source_disabled"),
    ],
)
def test_until_complete_stops_when_scheduler_requires_intervention(
    monkeypatch, capsys, action, reason
):
    settings = Settings.from_env({})
    _replace_settings_from_env(monkeypatch, settings)
    monkeypatch.setattr(cli, "configure_logging", lambda _level: None)
    monkeypatch.setattr(cli.time, "sleep", lambda _seconds: None)
    outcomes = iter(
        [
            NvdSyncResult(_decision(), _sync_result(session_pending=True)),
            NvdSyncResult(
                _decision(action, reason=reason),
                None,
            ),
        ]
    )
    calls = []
    monkeypatch.setattr(
        cli,
        "run_nvd_sync",
        lambda _settings: (calls.append(True), next(outcomes))[1],
    )

    result = cli.main(["sync", "nvd", "--until-complete"])

    captured = capsys.readouterr()
    assert result == 2
    assert calls == [True, True]
    assert "Action: {}".format(action.value) in captured.out
    assert "not confirmed complete" in captured.err
    assert "Session status: incomplete (stopped: {})".format(action.value) in captured.out


def test_until_complete_stops_at_max_runs_before_starting_another_run(
    monkeypatch, capsys
):
    settings = Settings.from_env({})
    _replace_settings_from_env(monkeypatch, settings)
    monkeypatch.setattr(cli, "configure_logging", lambda _level: None)
    sleep_calls = []
    monkeypatch.setattr(cli.time, "sleep", sleep_calls.append)
    calls = []

    def run(_settings):
        calls.append(True)
        return NvdSyncResult(
            _decision(),
            _sync_result(source_run_id=42 + len(calls), session_pending=True),
        )

    monkeypatch.setattr(cli, "run_nvd_sync", run)

    result = cli.main(["sync", "nvd", "--until-complete", "--max-runs", "2"])

    captured = capsys.readouterr()
    assert result == 2
    assert calls == [True, True]
    assert sleep_calls == [1]
    assert "max-runs limit (2) reached" in captured.err
    assert "Runs: 2" in captured.out
    assert "Session status: incomplete (max-runs reached)" in captured.out


def test_until_complete_ctrl_c_between_passes_returns_130(monkeypatch, capsys):
    settings = Settings.from_env({})
    _replace_settings_from_env(monkeypatch, settings)
    monkeypatch.setattr(cli, "configure_logging", lambda _level: None)
    calls = []
    monkeypatch.setattr(
        cli,
        "run_nvd_sync",
        lambda _settings: (
            calls.append(True),
            NvdSyncResult(_decision(), _sync_result(session_pending=True)),
        )[1],
    )
    monkeypatch.setattr(
        cli.time,
        "sleep",
        lambda _seconds: (_ for _ in ()).throw(KeyboardInterrupt()),
    )

    result = cli.main(["sync", "nvd", "--until-complete"])

    captured = capsys.readouterr()
    assert result == 130
    assert calls == [True]
    assert "interrupted" in captured.err
    assert "Session status: interrupted" in captured.out
    assert "Session status: complete" not in captured.out


def test_until_complete_ctrl_c_during_run_excludes_interrupted_run_totals(
    monkeypatch, capsys
):
    settings = Settings.from_env({})
    _replace_settings_from_env(monkeypatch, settings)
    monkeypatch.setattr(cli, "configure_logging", lambda _level: None)
    monkeypatch.setattr(cli.time, "sleep", lambda _seconds: None)
    calls = []

    def run(_settings):
        calls.append(True)
        if len(calls) == 1:
            return NvdSyncResult(
                _decision(),
                _sync_result(
                    records_received=7,
                    records_processed=7,
                    records_created=5,
                    records_updated=2,
                    session_pending=True,
                ),
            )
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "run_nvd_sync", run)

    result = cli.main(["sync", "nvd", "--until-complete"])

    captured = capsys.readouterr()
    assert result == 130
    assert calls == [True, True]
    assert "Runs: 1" in captured.out
    assert "Records received: 7" in captured.out
    assert "Session status: interrupted" in captured.out
    assert "Session status: complete" not in captured.out


def test_sync_ubuntu_oval_is_registered_with_until_complete_options(capsys):
    parsed = cli._build_parser().parse_args(
        ["sync", "ubuntu_oval", "--until-complete", "--max-runs", "4"]
    )

    assert parsed.command == "sync"
    assert parsed.sync_command == "ubuntu_oval"
    assert parsed.until_complete is True
    assert parsed.max_runs == 4
    with pytest.raises(SystemExit) as exc_info:
        cli.main(["sync", "ubuntu_oval", "--max-runs", "0"])
    assert exc_info.value.code == 2
    assert "positive integer" in capsys.readouterr().err


def test_sync_ubuntu_oval_accepts_hyphenated_alias(monkeypatch, capsys):
    parsed = cli._build_parser().parse_args(["sync", "ubuntu-oval"])

    assert parsed.command == "sync"
    assert parsed.sync_command == "ubuntu-oval"
    assert parsed.until_complete is False
    assert parsed.max_runs == 1000

    settings = Settings.from_env({})
    _replace_settings_from_env(monkeypatch, settings)
    monkeypatch.setattr(cli, "configure_logging", lambda _level: None)
    run_calls = []

    def run(actual_settings):
        run_calls.append(actual_settings)
        return UbuntuOvalSyncResult(
            _ubuntu_decision(),
            _sync_result(source_code="ubuntu_oval_cve_resolute"),
        )

    monkeypatch.setattr(cli, "run_ubuntu_oval_sync", run)

    result = cli.main(["sync", "ubuntu-oval"])

    assert result == 0
    assert run_calls == [settings]
    assert "Ubuntu OVAL synchronization completed." in capsys.readouterr().out


def test_sync_ubuntu_oval_success_loads_settings_once(monkeypatch, capsys):
    settings = Settings.from_env({})
    calls = _replace_settings_from_env(monkeypatch, settings)
    monkeypatch.setattr(cli, "configure_logging", lambda _level: None)
    outcome = UbuntuOvalSyncResult(
        _ubuntu_decision(),
        _sync_result(source_code="ubuntu_oval_cve_resolute", session_pending=False),
    )
    run_calls = []

    def run(actual_settings):
        run_calls.append(actual_settings)
        return outcome

    monkeypatch.setattr(cli, "run_ubuntu_oval_sync", run)

    result = cli.main(["sync", "ubuntu_oval"])

    output = capsys.readouterr().out
    assert result == 0
    assert calls == [True]
    assert run_calls == [settings]
    assert "Ubuntu OVAL synchronization completed" in output
    assert "Run ID: 42" in output
    assert "Session continues: no" in output


def test_sync_ubuntu_oval_renders_post_sync_assessment_summary(monkeypatch, capsys):
    settings = Settings.from_env({})
    _replace_settings_from_env(monkeypatch, settings)
    monkeypatch.setattr(cli, "configure_logging", lambda _level: None)
    outcome = UbuntuOvalSyncResult(
        _ubuntu_decision(),
        _sync_result(source_code="ubuntu_oval_cve_resolute", session_pending=False),
        PostSyncAssessmentSummary(
            status="completed",
            inventory_snapshot_id=7,
            considered_vulnerabilities=3,
            persisted_assessments=1,
            unchanged_assessments=1,
            skipped_assessments=1,
            failed_assessments=0,
        ),
    )
    monkeypatch.setattr(cli, "run_ubuntu_oval_sync", lambda _settings: outcome)

    result = cli.main(["sync", "ubuntu_oval"])

    output = capsys.readouterr().out
    assert result == 0
    assert (
        "Post-sync Assessment: completed; snapshot=7; considered=3; "
        "persisted=1; unchanged=1; skipped=1; prefilter_skipped=0; failed=0" in output
    )


@pytest.mark.parametrize(
    ("action", "reason"),
    [
        (ScheduleAction.NOT_DUE, "ubuntu_oval_full_snapshot_not_due"),
        (ScheduleAction.SOURCE_DISABLED, "source_disabled"),
        (ScheduleAction.NEEDS_REVIEW, "operator_review_required"),
    ],
)
def test_sync_ubuntu_oval_scheduler_skip_returns_zero(
    monkeypatch, capsys, action, reason
):
    settings = Settings.from_env({})
    _replace_settings_from_env(monkeypatch, settings)
    monkeypatch.setattr(cli, "configure_logging", lambda _level: None)
    monkeypatch.setattr(
        cli,
        "run_ubuntu_oval_sync",
        lambda _settings: UbuntuOvalSyncResult(
            _ubuntu_decision(action, reason=reason), None
        ),
    )

    result = cli.main(["sync", "ubuntu_oval"])

    output = capsys.readouterr().out
    assert result == 0
    assert "Ubuntu OVAL synchronization skipped" in output
    assert "Action: {}".format(action.value) in output
    assert "Reason: {}".format(reason) in output


def test_sync_ubuntu_oval_retry_page_renders_session_id(monkeypatch, capsys):
    settings = Settings.from_env({})
    _replace_settings_from_env(monkeypatch, settings)
    monkeypatch.setattr(cli, "configure_logging", lambda _level: None)
    outcome = UbuntuOvalSyncResult(
        _ubuntu_decision(
            ScheduleAction.RETRY_PAGE,
            reason="page_retry_due",
            session_id="ubuntu-session-1",
            page_error_key="ubuntu-page-error-1",
        ),
        _sync_result(
            source_code="ubuntu_oval_cve_resolute", session_pending=True
        ),
    )
    monkeypatch.setattr(cli, "run_ubuntu_oval_sync", lambda _settings: outcome)

    result = cli.main(["sync", "ubuntu_oval"])

    output = capsys.readouterr().out
    assert result == 0
    assert "Session ID: ubuntu-session-1" in output
    assert "Session continues: yes" in output


def test_sync_ubuntu_oval_unregistered_source_returns_two(monkeypatch, capsys):
    settings = Settings.from_env({})
    _replace_settings_from_env(monkeypatch, settings)
    monkeypatch.setattr(cli, "configure_logging", lambda _level: None)
    monkeypatch.setattr(
        cli,
        "run_ubuntu_oval_sync",
        lambda _settings: (_ for _ in ()).throw(
            UbuntuOvalSourceNotRegisteredError("private registry detail")
        ),
    )

    result = cli.main(["sync", "ubuntu_oval"])

    captured = capsys.readouterr()
    assert result == 2
    assert "Ubuntu OVAL is not registered" in captured.err
    assert "private registry detail" not in captured.err


def test_sync_ubuntu_oval_configuration_error_returns_two(monkeypatch, capsys):
    def invalid_configuration(cls):
        raise ConfigurationError("invalid secret configuration value")

    monkeypatch.setattr(
        cli.Settings, "from_env", classmethod(invalid_configuration)
    )
    monkeypatch.setattr(
        cli,
        "run_ubuntu_oval_sync",
        lambda _settings: pytest.fail("Application must not run."),
    )

    result = cli.main(["sync", "ubuntu_oval"])

    captured = capsys.readouterr()
    assert result == 2
    assert "Invalid application configuration" in captured.err
    assert "secret" not in captured.err


def test_sync_ubuntu_oval_missing_database_returns_two(monkeypatch, capsys):
    settings = Settings.from_env({})
    _replace_settings_from_env(monkeypatch, settings)
    monkeypatch.setattr(cli, "configure_logging", lambda _level: None)
    monkeypatch.setattr(
        cli,
        "run_ubuntu_oval_sync",
        lambda _settings: (_ for _ in ()).throw(FileNotFoundError("private path")),
    )

    result = cli.main(["sync", "ubuntu_oval"])

    captured = capsys.readouterr()
    assert result == 2
    assert "database file was not found" in captured.err
    assert "private path" not in captured.err


def test_sync_ubuntu_oval_sync_error_returns_two(monkeypatch, capsys):
    settings = Settings.from_env({})
    _replace_settings_from_env(monkeypatch, settings)
    monkeypatch.setattr(cli, "configure_logging", lambda _level: None)
    monkeypatch.setattr(
        cli,
        "run_ubuntu_oval_sync",
        lambda _settings: (_ for _ in ()).throw(
            SyncExecutionError("ubuntu_oval_cve_resolute", 42, "COLLECTOR_NETWORK_ERROR")
        ),
    )

    result = cli.main(["sync", "ubuntu_oval"])

    captured = capsys.readouterr()
    assert result == 2
    assert "Ubuntu OVAL synchronization failed" in captured.err
    assert "COLLECTOR_NETWORK_ERROR" in captured.err


def test_sync_ubuntu_oval_sqlalchemy_error_returns_two_without_details(
    monkeypatch, capsys
):
    from sqlalchemy.exc import SQLAlchemyError

    settings = Settings.from_env({})
    _replace_settings_from_env(monkeypatch, settings)
    monkeypatch.setattr(cli, "configure_logging", lambda _level: None)
    monkeypatch.setattr(
        cli,
        "run_ubuntu_oval_sync",
        lambda _settings: (_ for _ in ()).throw(
            SQLAlchemyError("database secret details")
        ),
    )

    result = cli.main(["sync", "ubuntu_oval"])

    captured = capsys.readouterr()
    assert result == 2
    assert "Ubuntu OVAL database operation failed" in captured.err
    assert "database secret details" not in captured.err


def test_sync_ubuntu_oval_until_complete_runs_until_session_is_terminal(
    monkeypatch, capsys
):
    settings = Settings.from_env({})
    _replace_settings_from_env(monkeypatch, settings)
    monkeypatch.setattr(cli, "configure_logging", lambda _level: None)
    monkeypatch.setattr(cli.time, "sleep", lambda _seconds: None)
    outcomes = iter(
        [
            UbuntuOvalSyncResult(
                _ubuntu_decision(),
                _sync_result(
                    source_code="ubuntu_oval_cve_resolute",
                    records_received=3,
                    records_processed=3,
                    records_created=3,
                    records_updated=0,
                    session_pending=True,
                ),
            ),
            UbuntuOvalSyncResult(
                _ubuntu_decision(
                    ScheduleAction.CONTINUE_SESSION,
                    reason="active_session",
                    session_id="ubuntu-session",
                ),
                _sync_result(
                    source_code="ubuntu_oval_cve_resolute",
                    records_received=2,
                    records_processed=2,
                    records_created=1,
                    records_updated=1,
                    session_pending=False,
                ),
            ),
        ]
    )
    monkeypatch.setattr(cli, "run_ubuntu_oval_sync", lambda _settings: next(outcomes))

    result = cli.main(["sync", "ubuntu_oval", "--until-complete", "--max-runs", "2"])

    output = capsys.readouterr().out
    assert result == 0
    assert output.count("Ubuntu OVAL synchronization pass ") == 2
    assert "Records received: 5" in output
    assert "Session status: complete" in output


def test_sync_ubuntu_oval_until_complete_stops_on_not_due(monkeypatch, capsys):
    settings = Settings.from_env({})
    _replace_settings_from_env(monkeypatch, settings)
    monkeypatch.setattr(cli, "configure_logging", lambda _level: None)
    monkeypatch.setattr(
        cli,
        "run_ubuntu_oval_sync",
        lambda _settings: UbuntuOvalSyncResult(
            _ubuntu_decision(
                ScheduleAction.NOT_DUE, reason="ubuntu_oval_full_snapshot_not_due"
            ),
            None,
        ),
    )

    result = cli.main(["sync", "ubuntu_oval", "--until-complete"])

    captured = capsys.readouterr()
    assert result == 0
    assert "Action: {}".format(ScheduleAction.NOT_DUE.value) in captured.out
    assert "not started (NOT_DUE)" in captured.out


def test_sync_ubuntu_oval_until_complete_stops_on_disabled_source(
    monkeypatch, capsys
):
    settings = Settings.from_env({})
    _replace_settings_from_env(monkeypatch, settings)
    monkeypatch.setattr(cli, "configure_logging", lambda _level: None)
    monkeypatch.setattr(
        cli,
        "run_ubuntu_oval_sync",
        lambda _settings: UbuntuOvalSyncResult(
            _ubuntu_decision(ScheduleAction.SOURCE_DISABLED, reason="source_disabled"),
            None,
        ),
    )

    result = cli.main(["sync", "ubuntu_oval", "--until-complete"])

    captured = capsys.readouterr()
    assert result == 2
    assert "Action: {}".format(ScheduleAction.SOURCE_DISABLED.value) in captured.out
    assert "not confirmed complete" in captured.err
    assert "Session status: incomplete (stopped: {})".format(
        ScheduleAction.SOURCE_DISABLED.value
    ) in captured.out


def test_sync_ubuntu_oval_until_complete_stops_at_max_runs(monkeypatch, capsys):
    settings = Settings.from_env({})
    _replace_settings_from_env(monkeypatch, settings)
    monkeypatch.setattr(cli, "configure_logging", lambda _level: None)
    sleep_calls = []
    monkeypatch.setattr(cli.time, "sleep", sleep_calls.append)
    calls = []

    def run(_settings):
        calls.append(True)
        return UbuntuOvalSyncResult(
            _ubuntu_decision(),
            _sync_result(
                source_code="ubuntu_oval_cve_resolute",
                source_run_id=42 + len(calls),
                session_pending=True,
            ),
        )

    monkeypatch.setattr(cli, "run_ubuntu_oval_sync", run)

    result = cli.main(
        ["sync", "ubuntu_oval", "--until-complete", "--max-runs", "2"]
    )

    captured = capsys.readouterr()
    assert result == 2
    assert calls == [True, True]
    assert sleep_calls == [1]
    assert "max-runs limit (2) reached" in captured.err
    assert "Runs: 2" in captured.out
    assert "Session status: incomplete (max-runs reached)" in captured.out


def test_sync_ubuntu_oval_until_complete_ctrl_c_returns_130(monkeypatch, capsys):
    settings = Settings.from_env({})
    _replace_settings_from_env(monkeypatch, settings)
    monkeypatch.setattr(cli, "configure_logging", lambda _level: None)
    calls = []
    monkeypatch.setattr(
        cli,
        "run_ubuntu_oval_sync",
        lambda _settings: (
            calls.append(True),
            UbuntuOvalSyncResult(
                _ubuntu_decision(),
                _sync_result(
                    source_code="ubuntu_oval_cve_resolute", session_pending=True
                ),
            ),
        )[1],
    )
    monkeypatch.setattr(
        cli.time,
        "sleep",
        lambda _seconds: (_ for _ in ()).throw(KeyboardInterrupt()),
    )

    result = cli.main(["sync", "ubuntu_oval", "--until-complete"])

    captured = capsys.readouterr()
    assert result == 130
    assert calls == [True]
    assert "interrupted" in captured.err
    assert "Session status: interrupted" in captured.out
