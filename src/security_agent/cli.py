"""Minimal command-line entry point."""

import argparse
from datetime import datetime, timedelta, timezone
import logging
import sys
import time
from pathlib import Path
from typing import Optional, Sequence

from security_agent import __version__
from security_agent.application import (
    CisaKevSourceNotRegisteredError,
    CisaKevSyncResult,
    NginxSecuritySourceNotRegisteredError,
    NginxSecuritySyncResult,
    NvdSourceNotRegisteredError,
    NvdSyncResult,
    PostSyncAssessmentSummary,
    UbuntuAssessmentError,
    UbuntuOvalSourceNotRegisteredError,
    UbuntuOvalSyncResult,
    run_cisa_kev_sync,
    run_nginx_security_sync,
    run_nvd_sync,
    run_ubuntu_assessment,
    run_ubuntu_oval_sync,
)
from security_agent.backup import (
    DEFAULT_KEEP,
    EXPECTED_TABLES,
    BackupConfigurationError,
    BackupError,
    BackupVerificationError,
    create_backup,
    default_backup_dir,
    verify_backup,
)
from security_agent.assessment.listing import (
    AssessmentListingError,
    list_assessments,
)
from security_agent.assessment.status import AssessmentStatus
from security_agent.config import ConfigurationError, Settings
from security_agent.logging_config import configure_logging, configure_notify_logging
from security_agent.sources.store import SourceNotFoundError
from security_agent.sync.errors import (
    RecordValidationDiagnostic,
    SyncError,
    SyncExecutionError,
)
from security_agent.sync.models import SyncResult
from security_agent.sync.scheduler_models import ScheduleAction


logger = logging.getLogger(__name__)


def _positive_integer(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("must be a positive integer") from error
    if parsed < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return parsed


def _non_negative_integer(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("must be a non-negative integer") from error
    if parsed < 0:
        raise argparse.ArgumentTypeError("must be a non-negative integer")
    return parsed


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="security-agent",
        description="Monitor vulnerability advisories and assess local inventory.",
    )
    parser.add_argument(
        "--version", action="version", version="security-agent {}".format(__version__)
    )

    commands = parser.add_subparsers(dest="command")
    commands.add_parser(
        "check-config",
        help="Validate application configuration without starting integrations.",
    )

    sync_parser = commands.add_parser(
        "sync", help="Run a scheduled synchronization for one source."
    )
    sync_commands = sync_parser.add_subparsers(
        dest="sync_command", required=True
    )
    nvd_sync_parser = sync_commands.add_parser(
        "nvd", help="Synchronize the NVD vulnerability source."
    )
    nvd_sync_parser.add_argument(
        "--until-complete",
        action="store_true",
        help="Continue scheduled runs until the active NVD session is complete.",
    )
    nvd_sync_parser.add_argument(
        "--max-runs",
        type=_positive_integer,
        default=1000,
        help="Maximum runs for --until-complete (default: 1000).",
    )
    cisa_sync_parser = sync_commands.add_parser(
        "cisa_kev", help="Synchronize the CISA Known Exploited Vulnerabilities catalog."
    )
    cisa_sync_parser.add_argument(
        "--until-complete",
        action="store_true",
        help="Continue scheduled runs until the active CISA KEV snapshot is complete.",
    )
    cisa_sync_parser.add_argument(
        "--max-runs",
        type=_positive_integer,
        default=1000,
        help="Maximum runs for --until-complete (default: 1000).",
    )
    nginx_sync_parser = sync_commands.add_parser(
        "nginx_security", help="Synchronize official NGINX Security Advisories."
    )
    nginx_sync_parser.add_argument(
        "--until-complete",
        action="store_true",
        help="Continue scheduled runs until the NGINX snapshot session is complete.",
    )
    nginx_sync_parser.add_argument(
        "--max-runs",
        type=_positive_integer,
        default=1000,
        help="Maximum runs for --until-complete (default: 1000).",
    )
    ubuntu_oval_sync_parser = sync_commands.add_parser(
        "ubuntu_oval",
        aliases=["ubuntu-oval"],
        help="Synchronize the Canonical Ubuntu 26.04 OVAL CVE feed.",
    )
    ubuntu_oval_sync_parser.add_argument(
        "--until-complete",
        action="store_true",
        help="Continue scheduled runs until the Ubuntu OVAL snapshot session is complete.",
    )
    ubuntu_oval_sync_parser.add_argument(
        "--max-runs",
        type=_positive_integer,
        default=1000,
        help="Maximum runs for --until-complete (default: 1000).",
    )

    inventory_parser = commands.add_parser(
        "inventory", help="Manage the manually maintained infrastructure inventory."
    )
    inventory_commands = inventory_parser.add_subparsers(
        dest="inventory_command", required=True
    )

    set_os_parser = inventory_commands.add_parser(
        "set-os", help="Set the Operating System inventory state."
    )
    set_os_parser.add_argument(
        "--presence", choices=("present", "unknown"), required=True
    )
    set_os_parser.add_argument("--distribution-name")
    set_os_parser.add_argument("--distribution-version")
    set_os_parser.add_argument("--source-reference")

    set_nginx_parser = inventory_commands.add_parser(
        "set-nginx", help="Set the Nginx inventory state."
    )
    set_nginx_parser.add_argument(
        "--presence", choices=("present", "absent", "unknown"), required=True
    )
    set_nginx_parser.add_argument("--package-name")
    set_nginx_parser.add_argument("--package-id")
    set_nginx_parser.add_argument("--package-version")
    set_nginx_parser.add_argument("--installation-source")
    set_nginx_parser.add_argument("--upstream-version")
    set_nginx_parser.add_argument("--source-reference")

    discover_parser = inventory_commands.add_parser(
        "discover",
        help="Run read-only discovery probes and record Inventory facts.",
    )
    discover_parser.add_argument(
        "--allow-manual-overwrite",
        action="store_true",
        help="Overwrite manually recorded values with discovered values.",
    )

    inventory_commands.add_parser("show", help="Show the current Inventory snapshot.")
    inventory_commands.add_parser("history", help="Show Inventory snapshot history.")

    sources_parser = commands.add_parser(
        "sources", help="View and enable or disable registered vulnerability sources."
    )
    sources_commands = sources_parser.add_subparsers(
        dest="sources_command", required=True
    )
    sources_commands.add_parser("list", help="List registered sources.")
    source_show = sources_commands.add_parser("show", help="Show one source.")
    source_show.add_argument("source_code")
    source_enable = sources_commands.add_parser("enable", help="Enable a source.")
    source_enable.add_argument("source_code")
    source_disable = sources_commands.add_parser("disable", help="Disable a source.")
    source_disable.add_argument("source_code")
    source_status = sources_commands.add_parser("status", help="Show sync status.")
    source_status.add_argument("source_code", nargs="?")
    source_history = sources_commands.add_parser(
        "history", help="Show source run history."
    )
    source_history.add_argument("source_code", nargs="?")
    source_history.add_argument("--limit", type=int, default=20)

    recovery_parser = commands.add_parser(
        "recovery",
        help="Inspect and recover failed Ubuntu OVAL page sessions.",
    )
    recovery_commands = recovery_parser.add_subparsers(
        dest="recovery_command", required=True
    )
    recovery_show = recovery_commands.add_parser(
        "show",
        help="Show read-only recovery diagnostics for one source.",
    )
    recovery_show.add_argument("source_code")
    recovery_retry = recovery_commands.add_parser(
        "retry",
        help=(
            "Clear needs_review so the next normal sync retries the exact same "
            "page (session and cursor preserved)."
        ),
    )
    recovery_retry.add_argument("source_code")
    recovery_retry.add_argument(
        "--reason",
        required=True,
        help="Operator reason recorded in the durable audit event.",
    )
    recovery_retry.add_argument(
        "--yes",
        action="store_true",
        help="Explicitly confirm for non-interactive execution.",
    )
    recovery_abandon = recovery_commands.add_parser(
        "abandon",
        help=(
            "Abandon a failed session after explicit confirmation (records, "
            "revisions, assessments and historical runs are preserved)."
        ),
    )
    recovery_abandon.add_argument("source_code")
    recovery_abandon.add_argument(
        "--reason",
        required=True,
        help="Operator reason recorded in the durable audit event.",
    )
    recovery_abandon.add_argument(
        "--yes",
        action="store_true",
        help="Explicitly confirm for non-interactive execution.",
    )

    assess_parser = commands.add_parser(
        "assess",
        help="Assess one vulnerability against the Inventory in the Ubuntu scope.",
    )
    assess_target = assess_parser.add_mutually_exclusive_group(required=True)
    assess_target.add_argument(
        "--vulnerability-id",
        type=_positive_integer,
        help="Assess this Vulnerability id.",
    )
    assess_target.add_argument(
        "--cve-id",
        help="Assess the Vulnerability correlated to this CVE id.",
    )
    assess_parser.add_argument(
        "--inventory-snapshot-id",
        type=_positive_integer,
        default=None,
        help="Use this sealed Inventory Snapshot (default: the latest sealed one).",
    )

    assessments_parser = commands.add_parser(
        "assessments", help="Inspect stored Assessments without changing state."
    )
    assessments_commands = assessments_parser.add_subparsers(
        dest="assessments_command", required=True
    )
    assessments_list = assessments_commands.add_parser(
        "list", help="List stored Assessments for one sealed Inventory Snapshot."
    )
    assessments_list.add_argument(
        "--status",
        choices=tuple(item.value for item in AssessmentStatus),
        default=AssessmentStatus.AFFECTED.value,
        help="Assessment status to list (default: affected).",
    )
    assessments_list.add_argument(
        "--snapshot",
        type=_positive_integer,
        default=None,
        help="Sealed Inventory Snapshot id (default: the latest sealed one).",
    )
    assessments_list.add_argument(
        "--cve-id",
        default=None,
        help="Only show Assessments whose Vulnerability has this CVE id.",
    )
    assessments_list.add_argument(
        "--reason-code",
        default=None,
        help="Only show Assessments with this reason code.",
    )
    assessments_list.add_argument(
        "--limit",
        type=_positive_integer,
        default=100,
        help="Maximum Assessments to display (default: 100).",
    )

    db_parser = commands.add_parser("db", help="Manage the local Inventory database.")
    db_commands = db_parser.add_subparsers(dest="db_command", required=True)
    upgrade_parser = db_commands.add_parser(
        "upgrade", help="Apply database migrations after explicit confirmation."
    )
    upgrade_parser.add_argument("--database", type=Path, required=True)
    upgrade_parser.add_argument(
        "--yes",
        action="store_true",
        help="Explicitly confirm the target for non-interactive execution.",
    )

    backup_parser = commands.add_parser(
        "backup", help="Create and verify consistent SQLite backups."
    )
    backup_commands = backup_parser.add_subparsers(
        dest="backup_command", required=True
    )
    backup_run_parser = backup_commands.add_parser(
        "run", help="Create, verify and prune SQLite backups."
    )
    backup_run_parser.add_argument(
        "--keep",
        type=_positive_integer,
        default=DEFAULT_KEEP,
        help="Number of newest backups to keep (default: {}).".format(DEFAULT_KEEP),
    )
    backup_run_parser.add_argument(
        "--backup-dir",
        type=Path,
        default=None,
        help="Backup directory (default: <database parent>/backups).",
    )
    backup_verify_parser = backup_commands.add_parser(
        "verify", help="Verify an existing SQLite backup."
    )
    backup_verify_parser.add_argument("path", type=Path)

    from security_agent.outbox.models import OUTBOX_STATUSES

    notify_parser = commands.add_parser(
        "notify", help="Inspect and deliver Outbox notifications."
    )
    notify_commands = notify_parser.add_subparsers(
        dest="notify_command", required=True
    )
    notify_run = notify_commands.add_parser(
        "run", help="Deliver due Outbox messages once."
    )
    notify_run.add_argument(
        "--dry-run",
        action="store_true",
        help="Format due messages without sending or changing the database.",
    )
    notify_run.add_argument(
        "--limit",
        type=_positive_integer,
        default=10,
        help="Maximum due messages to process (default: 10).",
    )
    notify_list = notify_commands.add_parser(
        "list", help="List recent Outbox messages."
    )
    notify_list.add_argument("--status", choices=OUTBOX_STATUSES)
    notify_list.add_argument("--limit", type=_positive_integer, default=20)
    notify_show = notify_commands.add_parser(
        "show", help="Show one Outbox message and its formatted text."
    )
    notify_show.add_argument("message_id", type=_positive_integer)
    notify_retry = notify_commands.add_parser(
        "retry",
        help="Manually requeue an uncertain or permanently failed message.",
    )
    notify_retry.add_argument("message_id", type=_positive_integer)
    notify_health = notify_commands.add_parser(
        "health",
        help="Inspect Outbox delivery health without network access or writes.",
    )
    notify_health.add_argument(
        "--overdue-seconds",
        type=_non_negative_integer,
        default=900,
        help="Age threshold for stale sending and overdue pending rows (default: 900).",
    )
    notify_health.add_argument(
        "--limit",
        type=_positive_integer,
        default=20,
        help="Maximum attention rows to display (default: 20).",
    )
    return parser


def _run_database_upgrade(database_path: Path, confirmed: bool) -> int:
    target = database_path.expanduser().resolve()
    if not confirmed:
        print("Migration target: {}".format(target))
        if not sys.stdin.isatty():
            print(
                "Non-interactive migration requires the explicit --yes flag.",
                file=sys.stderr,
            )
            return 2
        try:
            answer = input("Apply migrations to this database? [y/N] ")
        except EOFError:
            answer = ""
        if answer.strip().lower() not in {"y", "yes"}:
            print("Migration cancelled.")
            return 1

    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        from security_agent.migration_runner import upgrade_database

        upgrade_database(target)
    except Exception:
        print(
            "Migration failed. Check the explicit database target and local dependencies.",
            file=sys.stderr,
        )
        return 2

    print("Database migrations applied.")
    return 0


def _render_component(component: dict) -> list[str]:
    component_type = component["component_type"]
    lines = ["  {}: {}".format(component_type, component["presence_state"])]
    if component_type == "operating_system" and component["presence_state"] == "present":
        lines.append(
            "    Distribution: {} {}".format(
                component["distribution_name"], component["distribution_version"]
            )
        )
    elif component_type == "nginx" and component["presence_state"] == "present":
        lines.extend(
            [
                "    Package: {} (id: {})".format(
                    component["package_name"], component["package_id"] or "unknown"
                ),
                "    Package version: {}".format(component["package_version"]),
                "    Installation source: {}".format(component["installation_source"]),
                "    Upstream version: {}".format(
                    component["upstream_version"] or "unknown"
                ),
            ]
        )
    lines.append("    Recorded via: {}".format(component["source_type"]))
    if component["source_reference"]:
        lines.append("    Source reference: recorded (value hidden)")
    return lines


def _create_discovery_command_runner():
    """Create the discovery command runner used by ``inventory discover``.

    Tests replace this factory with a fake runner; production uses the
    fixed, allowlisted ``SubprocessCommandRunner``.
    """
    from security_agent.inventory.discovery.runner import SubprocessCommandRunner

    return SubprocessCommandRunner()


def _render_discovery_outcome(outcome) -> None:
    print("Discovery status: {}".format(outcome.status.value))
    if outcome.snapshot_created:
        print("Inventory snapshot revision {} saved.".format(outcome.revision))
    else:
        print("No Inventory snapshot was created.")
    if outcome.failures:
        print("Probe failures:")
        for failure in outcome.failures:
            print(
                "  {}: {}".format(failure.command.value, failure.code.value)
            )
    print("Component dispositions:")
    for component in outcome.components:
        if component.reason:
            print(
                "  {} ({}): {}".format(
                    component.component_type,
                    component.reason,
                    component.disposition.value,
                )
            )
        else:
            print(
                "  {}: {}".format(component.component_type, component.disposition.value)
            )


def _render_components(components: list[dict]) -> None:
    recorded_types = {component["component_type"] for component in components}
    for component in components:
        for line in _render_component(component):
            print(line)
    for component_type in ("operating_system", "nginx"):
        if component_type not in recorded_types:
            print("  {}: not recorded (snapshot incomplete)".format(component_type))


def _run_inventory_command(args: argparse.Namespace) -> int:
    try:
        settings = Settings.from_env()
        if not settings.database_path.is_file():
            print(
                "Inventory database is not initialized. Run the explicit db upgrade command first.",
                file=sys.stderr,
            )
            return 2
        from security_agent.db import create_sqlite_engine
        from security_agent.inventory import store

        engine = create_sqlite_engine(settings.database_path)
        try:
            if args.inventory_command == "set-os":
                revision = store.set_os(
                    engine,
                    presence=args.presence,
                    distribution_name=args.distribution_name,
                    distribution_version=args.distribution_version,
                    source_reference=args.source_reference,
                )
                print("Inventory snapshot revision {} saved.".format(revision))
            elif args.inventory_command == "set-nginx":
                revision = store.set_nginx(
                    engine,
                    presence=args.presence,
                    package_name=args.package_name,
                    package_id=args.package_id,
                    package_version=args.package_version,
                    installation_source=args.installation_source,
                    upstream_version=args.upstream_version,
                    source_reference=args.source_reference,
                )
                print("Inventory snapshot revision {} saved.".format(revision))
            elif args.inventory_command == "show":
                inventory = store.get_current_inventory(engine)
                if inventory is None:
                    print("No Inventory snapshot has been recorded.")
                    return 0
                print(
                    "Asset {} — revision {} — {} — recorded {}".format(
                        inventory["asset_key"],
                        inventory["revision"],
                        "complete" if inventory["is_complete"] else "incomplete",
                        inventory["created_at"],
                    )
                )
                _render_components(inventory["components"])
            elif args.inventory_command == "history":
                history = store.get_inventory_history(engine)
                if not history:
                    print("No Inventory snapshots have been recorded.")
                    return 0
                for snapshot in history:
                    print(
                        "revision {} — {} — {}".format(
                            snapshot["revision"],
                            "complete" if snapshot["is_complete"] else "incomplete",
                            snapshot["created_at"],
                        )
                    )
                    _render_components(snapshot["components"])
            elif args.inventory_command == "discover":
                from security_agent.inventory.discovery.service import (
                    DiscoveryService,
                    DiscoveryStatus,
                )

                service = DiscoveryService(
                    _create_discovery_command_runner(),
                    engine,
                    allow_manual_overwrite=args.allow_manual_overwrite,
                )
                outcome = service.run()
                _render_discovery_outcome(outcome)
                if outcome.status in (
                    DiscoveryStatus.APPLIED,
                    DiscoveryStatus.NO_CHANGE,
                ):
                    return 0
                return 1
        finally:
            engine.dispose()
        return 0
    except ConfigurationError:
        print("Invalid application configuration.", file=sys.stderr)
        return 2
    except ValueError as error:
        print("Invalid Inventory input: {}".format(error), file=sys.stderr)
        return 2
    except OSError:
        print("Unable to access the configured local Inventory database.", file=sys.stderr)
        return 2
    except ImportError:
        print(
            "Inventory dependencies are unavailable. Install the project dependencies first.",
            file=sys.stderr,
        )
        return 2
    except RuntimeError:
        print(
            "Inventory database is missing required state. Check that migrations were applied.",
            file=sys.stderr,
        )
        return 2
    except Exception as error:
        try:
            from sqlalchemy.exc import SQLAlchemyError
        except ImportError:
            raise

        if isinstance(error, SQLAlchemyError):
            print(
                "Inventory database operation failed. Check that migrations were explicitly applied.",
                file=sys.stderr,
            )
            return 2
        raise


def _run_sources_command(args: argparse.Namespace) -> int:
    try:
        settings = Settings.from_env()
        if not settings.database_path.is_file():
            print(
                "Source Registry database is not initialized. Run the explicit db upgrade command first.",
                file=sys.stderr,
            )
            return 2
        from security_agent.db import create_sqlite_engine
        from security_agent.sources import store

        engine = create_sqlite_engine(settings.database_path)
        try:
            if args.sources_command == "list":
                sources = store.list_sources(engine)
                for source in sources:
                    print(
                        "{} — {} — {} — {} — {}".format(
                            source["code"],
                            source["name"],
                            source["source_type"],
                            source["provider"],
                            "enabled" if source["enabled"] else "disabled",
                        )
                    )
            elif args.sources_command == "show":
                source = store.get_source(engine, args.source_code)
                print("Type: {}".format(source["source_type"]))
                print("Provider: {}".format(source["provider"]))
                print("Reference URL: {}".format(source["reference_url"] or "unknown"))
                print("Enabled: {}".format("yes" if source["enabled"] else "no"))
                _render_source_status(source)
            elif args.sources_command in {"enable", "disable"}:
                enabled = args.sources_command == "enable"
                changed = store.set_source_enabled(engine, args.source_code, enabled)
                print(
                    "Source {} {}.".format(
                        args.source_code,
                        "enabled" if enabled else "disabled",
                    )
                )
                if not changed:
                    print("No change.")
            elif args.sources_command == "status":
                statuses = store.get_status(engine, args.source_code)
                for status in statuses:
                    _render_source_status(status)
            elif args.sources_command == "history":
                history = store.get_history(
                    engine, args.source_code, limit=args.limit
                )
                if not history:
                    print("No source runs have been recorded.")
                for run in history:
                    print(
                        "{} run {} — {} — started {} — finished {} — received {}, "
                        "processed {}, created {}, updated {} — error {}".format(
                            run["source_code"],
                            run["id"],
                            run["status"],
                            run["started_at"],
                            run["finished_at"] or "in progress",
                            run["records_received"],
                            run["records_processed"],
                            run["records_created"],
                            run["records_updated"],
                            run["error_code"] or "none",
                        )
                    )
                    diagnostic = RecordValidationDiagnostic.from_json(
                        run["diagnostic_context"]
                    )
                    _render_record_validation_diagnostic(diagnostic)
        finally:
            engine.dispose()
        return 0
    except ConfigurationError:
        print("Invalid application configuration.", file=sys.stderr)
        return 2
    except ValueError as error:
        print("Invalid Sources input: {}".format(error), file=sys.stderr)
        return 2
    except OSError:
        print("Unable to access the configured local Sources database.", file=sys.stderr)
        return 2
    except ImportError:
        print(
            "Sources dependencies are unavailable. Install the project dependencies first.",
            file=sys.stderr,
        )
        return 2
    except RuntimeError:
        print(
            "Source Registry database is missing required state. Check that migrations were applied.",
            file=sys.stderr,
        )
        return 2
    except Exception as error:
        try:
            from sqlalchemy.exc import SQLAlchemyError
        except ImportError:
            raise
        if isinstance(error, SQLAlchemyError):
            print(
                "Source Registry database operation failed. Check that migrations were explicitly applied.",
                file=sys.stderr,
            )
            return 2
        raise


def _render_source_status(status: dict) -> None:
    if "code" in status:
        print(
            "Source: {} — {} — {}".format(
                status["code"],
                status.get("name", status["code"]),
                "enabled" if status.get("enabled") else "disabled",
            )
        )
    print("Status: {}".format(status["status"]))
    print("Last attempt: {}".format(status["last_attempt_at"] or "never"))
    print("Last success: {}".format(status["last_success_at"] or "never"))
    print("Cursor: {}".format("set" if status["cursor_set"] else "not set"))
    print("Last error code: {}".format(status["last_error_code"] or "none"))
    print("Consecutive failures: {}".format(status["consecutive_failures"]))


def _run_recovery_command(args: argparse.Namespace) -> int:
    engine = None
    try:
        settings = Settings.from_env()
        if not settings.database_path.is_file():
            print(
                "Source Registry database is not initialized. Run the explicit db upgrade command first.",
                file=sys.stderr,
            )
            return 2

        from security_agent.db import create_sqlite_engine
        from security_agent.sync import recovery as recovery_module
        from security_agent.sync.clock import SystemClock

        engine = create_sqlite_engine(settings.database_path)
        clock = SystemClock()
        if args.recovery_command == "show":
            inspection = recovery_module.inspect_recovery(
                engine, args.source_code, clock, policy=settings.sync_policy
            )
            _render_recovery_inspection(inspection)
            return 0

        action = args.recovery_command
        try:
            recovery_module.require_mutation_source(args.source_code)
        except recovery_module.RecoveryUnsupportedSourceError as error:
            print(str(error), file=sys.stderr)
            return 2
        try:
            recovery_module.validate_operator_reason(args.reason)
        except ValueError as error:
            print("Invalid recovery reason: {}".format(error), file=sys.stderr)
            return 2

        inspection = recovery_module.inspect_recovery(engine, args.source_code, clock)
        _render_recovery_action_summary(inspection, action, args.reason.strip())

        if not args.yes:
            if not sys.stdin.isatty():
                print(
                    "Non-interactive recovery requires the explicit --yes flag.",
                    file=sys.stderr,
                )
                return 2
            prompt = (
                "Retry this page after operator review?"
                if action == "retry"
                else "Abandon this failed session?"
            )
            try:
                answer = input("{} [y/N] ".format(prompt))
            except EOFError:
                answer = ""
            if answer.strip().lower() not in {"y", "yes"}:
                print("Recovery cancelled.")
                return 1

        try:
            if action == "retry":
                result = recovery_module.retry_page(
                    engine,
                    args.source_code,
                    operator_reason=args.reason,
                    clock=clock,
                )
            else:
                result = recovery_module.abandon_session(
                    engine,
                    args.source_code,
                    operator_reason=args.reason,
                    clock=clock,
                )
        except recovery_module.RecoveryRefused as error:
            print(
                "Recovery refused ({}): {}".format(error.reason_code, error),
                file=sys.stderr,
            )
            return 1
        except recovery_module.RecoveryUnsupportedSourceError as error:
            print(str(error), file=sys.stderr)
            return 2

        _render_recovery_result(result)
        return 0
    except ConfigurationError:
        print("Invalid application configuration.", file=sys.stderr)
        return 2
    except SourceNotFoundError:
        print("Unknown source code.", file=sys.stderr)
        return 2
    except ValueError as error:
        print("Invalid recovery input: {}".format(error), file=sys.stderr)
        return 2
    except OSError:
        print(
            "Unable to access the configured local Sources database.",
            file=sys.stderr,
        )
        return 2
    except ImportError:
        print(
            "Recovery dependencies are unavailable. Install the project dependencies first.",
            file=sys.stderr,
        )
        return 2
    except Exception as error:
        try:
            from sqlalchemy.exc import SQLAlchemyError
        except ImportError:
            raise
        if isinstance(error, SQLAlchemyError):
            print(
                "Source Registry database operation failed. Check that migrations were explicitly applied.",
                file=sys.stderr,
            )
            return 2
        raise
    finally:
        if engine is not None:
            engine.dispose()


def _render_recovery_inspection(inspection) -> None:
    print(
        "Source: {} — {} — {}".format(
            inspection.source_code,
            inspection.source_name,
            "enabled" if inspection.source_enabled else "disabled",
        )
    )
    print("Sync status: {}".format(inspection.sync_status or "unknown"))
    print("Last attempt: {}".format(inspection.last_attempt_at or "never"))
    print("Last success: {}".format(inspection.last_success_at or "never"))
    print(
        "Consecutive failures: {}".format(
            inspection.consecutive_failures
            if inspection.consecutive_failures is not None
            else "unknown"
        )
    )
    print("Last error code: {}".format(inspection.last_error_code or "none"))
    print(
        "Needs review: {}".format(
            "yes"
            if inspection.needs_review
            else ("no" if inspection.needs_review is False else "unknown")
        )
    )

    if inspection.session is None:
        print("Session: none")
    else:
        session = inspection.session
        print(
            "Session: {} — {}/{} — window {} — created {}".format(
                session.session_id,
                session.mode,
                session.phase,
                session.window_index,
                session.created_at,
            )
        )
    if inspection.cursor_set is None:
        print("Cursor: unknown")
    elif inspection.cursor_set:
        print(
            "Cursor: set — fingerprint {}".format(inspection.cursor_fingerprint)
        )
    else:
        print("Cursor: not set")

    if inspection.page_error is None:
        print("Page error: none")
    else:
        page_error = inspection.page_error
        print(
            "Page error: {} — {} window {} — session {}".format(
                page_error.page_error_key,
                page_error.phase,
                page_error.window_index,
                page_error.session_id,
            )
        )
        print("  Failure count: {}".format(page_error.failure_count))
        print(
            "  Last error code: {}".format(page_error.last_error_code or "none")
        )
        if page_error.next_retry_at is None:
            print("  Next retry: invalid")
        else:
            if page_error.retry_due is None:
                retry_state = "unknown"
            elif page_error.retry_due:
                retry_state = "due"
            else:
                retry_state = "not due"
            print(
                "  Next retry: {} ({})".format(
                    page_error.next_retry_at, retry_state
                )
            )

    if inspection.active_run is None:
        print("Active run: none (lease not held)")
    else:
        active_run = inspection.active_run
        if active_run.lease_expired is None:
            lease_state = "unknown"
        elif active_run.lease_expired:
            lease_state = "expired"
        else:
            lease_state = "unexpired"
        print(
            "Active run: {} — {} — lease expires {} ({})".format(
                active_run.run_id,
                active_run.status or "unknown",
                active_run.lease_expires_at or "unknown",
                lease_state,
            )
        )

    if inspection.next_action is None:
        print("Next scheduled action: undetermined (state is not scheduler-ready)")
    else:
        print(
            "Next scheduled action: {}".format(
                "{}{}".format(
                    inspection.next_action,
                    " — {}".format(inspection.next_action_reason)
                    if inspection.next_action_reason
                    else "",
                )
            )
        )

    if not inspection.recent_audit_events:
        print("Recent recovery events: none")
    else:
        print("Recent recovery events:")
        for event in inspection.recent_audit_events:
            print(
                "  {} — {} — run {} — operator reason: {}".format(
                    event.created_at,
                    event.action,
                    event.run_id,
                    event.operator_reason,
                )
            )

    if not inspection.findings:
        print("Findings: none")
    else:
        print("Findings:")
        for finding in inspection.findings:
            print("  - {}".format(finding))


def _render_recovery_action_summary(inspection, action: str, reason: str) -> None:
    print("Recovery {} requested for {}.".format(action, inspection.source_code))
    if inspection.session is not None:
        print("  Session: {}".format(inspection.session.session_id))
    else:
        print("  Session: unknown")
    if inspection.cursor_set:
        print(
            "  Cursor: set — fingerprint {}".format(inspection.cursor_fingerprint)
        )
    elif inspection.cursor_set is False:
        print("  Cursor: not set")
    else:
        print("  Cursor: unknown")
    if inspection.page_error is not None:
        print(
            "  Page failure count: {} — last error code: {}".format(
                inspection.page_error.failure_count,
                inspection.page_error.last_error_code or "none",
            )
        )
    if inspection.active_run is not None:
        print("  Active run: {}".format(inspection.active_run.run_id))
    print("  Needs review: {}".format("yes" if inspection.needs_review else "no"))
    if action == "retry":
        print(
            "  Effect: clear needs_review; the next normal sync retries the exact "
            "same page with the session and cursor preserved."
        )
    else:
        print(
            "  Effect: clear the failed session, cursor and matching page-error "
            "state; source records, revisions, correlations, claims, assessments, "
            "Outbox entries, success timestamps and historical runs are preserved; "
            "the source is not enabled and no new sync is started."
        )
    print("  Operator reason: {}".format(reason))
    for finding in inspection.findings:
        print("  Finding: {}".format(finding))


def _render_recovery_result(result) -> None:
    print("Recovery {} applied.".format(result.action))
    print("  Source: {}".format(result.source_code))
    print("  Session: {}".format(result.session_id))
    print("  Cursor fingerprint: {}".format(result.cursor_fingerprint))
    print("  Page failure count: {}".format(result.failure_count))
    print("  Audit event: {} (run {})".format(result.audit_event_id, result.run_id))
    if result.action == "retry":
        print(
            "  Needs review cleared. Run 'security-agent sync ubuntu_oval' to "
            "retry the page."
        )
    else:
        if result.orphan_run_finalized:
            print("  Expired orphan run finalized as RUN_INTERRUPTED.")
        print(
            "  Failed session, cursor and matching page-error state cleared."
        )


def _render_record_validation_diagnostic(
    diagnostic: RecordValidationDiagnostic | None,
    *,
    file=None,
) -> None:
    if diagnostic is None:
        return
    details = ["category={}".format(diagnostic.category)]
    if diagnostic.external_record_id is not None:
        details.append("CVE={}".format(diagnostic.external_record_id))
    if diagnostic.payload_size_bytes is not None:
        details.append("payload_bytes={}".format(diagnostic.payload_size_bytes))
    if diagnostic.phase is not None:
        details.append("phase={}".format(diagnostic.phase))
    if diagnostic.window_index is not None:
        details.append("window={}".format(diagnostic.window_index))
    print("Record validation: {}".format("; ".join(details)), file=file)


def _render_post_sync_assessment(
    summary: PostSyncAssessmentSummary | None,
) -> None:
    if summary is None:
        return
    if summary.status == "skipped":
        print(
            "Post-sync Assessment: skipped; reason={}".format(
                summary.reason_code or "unspecified"
            )
        )
        return
    if summary.status == "failed":
        print(
            "Post-sync Assessment: failed; reason={}".format(
                summary.reason_code or "unspecified"
            )
        )
        return
    print(
        "Post-sync Assessment: completed; snapshot={}; considered={}; "
        "persisted={}; unchanged={}; skipped={}; prefilter_skipped={}; "
        "failed={}".format(
            summary.inventory_snapshot_id,
            summary.considered_vulnerabilities,
            summary.persisted_assessments,
            summary.unchanged_assessments,
            summary.skipped_assessments,
            summary.prefilter_skipped_assessments,
            summary.failed_assessments,
        )
    )
    print(
        "Post-sync Assessment shadow: correct_skip={}; correct_assess={}; "
        "miss={}; false_skip={}; false_skip_inconsistent={}; "
        "error_after_would_skip={}; guard_skip={}; assessment_failed={}".format(
            summary.shadow_correct_skips,
            summary.shadow_correct_assessments,
            summary.shadow_conservative_misses,
            summary.shadow_false_skips,
            summary.shadow_false_skip_inconsistencies,
            summary.shadow_assessment_errors_after_would_skip,
            summary.shadow_guard_skips,
            summary.shadow_assessment_failures,
        )
    )


def _render_failed_source_run(settings: Settings, error: Exception) -> None:
    """Render persisted failed-run counters without masking the primary error."""
    run_id = getattr(error, "source_run_id", None)
    if type(run_id) is not int or run_id < 1:
        return
    try:
        if not settings.database_path.is_file():
            return
        from security_agent.db import create_sqlite_engine
        from security_agent.sources import store

        engine = create_sqlite_engine(settings.database_path)
        try:
            source_run = store.get_source_run(engine, run_id)
        finally:
            engine.dispose()
        if source_run is None or source_run["status"] != "failed":
            return
        print("Failed run: {}".format(source_run["id"]))
        print("Failed run records received: {}".format(source_run["records_received"]))
        print(
            "Failed run records processed: {}".format(source_run["records_processed"])
        )
        print("Failed run created: {}".format(source_run["records_created"]))
        print("Failed run updated: {}".format(source_run["records_updated"]))
    except Exception:
        return


def _render_nvd_scheduler_skip(outcome: NvdSyncResult) -> None:
    decision = outcome.decision
    print("NVD synchronization skipped.")
    print("Action: {}".format(decision.action.value))
    print("Reason: {}".format(decision.reason or "unspecified"))
    if decision.session_id is not None and decision.action in {
        ScheduleAction.CONTINUE_SESSION,
        ScheduleAction.RETRY_PAGE,
    }:
        print("Session ID: {}".format(decision.session_id))


def _render_nvd_run(
    sync_result: SyncResult, *, run_number: int | None = None
) -> None:
    if run_number is not None:
        print("NVD synchronization pass {}.".format(run_number))
    elif sync_result.session_pending:
        print("NVD synchronization pass completed; the active session continues.")
    else:
        print("NVD synchronization completed.")
    print("Run ID: {}".format(sync_result.source_run_id))
    print("Status: {}".format(sync_result.status))
    print("Records received: {}".format(sync_result.records_received))
    print("Records processed: {}".format(sync_result.records_processed))
    print("Created: {}".format(sync_result.records_created))
    print("Updated: {}".format(sync_result.records_updated))
    print(
        "Session continues: {}".format(
            "yes" if sync_result.session_pending else "no"
        )
    )


def _render_nvd_sync_summary(
    *, runs: int, totals: dict[str, int], status: str, duration: float
) -> None:
    print("NVD synchronization summary.")
    print("Runs: {}".format(runs))
    print("Records received: {}".format(totals["records_received"]))
    print("Records processed: {}".format(totals["records_processed"]))
    print("Created: {}".format(totals["records_created"]))
    print("Updated: {}".format(totals["records_updated"]))
    print("Session status: {}".format(status))
    print("Duration: {:.2f} seconds".format(duration))


def _run_nvd_sync_until_complete(
    settings: Settings, max_runs: int, started: float
) -> int:
    totals = {
        "records_received": 0,
        "records_processed": 0,
        "records_created": 0,
        "records_updated": 0,
    }
    completed_runs = 0

    def report(status: str) -> None:
        _render_nvd_sync_summary(
            runs=completed_runs,
            totals=totals,
            status=status,
            duration=max(0.0, time.monotonic() - started),
        )

    try:
        for run_number in range(1, max_runs + 1):
            outcome = run_nvd_sync(settings)
            sync_result = outcome.sync_result
            if sync_result is None:
                _render_nvd_scheduler_skip(outcome)
                action = outcome.decision.action
                if completed_runs == 0 and action is ScheduleAction.NOT_DUE:
                    report("not started (NOT_DUE)")
                    return 0
                report("incomplete (stopped: {})".format(action.value))
                print(
                    "NVD session was not confirmed complete; stopping after Scheduler action {}.".format(
                        action.value
                    ),
                    file=sys.stderr,
                )
                return 2

            completed_runs += 1
            for name in totals:
                totals[name] += getattr(sync_result, name)
            _render_nvd_run(sync_result, run_number=run_number)
            _render_post_sync_assessment(outcome.post_sync_assessment)

            if not sync_result.session_pending:
                report("complete")
                return 0

            if run_number == max_runs:
                print(
                    "NVD session remains incomplete: --max-runs limit ({}) reached.".format(
                        max_runs
                    ),
                    file=sys.stderr,
                )
                report("incomplete (max-runs reached)")
                return 2

            time.sleep(1)
    except KeyboardInterrupt:
        report("interrupted")
        print(
            "NVD synchronization interrupted; completion was not confirmed.",
            file=sys.stderr,
        )
        return 130
    except Exception as error:
        report("incomplete (error)")
        _render_failed_source_run(settings, error)
        raise

    raise AssertionError("until-complete loop exited without a result.")


def _run_nvd_sync_command(
    *, until_complete: bool = False, max_runs: int = 1000
) -> int:
    started = time.monotonic()
    try:
        settings = Settings.from_env()
        configure_logging(settings.log_level)
        if until_complete:
            return _run_nvd_sync_until_complete(settings, max_runs, started)
        outcome = run_nvd_sync(settings)
    except ConfigurationError:
        print("Invalid application configuration.", file=sys.stderr)
        return 2
    except FileNotFoundError:
        print(
            "Configured database file was not found. Initialize it with the explicit db upgrade command.",
            file=sys.stderr,
        )
        return 2
    except NvdSourceNotRegisteredError:
        print(
            "NVD is not registered in the configured database. Check that migrations were applied.",
            file=sys.stderr,
        )
        return 2
    except SyncError as error:
        print("NVD synchronization failed: {}".format(error), file=sys.stderr)
        if isinstance(error, SyncExecutionError):
            _render_record_validation_diagnostic(
                error.diagnostic_context, file=sys.stderr
            )
        return 2
    except OSError:
        print("Unable to access the configured NVD database.", file=sys.stderr)
        return 2
    except Exception as error:
        try:
            from sqlalchemy.exc import SQLAlchemyError
        except ImportError:
            raise
        if isinstance(error, SQLAlchemyError):
            print(
                "NVD database operation failed. Check the database and applied migrations.",
                file=sys.stderr,
            )
            return 2
        raise

    decision = outcome.decision
    sync_result = outcome.sync_result
    if sync_result is None:
        _render_nvd_scheduler_skip(outcome)
        return 0

    _render_nvd_run(sync_result)
    _render_post_sync_assessment(outcome.post_sync_assessment)
    if decision.session_id is not None and decision.action in {
        ScheduleAction.CONTINUE_SESSION,
        ScheduleAction.RETRY_PAGE,
    }:
        print("Session ID: {}".format(decision.session_id))
    return 0


def _render_cisa_scheduler_skip(outcome: CisaKevSyncResult) -> None:
    decision = outcome.decision
    print("CISA KEV synchronization skipped.")
    print("Action: {}".format(decision.action.value))
    print("Reason: {}".format(decision.reason or "unspecified"))


def _render_cisa_run(sync_result: SyncResult, *, run_number: int | None = None) -> None:
    if run_number is not None:
        print("CISA KEV synchronization pass {}.".format(run_number))
    elif sync_result.session_pending:
        print("CISA KEV pass completed; the snapshot session continues.")
    else:
        print("CISA KEV synchronization completed.")
    print("Run ID: {}".format(sync_result.source_run_id))
    print("Status: {}".format(sync_result.status))
    print("Records received: {}".format(sync_result.records_received))
    print("Records processed: {}".format(sync_result.records_processed))
    print("Created: {}".format(sync_result.records_created))
    print("Updated: {}".format(sync_result.records_updated))
    print("Session continues: {}".format("yes" if sync_result.session_pending else "no"))


def _run_cisa_sync_until_complete(
    settings: Settings, max_runs: int, started: float
) -> int:
    totals = {
        "records_received": 0,
        "records_processed": 0,
        "records_created": 0,
        "records_updated": 0,
    }
    completed_runs = 0

    def report(status: str) -> None:
        print("CISA KEV synchronization summary.")
        print("Runs: {}".format(completed_runs))
        print("Records received: {}".format(totals["records_received"]))
        print("Records processed: {}".format(totals["records_processed"]))
        print("Created: {}".format(totals["records_created"]))
        print("Updated: {}".format(totals["records_updated"]))
        print("Session status: {}".format(status))
        print("Duration: {:.2f} seconds".format(max(0.0, time.monotonic() - started)))

    try:
        for run_number in range(1, max_runs + 1):
            outcome = run_cisa_kev_sync(settings)
            sync_result = outcome.sync_result
            if sync_result is None:
                _render_cisa_scheduler_skip(outcome)
                action = outcome.decision.action
                if completed_runs == 0 and action is ScheduleAction.NOT_DUE:
                    report("not started (NOT_DUE)")
                    return 0
                report("incomplete (stopped: {})".format(action.value))
                print(
                    "CISA KEV snapshot was not confirmed complete; stopping after Scheduler action {}.".format(
                        action.value
                    ),
                    file=sys.stderr,
                )
                return 2

            completed_runs += 1
            for name in totals:
                totals[name] += getattr(sync_result, name)
            _render_cisa_run(sync_result, run_number=run_number)
            _render_post_sync_assessment(outcome.post_sync_assessment)
            if not sync_result.session_pending:
                report("complete")
                return 0
            if run_number == max_runs:
                print(
                    "CISA KEV snapshot remains incomplete: --max-runs limit ({}) reached.".format(
                        max_runs
                    ),
                    file=sys.stderr,
                )
                report("incomplete (max-runs reached)")
                return 2
            time.sleep(1)
    except KeyboardInterrupt:
        report("interrupted")
        print(
            "CISA KEV synchronization interrupted; completion was not confirmed.",
            file=sys.stderr,
        )
        return 130
    except Exception as error:
        report("incomplete (error)")
        _render_failed_source_run(settings, error)
        raise
    raise AssertionError("until-complete loop exited without a result.")


def _run_cisa_kev_sync_command(
    *, until_complete: bool = False, max_runs: int = 1000
) -> int:
    started = time.monotonic()
    try:
        settings = Settings.from_env()
        configure_logging(settings.log_level)
        if until_complete:
            return _run_cisa_sync_until_complete(settings, max_runs, started)
        outcome = run_cisa_kev_sync(settings)
    except ConfigurationError:
        print("Invalid application configuration.", file=sys.stderr)
        return 2
    except FileNotFoundError:
        print(
            "Configured database file was not found. Initialize it with the explicit db upgrade command.",
            file=sys.stderr,
        )
        return 2
    except CisaKevSourceNotRegisteredError:
        print(
            "CISA KEV is not registered in the configured database. Check that migrations were applied.",
            file=sys.stderr,
        )
        return 2
    except SyncError as error:
        print("CISA KEV synchronization failed: {}".format(error), file=sys.stderr)
        if isinstance(error, SyncExecutionError):
            _render_record_validation_diagnostic(
                error.diagnostic_context, file=sys.stderr
            )
        return 2
    except OSError:
        print("Unable to access the configured CISA KEV database.", file=sys.stderr)
        return 2
    except Exception as error:
        try:
            from sqlalchemy.exc import SQLAlchemyError
        except ImportError:
            raise
        if isinstance(error, SQLAlchemyError):
            print(
                "CISA KEV database operation failed. Check the database and applied migrations.",
                file=sys.stderr,
            )
            return 2
        raise

    if outcome.sync_result is None:
        _render_cisa_scheduler_skip(outcome)
        return 0
    _render_cisa_run(outcome.sync_result)
    _render_post_sync_assessment(outcome.post_sync_assessment)
    if outcome.decision.session_id is not None and outcome.decision.action in {
        ScheduleAction.CONTINUE_SESSION,
        ScheduleAction.RETRY_PAGE,
    }:
        print("Session ID: {}".format(outcome.decision.session_id))
    return 0


def _render_nginx_security_scheduler_skip(
    outcome: NginxSecuritySyncResult,
) -> None:
    decision = outcome.decision
    print("NGINX Security synchronization skipped.")
    print("Action: {}".format(decision.action.value))
    print("Reason: {}".format(decision.reason or "unspecified"))


def _render_nginx_security_run(
    sync_result: SyncResult, *, run_number: int | None = None
) -> None:
    if run_number is not None:
        print("NGINX Security synchronization pass {}.".format(run_number))
    elif sync_result.session_pending:
        print("NGINX Security pass completed; the snapshot session continues.")
    else:
        print("NGINX Security synchronization completed.")
    print("Run ID: {}".format(sync_result.source_run_id))
    print("Status: {}".format(sync_result.status))
    print("Records received: {}".format(sync_result.records_received))
    print("Records processed: {}".format(sync_result.records_processed))
    print("Created: {}".format(sync_result.records_created))
    print("Updated: {}".format(sync_result.records_updated))
    print("Session continues: {}".format("yes" if sync_result.session_pending else "no"))


def _run_nginx_security_until_complete(
    settings: Settings, max_runs: int, started: float
) -> int:
    totals = {
        "records_received": 0,
        "records_processed": 0,
        "records_created": 0,
        "records_updated": 0,
    }
    completed_runs = 0

    def report(status: str) -> None:
        print("NGINX Security synchronization summary.")
        print("Runs: {}".format(completed_runs))
        print("Records received: {}".format(totals["records_received"]))
        print("Records processed: {}".format(totals["records_processed"]))
        print("Created: {}".format(totals["records_created"]))
        print("Updated: {}".format(totals["records_updated"]))
        print("Session status: {}".format(status))
        print("Duration: {:.2f} seconds".format(max(0.0, time.monotonic() - started)))

    try:
        for run_number in range(1, max_runs + 1):
            outcome = run_nginx_security_sync(settings)
            sync_result = outcome.sync_result
            if sync_result is None:
                _render_nginx_security_scheduler_skip(outcome)
                action = outcome.decision.action
                if completed_runs == 0 and action is ScheduleAction.NOT_DUE:
                    report("not started (NOT_DUE)")
                    return 0
                report("incomplete (stopped: {})".format(action.value))
                print(
                    "NGINX Security snapshot was not confirmed complete; stopping after Scheduler action {}.".format(
                        action.value
                    ),
                    file=sys.stderr,
                )
                return 2

            completed_runs += 1
            for name in totals:
                totals[name] += getattr(sync_result, name)
            _render_nginx_security_run(sync_result, run_number=run_number)
            _render_post_sync_assessment(outcome.post_sync_assessment)
            if not sync_result.session_pending:
                report("complete")
                return 0
            if run_number == max_runs:
                print(
                    "NGINX Security snapshot remains incomplete: --max-runs limit ({}) reached.".format(
                        max_runs
                    ),
                    file=sys.stderr,
                )
                report("incomplete (max-runs reached)")
                return 2
            time.sleep(1)
    except KeyboardInterrupt:
        report("interrupted")
        print(
            "NGINX Security synchronization interrupted; completion was not confirmed.",
            file=sys.stderr,
        )
        return 130
    except Exception as error:
        report("incomplete (error)")
        _render_failed_source_run(settings, error)
        raise
    raise AssertionError("until-complete loop exited without a result.")


def _run_nginx_security_sync_command(
    *, until_complete: bool = False, max_runs: int = 1000
) -> int:
    started = time.monotonic()
    try:
        settings = Settings.from_env()
        configure_logging(settings.log_level)
        if until_complete:
            return _run_nginx_security_until_complete(settings, max_runs, started)
        outcome = run_nginx_security_sync(settings)
    except ConfigurationError:
        print("Invalid application configuration.", file=sys.stderr)
        return 2
    except FileNotFoundError:
        print(
            "Configured database file was not found. Initialize it with the explicit db upgrade command.",
            file=sys.stderr,
        )
        return 2
    except NginxSecuritySourceNotRegisteredError:
        print(
            "NGINX Security is not registered in the configured database. Check that migrations were applied.",
            file=sys.stderr,
        )
        return 2
    except SyncError as error:
        print("NGINX Security synchronization failed: {}".format(error), file=sys.stderr)
        if isinstance(error, SyncExecutionError):
            _render_record_validation_diagnostic(
                error.diagnostic_context, file=sys.stderr
            )
        return 2
    except OSError:
        print("Unable to access the configured NGINX Security database.", file=sys.stderr)
        return 2
    except Exception as error:
        try:
            from sqlalchemy.exc import SQLAlchemyError
        except ImportError:
            raise
        if isinstance(error, SQLAlchemyError):
            print(
                "NGINX Security database operation failed. Check the database and applied migrations.",
                file=sys.stderr,
            )
            return 2
        raise

    if outcome.sync_result is None:
        _render_nginx_security_scheduler_skip(outcome)
        return 0
    _render_nginx_security_run(outcome.sync_result)
    _render_post_sync_assessment(outcome.post_sync_assessment)
    if outcome.decision.session_id is not None and outcome.decision.action in {
        ScheduleAction.CONTINUE_SESSION,
        ScheduleAction.RETRY_PAGE,
    }:
        print("Session ID: {}".format(outcome.decision.session_id))
    return 0


def _render_ubuntu_oval_scheduler_skip(outcome: UbuntuOvalSyncResult) -> None:
    decision = outcome.decision
    print("Ubuntu OVAL synchronization skipped.")
    print("Action: {}".format(decision.action.value))
    print("Reason: {}".format(decision.reason or "unspecified"))


def _render_ubuntu_oval_run(
    sync_result: SyncResult, *, run_number: int | None = None
) -> None:
    if run_number is not None:
        print("Ubuntu OVAL synchronization pass {}.".format(run_number))
    elif sync_result.session_pending:
        print("Ubuntu OVAL pass completed; the snapshot session continues.")
    else:
        print("Ubuntu OVAL synchronization completed.")
    print("Run ID: {}".format(sync_result.source_run_id))
    print("Status: {}".format(sync_result.status))
    print("Records received: {}".format(sync_result.records_received))
    print("Records processed: {}".format(sync_result.records_processed))
    print("Created: {}".format(sync_result.records_created))
    print("Updated: {}".format(sync_result.records_updated))
    print("Session continues: {}".format("yes" if sync_result.session_pending else "no"))


def _run_ubuntu_oval_until_complete(
    settings: Settings, max_runs: int, started: float
) -> int:
    totals = {
        "records_received": 0,
        "records_processed": 0,
        "records_created": 0,
        "records_updated": 0,
    }
    completed_runs = 0

    def report(status: str) -> None:
        print("Ubuntu OVAL synchronization summary.")
        print("Runs: {}".format(completed_runs))
        print("Records received: {}".format(totals["records_received"]))
        print("Records processed: {}".format(totals["records_processed"]))
        print("Created: {}".format(totals["records_created"]))
        print("Updated: {}".format(totals["records_updated"]))
        print("Session status: {}".format(status))
        print("Duration: {:.2f} seconds".format(max(0.0, time.monotonic() - started)))

    try:
        for run_number in range(1, max_runs + 1):
            outcome = run_ubuntu_oval_sync(settings)
            sync_result = outcome.sync_result
            if sync_result is None:
                _render_ubuntu_oval_scheduler_skip(outcome)
                action = outcome.decision.action
                if completed_runs == 0 and action is ScheduleAction.NOT_DUE:
                    report("not started (NOT_DUE)")
                    return 0
                report("incomplete (stopped: {})".format(action.value))
                print(
                    "Ubuntu OVAL snapshot was not confirmed complete; stopping after Scheduler action {}.".format(
                        action.value
                    ),
                    file=sys.stderr,
                )
                return 2

            completed_runs += 1
            for name in totals:
                totals[name] += getattr(sync_result, name)
            _render_ubuntu_oval_run(sync_result, run_number=run_number)
            _render_post_sync_assessment(outcome.post_sync_assessment)
            if not sync_result.session_pending:
                report("complete")
                return 0
            if run_number == max_runs:
                print(
                    "Ubuntu OVAL snapshot remains incomplete: --max-runs limit ({}) reached.".format(
                        max_runs
                    ),
                    file=sys.stderr,
                )
                report("incomplete (max-runs reached)")
                return 2
            time.sleep(1)
    except KeyboardInterrupt:
        report("interrupted")
        print(
            "Ubuntu OVAL synchronization interrupted; completion was not confirmed.",
            file=sys.stderr,
        )
        return 130
    except Exception as error:
        report("incomplete (error)")
        _render_failed_source_run(settings, error)
        raise
    raise AssertionError("until-complete loop exited without a result.")


def _run_ubuntu_oval_sync_command(
    *, until_complete: bool = False, max_runs: int = 1000
) -> int:
    started = time.monotonic()
    try:
        settings = Settings.from_env()
        configure_logging(settings.log_level)
        if until_complete:
            return _run_ubuntu_oval_until_complete(settings, max_runs, started)
        outcome = run_ubuntu_oval_sync(settings)
    except ConfigurationError:
        print("Invalid application configuration.", file=sys.stderr)
        return 2
    except FileNotFoundError:
        print(
            "Configured database file was not found. Initialize it with the explicit db upgrade command.",
            file=sys.stderr,
        )
        return 2
    except UbuntuOvalSourceNotRegisteredError:
        print(
            "Ubuntu OVAL is not registered in the configured database. Check that migrations were applied.",
            file=sys.stderr,
        )
        return 2
    except SyncError as error:
        print("Ubuntu OVAL synchronization failed: {}".format(error), file=sys.stderr)
        if isinstance(error, SyncExecutionError):
            _render_record_validation_diagnostic(
                error.diagnostic_context, file=sys.stderr
            )
        return 2
    except OSError:
        print("Unable to access the configured Ubuntu OVAL database.", file=sys.stderr)
        return 2
    except Exception as error:
        try:
            from sqlalchemy.exc import SQLAlchemyError
        except ImportError:
            raise
        if isinstance(error, SQLAlchemyError):
            print(
                "Ubuntu OVAL database operation failed. Check the database and applied migrations.",
                file=sys.stderr,
            )
            return 2
        raise

    if outcome.sync_result is None:
        _render_ubuntu_oval_scheduler_skip(outcome)
        return 0
    _render_ubuntu_oval_run(outcome.sync_result)
    _render_post_sync_assessment(outcome.post_sync_assessment)
    if outcome.decision.session_id is not None and outcome.decision.action in {
        ScheduleAction.CONTINUE_SESSION,
        ScheduleAction.RETRY_PAGE,
    }:
        print("Session ID: {}".format(outcome.decision.session_id))
    return 0


def _render_outbox_message(message) -> tuple[str | None, str | None]:
    from security_agent.notifications.exceptions import (
        NotificationFormattingError,
        NotificationMessageTooLongError,
        NotificationPayloadError,
    )
    from security_agent.notifications.payload import render_notification_payload

    try:
        return render_notification_payload(message.payload_json), None
    except NotificationMessageTooLongError:
        return None, "message_too_long"
    except (NotificationFormattingError, NotificationPayloadError):
        return None, "invalid_payload"


def _health_cutoff(overdue_seconds: int) -> str:
    """Return the canonical UTC cutoff for the given overdue threshold."""
    cutoff = datetime.now(timezone.utc) - timedelta(seconds=overdue_seconds)
    return cutoff.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _attention_reason(message, cutoff: str) -> str:
    """Classify a returned attention row for operator display."""
    if message.status in {"failed_permanent", "uncertain"}:
        return "terminal"
    if message.status == "sending":
        return "stale_sending"
    return "overdue_pending"


def _run_notify_command(args: argparse.Namespace) -> int:
    try:
        settings = Settings.from_env()
    except ConfigurationError:
        print(
            "Invalid application configuration; check the documented environment variables.",
            file=sys.stderr,
        )
        return 2

    configure_notify_logging(settings.log_level)

    if not settings.database_path.is_file():
        print(
            "Notification database is not initialized. Run the explicit db upgrade command first.",
            file=sys.stderr,
        )
        return 2

    engine = None
    try:
        from security_agent.db import create_sqlite_engine
        from security_agent.outbox.exceptions import OutboxTransitionError
        from security_agent.outbox.store import OutboxStore

        engine = create_sqlite_engine(settings.database_path)
        store = OutboxStore()
        if args.notify_command == "health":
            cutoff = _health_cutoff(args.overdue_seconds)
            with engine.connect() as connection:
                counts = store.count_by_status(connection)
                attention_count = store.count_attention(connection, cutoff=cutoff)
                attention_rows = store.list_attention(
                    connection, cutoff=cutoff, limit=args.limit
                )
            healthy = attention_count == 0
            print("Outbox health: {}".format("healthy" if healthy else "attention"))
            print(
                "Threshold: overdue_seconds={} cutoff={}".format(
                    args.overdue_seconds, cutoff
                )
            )
            print(
                "Counts: pending={} sending={} delivered={} "
                "failed_permanent={} uncertain={}".format(
                    counts.get("pending", 0),
                    counts.get("sending", 0),
                    counts.get("delivered", 0),
                    counts.get("failed_permanent", 0),
                    counts.get("uncertain", 0),
                )
            )
            print("Attention: {}".format(attention_count))
            for message in attention_rows:
                print(
                    "#{} status={} attempts={} error={} next={} claimed={} reason={}".format(
                        message.id,
                        message.status,
                        message.attempts,
                        message.last_error_code or "-",
                        message.next_attempt_at,
                        message.claimed_at or "-",
                        _attention_reason(message, cutoff),
                    )
                )
            return 0 if healthy else 1

        if args.notify_command == "list":
            with engine.connect() as connection:
                messages = store.list_messages(
                    connection, status=args.status, limit=args.limit
                )
            if not messages:
                print("No Outbox messages.")
                return 0
            for message in messages:
                print(
                    "#{} {} {} attempts={} next={} error={} external={}".format(
                        message.id,
                        message.status,
                        message.event_type,
                        message.attempts,
                        message.next_attempt_at,
                        message.last_error_code or "-",
                        message.external_id or "-",
                    )
                )
            return 0

        if args.notify_command == "show":
            with engine.connect() as connection:
                message = store.get_by_id(connection, args.message_id)
            if message is None:
                print("Outbox message not found.", file=sys.stderr)
                return 1
            print("Outbox message #{}".format(message.id))
            print("Event key: {}".format(message.event_key))
            print("Event type: {}".format(message.event_type))
            print("Channel: {}".format(message.channel))
            print("Status: {}".format(message.status))
            print("Attempts: {}".format(message.attempts))
            print("Next attempt: {}".format(message.next_attempt_at))
            print("Claimed at: {}".format(message.claimed_at or "-"))
            print("Last error: {}".format(message.last_error_code or "-"))
            print("Delivered at: {}".format(message.delivered_at or "-"))
            print("External ID: {}".format(message.external_id or "-"))
            print("Created at: {}".format(message.created_at))
            text, error_code = _render_outbox_message(message)
            print()
            if error_code is not None:
                print("Message text unavailable: {}".format(error_code))
            else:
                print(text)
            return 0

        if args.notify_command == "retry":
            connection = engine.connect()
            connection.exec_driver_sql("BEGIN IMMEDIATE")
            try:
                message = store.requeue(connection, args.message_id)
                connection.commit()
            except OutboxTransitionError:
                connection.rollback()
                print(
                    "Outbox message cannot be requeued from its current state.",
                    file=sys.stderr,
                )
                return 1
            except BaseException:
                connection.rollback()
                raise
            finally:
                connection.close()
            print("Outbox message #{} requeued.".format(message.id))
            return 0

        if args.notify_command == "run":
            from security_agent.inventory.models import utc_timestamp

            if args.dry_run:
                with engine.connect() as connection:
                    messages = store.list_due(
                        connection, now=utc_timestamp(), limit=args.limit
                    )
                if not messages:
                    print("No due Outbox messages.")
                    return 0
                print("Due Outbox messages: {}".format(len(messages)))
                for message in messages:
                    print()
                    print(
                        "#{} {} (attempts={})".format(
                            message.id, message.event_key, message.attempts
                        )
                    )
                    text, error_code = _render_outbox_message(message)
                    if error_code is not None:
                        print("Message text unavailable: {}".format(error_code))
                    else:
                        print(text)
                return 0

            if not settings.telegram_bot_token or not settings.telegram_chat_id:
                print(
                    "Telegram delivery is not configured; set TELEGRAM_BOT_TOKEN "
                    "and TELEGRAM_CHAT_ID.",
                    file=sys.stderr,
                )
                return 2

            import httpx

            from security_agent.notifications.dispatcher import (
                DispatchPolicy,
                NotificationDispatcher,
            )
            from security_agent.notifications.exceptions import (
                NotificationConfigurationError,
            )
            from security_agent.notifications.telegram import TelegramNotifier
            from security_agent.sync.clock import SystemClock

            try:
                with httpx.Client() as client:
                    notifier = TelegramNotifier(
                        client,
                        bot_token=settings.telegram_bot_token,
                        chat_id=settings.telegram_chat_id,
                    )
                    summary = NotificationDispatcher(
                        engine,
                        store,
                        notifier,
                        SystemClock(),
                        policy=DispatchPolicy(batch_size=args.limit),
                    ).run_once()
            except NotificationConfigurationError:
                print(
                    "Telegram delivery configuration is invalid.",
                    file=sys.stderr,
                )
                return 2

            for item in summary.results:
                print(
                    "#{} result={} status={} attempts={} error_code={} "
                    "next_attempt_at={} external_id={}".format(
                        item.message_id,
                        item.result,
                        item.status,
                        item.attempts,
                        item.error_code or "-",
                        item.next_attempt_at or "-",
                        item.external_id or "-",
                    )
                )
            print(
                "Recovered: {}; delivered: {}; retried: {}; permanent: {}; "
                "uncertain: {}; skipped: {}.".format(
                    len(summary.recovered),
                    len(summary.delivered),
                    len(summary.retried),
                    len(summary.permanent),
                    len(summary.uncertain),
                    len(summary.skipped),
                )
            )
            if any(
                item.status in {"failed_permanent", "uncertain"}
                for item in summary.results
            ):
                return 1
            return 0

        return 0
    except ImportError:
        print(
            "Notification dependencies are unavailable. Install the project dependencies first.",
            file=sys.stderr,
        )
        return 2
    except OSError:
        print(
            "Unable to access the configured local Notification database.",
            file=sys.stderr,
        )
        return 2
    except Exception as error:
        try:
            from sqlalchemy.exc import SQLAlchemyError
        except ImportError:
            raise
        if isinstance(error, SQLAlchemyError):
            print(
                "Notification database operation failed. Check the database and applied migrations.",
                file=sys.stderr,
            )
            return 2
        raise
    finally:
        if engine is not None:
            engine.dispose()


def _run_assessments_command(args: argparse.Namespace) -> int:
    try:
        settings = Settings.from_env()
    except ConfigurationError:
        print("Invalid application configuration.", file=sys.stderr)
        return 2

    if not settings.database_path.is_file():
        print(
            "Assessment database is not initialized. Run the explicit db upgrade command first.",
            file=sys.stderr,
        )
        return 2

    engine = None
    try:
        from security_agent.db import create_sqlite_engine

        engine = create_sqlite_engine(settings.database_path)
        with engine.connect() as connection:
            listing = list_assessments(
                connection,
                status=args.status,
                inventory_snapshot_id=args.snapshot,
                cve_id=args.cve_id,
                reason_code=args.reason_code,
                limit=args.limit,
            )
    except AssessmentListingError as error:
        print("Assessment listing failed: {}".format(error), file=sys.stderr)
        return 1
    except ValueError as error:
        print(
            "Invalid assessment listing request: {}".format(error), file=sys.stderr
        )
        return 2
    except ImportError:
        print(
            "Assessment listing dependencies are unavailable. Install the project dependencies first.",
            file=sys.stderr,
        )
        return 2
    except OSError:
        print(
            "Unable to access the configured local Assessment database.",
            file=sys.stderr,
        )
        return 2
    except Exception as error:
        try:
            from sqlalchemy.exc import SQLAlchemyError
        except ImportError:
            raise
        if isinstance(error, SQLAlchemyError):
            print(
                "Assessment database operation failed. Check the database and applied migrations.",
                file=sys.stderr,
            )
            return 2
        raise
    finally:
        if engine is not None:
            engine.dispose()

    if listing.snapshot is None:
        print("No sealed Inventory snapshot found.")
        return 0

    snapshot = listing.snapshot
    print(
        "Inventory snapshot: #{} revision={} sealed_at={}".format(
            snapshot.id, snapshot.revision, snapshot.sealed_at
        )
    )
    print("Status: {}".format(args.status))
    print(
        "Assessments: total={} displayed={}".format(
            listing.total, len(listing.rows)
        )
    )
    for row in listing.rows:
        summary = " ".join(row.summary.split())
        print(
            "#{} {} vulnerability_id={} status={} reason={} "
            "evaluated_at={} summary={}".format(
                row.assessment_id,
                row.vulnerability_label,
                row.vulnerability_id,
                row.status,
                row.reason_code,
                row.evaluated_at,
                summary,
            )
        )
    return 0


def _run_assess_command(args: argparse.Namespace) -> int:
    try:
        settings = Settings.from_env()
        configure_logging(settings.log_level)
        result = run_ubuntu_assessment(
            settings,
            vulnerability_id=args.vulnerability_id,
            cve_id=args.cve_id,
            inventory_snapshot_id=args.inventory_snapshot_id,
        )
    except ConfigurationError:
        print("Invalid application configuration.", file=sys.stderr)
        return 2
    except FileNotFoundError:
        print(
            "Configured database file was not found. Initialize it with the explicit db upgrade command.",
            file=sys.stderr,
        )
        return 2
    except UbuntuAssessmentError as error:
        print("Ubuntu assessment cannot run: {}".format(error), file=sys.stderr)
        return 1
    except ValueError as error:
        print("Invalid assessment target: {}".format(error), file=sys.stderr)
        return 2
    except Exception as error:
        try:
            from sqlalchemy.exc import SQLAlchemyError
        except ImportError:
            raise
        if isinstance(error, SQLAlchemyError):
            print(
                "Ubuntu assessment database operation failed. Check the database and applied migrations.",
                file=sys.stderr,
            )
            return 2
        raise

    if result.skipped:
        print("Ubuntu assessment skipped.")
        print("Reason: {}".format(result.skip_reason))
        print("Vulnerability ID: {}".format(result.vulnerability_id))
        if result.cve_id:
            print("CVE: {}".format(result.cve_id))
        print("Inventory Snapshot ID: {}".format(result.inventory_snapshot_id))
        return 0

    print("Ubuntu assessment completed.")
    print("Vulnerability ID: {}".format(result.vulnerability_id))
    if result.cve_id:
        print("CVE: {}".format(result.cve_id))
    print("Inventory Snapshot ID: {}".format(result.inventory_snapshot_id))
    print("Status: {}".format(result.status))
    print("Reason: {}".format(result.reason_code))
    print("Assessment ID: {}".format(result.assessment_id))
    print("Persisted: {}".format("yes" if result.persisted else "no"))
    if result.guard_applied:
        print(
            "Negative-verdict guard applied: {} product-scoped exclusion(s).".format(
                result.excluded_claims
            )
        )
    return 0


def _run_backup_command(args: argparse.Namespace) -> int:
    if args.backup_command == "verify":
        try:
            result = verify_backup(args.path)
        except BackupVerificationError as error:
            print("Backup verification failed: {}".format(error), file=sys.stderr)
            return 1
        except OSError:
            print(
                "Backup verification failed: unable to access the backup file.",
                file=sys.stderr,
            )
            return 1

        print("Backup verified.")
        print("Path: {}".format(result.path))
        print("Integrity: ok")
        print("Foreign keys: ok")
        print("Expected tables: present ({})".format(len(EXPECTED_TABLES)))
        print("Alembic version: {}".format(result.alembic_version))
        print("Journal mode: {}".format(result.journal_mode))
        return 0

    try:
        settings = Settings.from_env()
    except ConfigurationError:
        print("Invalid application configuration.", file=sys.stderr)
        return 2

    backup_dir = (
        args.backup_dir
        if args.backup_dir is not None
        else default_backup_dir(settings.database_path)
    )
    try:
        result = create_backup(settings.database_path, backup_dir, keep=args.keep)
    except BackupConfigurationError as error:
        print("Backup cannot run: {}".format(error), file=sys.stderr)
        return 2
    except BackupError as error:
        print("Backup failed: {}".format(error), file=sys.stderr)
        return 1
    except OSError:
        print("Backup failed: unable to access the configured paths.", file=sys.stderr)
        return 1

    print("Backup created: {}".format(result.path))
    print("Size: {} bytes".format(result.size_bytes))
    print("SHA-256: {}".format(result.sha256))
    print("Integrity: ok")
    print("Foreign keys: ok")
    print("Expected tables: present ({})".format(len(EXPECTED_TABLES)))
    print("Alembic version: {}".format(result.verification.alembic_version))
    print("Journal mode: {}".format(result.verification.journal_mode))

    if result.prune_error is not None:
        print("Retention failed: {}".format(result.prune_error), file=sys.stderr)
        print("The new verified backup was preserved.", file=sys.stderr)
        return 1

    print(
        "Retention: kept {}; pruned {}.".format(
            len(result.kept), len(result.pruned)
        )
    )
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "check-config":
        try:
            settings = Settings.from_env()
        except ConfigurationError:
            print(
                "Invalid application configuration; check the documented environment variables.",
                file=sys.stderr,
            )
            return 2

        configure_logging(settings.log_level)
        logger.info("Application configuration is valid.")
        return 0

    if args.command == "inventory":
        return _run_inventory_command(args)

    if args.command == "notify":
        return _run_notify_command(args)

    if args.command == "sources":
        return _run_sources_command(args)

    if args.command == "recovery":
        return _run_recovery_command(args)

    if args.command == "sync" and args.sync_command == "nvd":
        return _run_nvd_sync_command(
            until_complete=args.until_complete,
            max_runs=args.max_runs,
        )

    if args.command == "sync" and args.sync_command == "cisa_kev":
        return _run_cisa_kev_sync_command(
            until_complete=args.until_complete,
            max_runs=args.max_runs,
        )

    if args.command == "sync" and args.sync_command == "nginx_security":
        return _run_nginx_security_sync_command(
            until_complete=args.until_complete,
            max_runs=args.max_runs,
        )

    if args.command == "sync" and args.sync_command in {"ubuntu_oval", "ubuntu-oval"}:
        return _run_ubuntu_oval_sync_command(
            until_complete=args.until_complete,
            max_runs=args.max_runs,
        )

    if args.command == "assess":
        return _run_assess_command(args)

    if args.command == "assessments":
        return _run_assessments_command(args)

    if args.command == "db" and args.db_command == "upgrade":
        return _run_database_upgrade(args.database, args.yes)

    if args.command == "backup":
        return _run_backup_command(args)

    parser.print_help()
    return 0
