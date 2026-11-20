"""Minimal command-line entry point."""

import argparse
import logging
import sys
from pathlib import Path
from typing import Optional, Sequence

from security_agent import __version__
from security_agent.config import ConfigurationError, Settings
from security_agent.logging_config import configure_logging


logger = logging.getLogger(__name__)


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

    if args.command == "sources":
        return _run_sources_command(args)

    if args.command == "db" and args.db_command == "upgrade":
        return _run_database_upgrade(args.database, args.yes)

    parser.print_help()
    return 0
