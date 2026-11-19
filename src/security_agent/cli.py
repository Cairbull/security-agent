"""Minimal command-line entry point."""

import argparse
import logging
import sys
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
    return parser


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

    parser.print_help()
    return 0
