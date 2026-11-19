"""Small, conservative application logging setup."""

import logging


def configure_logging(level: str) -> None:
    """Configure basic application logs without printing configuration values."""
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
