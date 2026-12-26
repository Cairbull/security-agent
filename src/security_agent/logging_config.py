"""Small, conservative application logging setup."""

import logging


def configure_logging(level: str) -> None:
    """Configure basic application logs without printing configuration values."""
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )


def configure_notify_logging(level: str) -> None:
    """Configure logging for notification runs without request-URL leaks.

    The Telegram bot token is embedded in the request URL. HTTP client loggers
    at INFO/DEBUG emit full request URLs, so they stay at WARNING or above
    regardless of the application log level.
    """
    configure_logging(level)
    for name in ("httpx", "httpcore"):
        logging.getLogger(name).setLevel(logging.WARNING)
