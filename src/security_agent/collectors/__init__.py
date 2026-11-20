"""Collector contracts for fetching source records."""

from security_agent.collectors.contracts import Collector, CollectorPage, RawSourceRecord
from security_agent.collectors.errors import (
    CollectorCursorError,
    CollectorError,
    CollectorNetworkError,
    CollectorParsingError,
    CollectorRateLimitError,
    CollectorResponseError,
    CollectorTimeoutError,
)

__all__ = [
    "Collector",
    "CollectorCursorError",
    "CollectorError",
    "CollectorNetworkError",
    "CollectorPage",
    "CollectorParsingError",
    "CollectorRateLimitError",
    "CollectorResponseError",
    "CollectorTimeoutError",
    "RawSourceRecord",
]
