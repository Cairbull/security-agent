"""Errors raised while collecting records from external sources."""


class CollectorError(Exception):
    """Base class for collector-specific failures."""


class CollectorNetworkError(CollectorError):
    """A network operation failed."""


class CollectorTimeoutError(CollectorError):
    """A network operation timed out."""


class CollectorRateLimitError(CollectorError):
    """The source rejected a request due to rate limiting."""


class CollectorResponseError(CollectorError):
    """The source returned an unsuccessful or unusable response."""


class CollectorParsingError(CollectorError):
    """The response or an individual source record could not be parsed."""


class CollectorCursorError(CollectorError):
    """The supplied cursor is invalid or cannot be used by the source."""
