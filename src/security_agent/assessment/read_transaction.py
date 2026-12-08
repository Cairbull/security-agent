"""Caller-owned physical SQLite read transactions for Assessment evaluation."""

from contextlib import contextmanager
from typing import Iterator

from sqlalchemy.engine import Connection

from security_agent.assessment.exceptions import AssessmentReadTransactionError


@contextmanager
def assessment_read_transaction(connection: Connection) -> Iterator[Connection]:
    """Open a physical deferred read transaction and always roll it back.

    The caller retains ownership of the Connection. The context owns only the
    SQLAlchemy transaction it starts, and rollback releases the SQLite snapshot
    on both successful and exceptional exits.
    """
    if not isinstance(connection, Connection):
        raise TypeError("connection must be a SQLAlchemy Connection.")
    if connection.dialect.name != "sqlite":
        raise AssessmentReadTransactionError(
            "Assessment read transactions require SQLite."
        )
    if connection.in_transaction():
        raise AssessmentReadTransactionError(
            "Assessment read transaction requires a Connection without an active transaction."
        )

    transaction = None
    try:
        transaction = connection.begin()
        connection.exec_driver_sql("BEGIN")
        dbapi_connection = connection.connection.driver_connection
        if not dbapi_connection.in_transaction:
            raise AssessmentReadTransactionError(
                "Could not confirm a physical SQLite read transaction."
            )
    except AssessmentReadTransactionError:
        _rollback_started_transaction(transaction)
        raise
    except Exception as error:
        _rollback_started_transaction(transaction)
        raise AssessmentReadTransactionError(
            "Could not open a physical SQLite read transaction."
        ) from error

    try:
        yield connection
    finally:
        _rollback_started_transaction(transaction)


def _rollback_started_transaction(transaction) -> None:
    if transaction is not None and transaction.is_active:
        transaction.rollback()


__all__ = ["assessment_read_transaction"]
