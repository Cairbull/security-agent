"""Consistent SQLite backups, verification and retention.

Backups use the standard-library SQLite Online Backup API
(``sqlite3.Connection.backup``) against a read-only source connection, so the
live database is never opened for writing. A backup is created under a
``.partial`` name, verified, and only then published under its final name with
an atomic link that refuses to overwrite an existing target.
"""

import hashlib
import os
import re
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

BACKUP_FILENAME_PREFIX = "security-agent-"
BACKUP_FILENAME_SUFFIX = ".sqlite3"
BACKUP_TIMESTAMP_FORMAT = "%Y%m%dT%H%M%SZ"
PARTIAL_SUFFIX = ".partial"
DEFAULT_KEEP = 7
CONNECTION_TIMEOUT_SECONDS = 30

_BACKUP_NAME_PATTERN = re.compile(
    r"^{}(\d{{8}}T\d{{6}}Z){}$".format(
        re.escape(BACKUP_FILENAME_PREFIX), re.escape(BACKUP_FILENAME_SUFFIX)
    )
)

# Schema at Alembic revision 0019_assessment_state_receipts. Update this set
# together with a migration that changes the schema; the drift-guard test fails
# otherwise.
EXPECTED_TABLES = frozenset(
    {
        "alembic_version",
        "affected_product_claim",
        "affected_product_extraction",
        "assessment",
        "assessment_evidence",
        "assessment_input",
        "assessment_state_receipt",
        "assessment_state_version",
        "inventory_asset",
        "inventory_component",
        "inventory_snapshot",
        "inventory_snapshot_seal",
        "outbox_message",
        "source",
        "source_record",
        "source_record_revision",
        "source_run",
        "source_sync_state",
        "sync_page_errors",
        "sync_recovery_audit",
        "system_state",
        "vulnerability",
        "vulnerability_identifier",
        "vulnerability_source_record",
    }
)


class BackupError(RuntimeError):
    """Base error for backup creation, verification and retention failures."""


class BackupConfigurationError(BackupError, ValueError):
    """The source, backup directory or retention setting is invalid."""


class BackupVerificationError(BackupError):
    """A backup file failed one of the documented verification checks."""

    def __init__(self, message: str, *, reason: str) -> None:
        super().__init__(message)
        self.reason = reason


class BackupRetentionError(BackupError):
    """An old backup could not be removed during retention pruning."""


@dataclass(frozen=True)
class VerificationResult:
    path: Path
    alembic_version: str
    journal_mode: str
    table_count: int


@dataclass(frozen=True)
class BackupResult:
    path: Path
    sha256: str
    size_bytes: int
    verification: VerificationResult
    kept: tuple[Path, ...]
    pruned: tuple[Path, ...]
    prune_error: str | None = None


def default_backup_dir(database_path: Path | str) -> Path:
    """Return the default backup directory next to the configured database."""
    return Path(database_path).expanduser().parent / "backups"


def create_backup(
    source_path: Path | str,
    backup_dir: Path | str,
    keep: int = DEFAULT_KEEP,
    *,
    now: datetime | None = None,
) -> BackupResult:
    """Create, verify and publish one consistent backup, then prune old ones."""
    if keep < 1:
        raise BackupConfigurationError("keep must be a positive integer.")

    source = Path(source_path).expanduser().resolve()
    if not source.is_file():
        raise BackupConfigurationError(
            "source database not found: {}".format(source)
        )

    directory = Path(backup_dir).expanduser().resolve()
    if directory.exists() and not directory.is_dir():
        raise BackupConfigurationError(
            "backup path is not a directory: {}".format(directory)
        )
    _ensure_private_directory(directory)

    moment = _normalized_utc(now)
    final = directory / _backup_filename(moment)
    if final.exists():
        raise BackupError(
            "backup target already exists; refusing to overwrite: {}".format(final)
        )

    partial = directory / (final.name + PARTIAL_SUFFIX)
    if partial.exists():
        raise BackupError(
            "temporary backup file already exists: {}".format(partial)
        )

    _create_private_file(partial)
    try:
        _copy_database(source, partial)
        verification = verify_backup(partial)
        _publish(partial, final)
    except BaseException:
        # Remove only this operation's partial file. Existing backups and the
        # source database are never touched on failure.
        _discard_partial(partial)
        raise

    sha256, size_bytes = _digest(final)
    prune_error = None
    try:
        kept, pruned = prune_backups(
            directory, keep=keep, exclude=(final,), source_path=source
        )
    except BackupRetentionError as error:
        # The new backup is already verified and published; preserve it and
        # report the retention failure instead of rolling back a valid backup.
        prune_error = str(error)
        kept, pruned = tuple(list_backups(directory)), ()

    return BackupResult(
        path=final,
        sha256=sha256,
        size_bytes=size_bytes,
        verification=verification,
        kept=kept,
        pruned=pruned,
        prune_error=prune_error,
    )


def verify_backup(path: Path | str) -> VerificationResult:
    """Run the documented backup verification checks against one file."""
    backup = Path(path).expanduser()
    if not backup.is_file():
        raise BackupVerificationError(
            "backup file not found: {}".format(backup), reason="missing"
        )

    try:
        connection = sqlite3.connect(
            "{}?mode=ro".format(backup.resolve().as_uri()),
            uri=True,
            timeout=CONNECTION_TIMEOUT_SECONDS,
        )
    except sqlite3.Error as error:
        raise BackupVerificationError(
            "backup is not readable as SQLite: {}".format(backup),
            reason="unreadable",
        ) from error

    try:
        try:
            integrity = connection.execute("PRAGMA integrity_check").fetchall()
            if integrity != [("ok",)]:
                raise BackupVerificationError(
                    "integrity_check failed: {!r}".format(integrity),
                    reason="integrity_check",
                )

            foreign_key_errors = connection.execute(
                "PRAGMA foreign_key_check"
            ).fetchall()
            if foreign_key_errors:
                raise BackupVerificationError(
                    "foreign_key_check failed: {!r}".format(foreign_key_errors),
                    reason="foreign_key_check",
                )

            tables = {
                row[0]
                for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'"
                )
            }
            missing = sorted(EXPECTED_TABLES - tables)
            if missing:
                raise BackupVerificationError(
                    "missing expected tables: {}".format(", ".join(missing)),
                    reason="missing_tables",
                )

            versions = connection.execute(
                "SELECT version_num FROM alembic_version"
            ).fetchall()
            if len(versions) != 1 or not versions[0][0]:
                raise BackupVerificationError(
                    "unexpected alembic_version contents: {!r}".format(versions),
                    reason="alembic_version",
                )

            journal_mode = connection.execute("PRAGMA journal_mode").fetchone()[0]
            if journal_mode.lower() != "delete":
                raise BackupVerificationError(
                    "unexpected journal_mode: {}".format(journal_mode),
                    reason="journal_mode",
                )
        except sqlite3.Error as error:
            raise BackupVerificationError(
                "backup is not readable as SQLite: {}".format(backup),
                reason="unreadable",
            ) from error
    finally:
        connection.close()

    return VerificationResult(
        path=backup,
        alembic_version=versions[0][0],
        journal_mode=journal_mode,
        table_count=len(tables),
    )


def list_backups(backup_dir: Path | str) -> list[Path]:
    """List existing backups, newest first, ignoring unrelated files."""
    directory = Path(backup_dir).expanduser()
    if not directory.is_dir():
        return []

    found: list[tuple[datetime, Path]] = []
    for entry in directory.iterdir():
        if entry.is_symlink() or not entry.is_file():
            continue
        moment = _parse_backup_timestamp(entry.name)
        if moment is None:
            continue
        found.append((moment, entry))

    found.sort(key=lambda item: (item[0], item[1].name), reverse=True)
    return [entry for _, entry in found]


def prune_backups(
    backup_dir: Path | str,
    keep: int = DEFAULT_KEEP,
    *,
    exclude: Iterable[Path | str] = (),
    source_path: Path | str | None = None,
) -> tuple[tuple[Path, ...], tuple[Path, ...]]:
    """Delete the oldest pattern-matching backups beyond ``keep``.

    Only files whose names match the exact backup pattern are considered. The
    source database and explicitly excluded paths are never deletion targets.
    """
    if keep < 1:
        raise BackupConfigurationError("keep must be a positive integer.")

    directory = Path(backup_dir).expanduser().resolve()
    backups = list_backups(directory)

    protected = {Path(item).expanduser().resolve() for item in exclude}
    if source_path is not None:
        protected.add(Path(source_path).expanduser().resolve())

    pruned: list[Path] = []
    for candidate in backups[keep:]:
        if candidate.resolve() in protected:
            continue
        _remove_backup(candidate)
        pruned.append(candidate)

    removed = set(pruned)
    kept = tuple(candidate for candidate in backups if candidate not in removed)
    return kept, tuple(pruned)


def _normalized_utc(now: datetime | None) -> datetime:
    moment = datetime.now(timezone.utc) if now is None else now
    if moment.tzinfo is None:
        return moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def _backup_filename(moment: datetime) -> str:
    return "{}{}{}".format(
        BACKUP_FILENAME_PREFIX,
        moment.strftime(BACKUP_TIMESTAMP_FORMAT),
        BACKUP_FILENAME_SUFFIX,
    )


def _parse_backup_timestamp(name: str) -> datetime | None:
    match = _BACKUP_NAME_PATTERN.fullmatch(name)
    if match is None:
        return None
    try:
        return datetime.strptime(
            match.group(1), BACKUP_TIMESTAMP_FORMAT
        ).replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _ensure_private_directory(directory: Path) -> None:
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(directory, 0o700)


def _create_private_file(path: Path) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.fchmod(descriptor, 0o600)
    finally:
        os.close(descriptor)


def _copy_database(source: Path, destination: Path) -> None:
    try:
        source_connection = sqlite3.connect(
            "{}?mode=ro".format(source.as_uri()),
            uri=True,
            timeout=CONNECTION_TIMEOUT_SECONDS,
        )
    except sqlite3.Error as error:
        raise BackupError(
            "unable to open source database read-only: {}".format(source)
        ) from error

    try:
        try:
            destination_connection = sqlite3.connect(
                str(destination), timeout=CONNECTION_TIMEOUT_SECONDS
            )
        except sqlite3.Error as error:
            raise BackupError(
                "unable to open backup target: {}".format(destination)
            ) from error

        try:
            source_connection.backup(destination_connection)
        except sqlite3.Error as error:
            raise BackupError("SQLite backup failed: {}".format(error)) from error
        finally:
            destination_connection.close()
    finally:
        source_connection.close()


def _publish(partial: Path, final: Path) -> None:
    # A hard link is atomic and fails if the target exists, unlike os.replace,
    # which would silently overwrite a concurrent backup.
    try:
        os.link(partial, final)
    except FileExistsError as error:
        raise BackupError(
            "backup target already exists; refusing to overwrite: {}".format(final)
        ) from error
    except OSError as error:
        raise BackupError("unable to publish backup: {}".format(error)) from error
    os.unlink(partial)


def _digest(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size_bytes = 0
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
            size_bytes += len(chunk)
    return digest.hexdigest(), size_bytes


def _discard_partial(path: Path) -> None:
    try:
        path.unlink()
    except OSError:
        # Cleanup must not mask the original backup failure.
        pass


def _remove_backup(path: Path) -> None:
    try:
        path.unlink()
    except FileNotFoundError:
        return
    except OSError as error:
        raise BackupRetentionError(
            "unable to remove old backup {}: {}".format(path, error)
        ) from error
