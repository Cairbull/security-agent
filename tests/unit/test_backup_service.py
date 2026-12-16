import hashlib
import shutil
import sqlite3
import stat
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from security_agent.backup import (
    EXPECTED_TABLES,
    BackupConfigurationError,
    BackupError,
    BackupRetentionError,
    BackupVerificationError,
    create_backup,
    default_backup_dir,
    list_backups,
    prune_backups,
    verify_backup,
)
from security_agent.backup import service as backup_service


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _seed_backups(
    source: Path, directory: Path, moments: list[datetime]
) -> list[Path]:
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    seeded = []
    for moment in moments:
        target = directory / "security-agent-{}.sqlite3".format(
            moment.strftime("%Y%m%dT%H%M%SZ")
        )
        shutil.copyfile(source, target)
        target.chmod(0o600)
        seeded.append(target)
    return seeded


def _alembic_version(database_path: Path) -> str:
    connection = sqlite3.connect(
        "file:{}?mode=ro".format(database_path), uri=True
    )
    try:
        return connection.execute("SELECT version_num FROM alembic_version").fetchone()[0]
    finally:
        connection.close()


@pytest.fixture
def valid_backup(inventory_database, tmp_path):
    result = create_backup(inventory_database, tmp_path / "backups")
    return result.path


def test_create_backup_writes_verified_private_file(inventory_database, tmp_path):
    backup_dir = tmp_path / "backups"

    result = create_backup(inventory_database, backup_dir)

    assert result.path.parent == backup_dir
    assert result.path.name.startswith("security-agent-")
    assert result.path.name.endswith("Z.sqlite3")
    assert result.path.is_file()
    assert stat.S_IMODE(result.path.stat().st_mode) == 0o600
    assert stat.S_IMODE(backup_dir.stat().st_mode) == 0o700
    assert result.sha256 == _sha256(result.path)
    assert result.size_bytes == result.path.stat().st_size
    assert result.verification.journal_mode.lower() == "delete"
    assert result.verification.alembic_version == _alembic_version(inventory_database)
    assert result.verification.table_count == len(EXPECTED_TABLES)
    assert result.prune_error is None
    assert result.pruned == ()


def test_create_backup_does_not_modify_source(inventory_database, tmp_path):
    before = _sha256(inventory_database)

    create_backup(inventory_database, tmp_path / "backups")

    assert _sha256(inventory_database) == before


def test_verify_accepts_published_backup(valid_backup):
    result = verify_backup(valid_backup)

    assert result.path == valid_backup
    assert result.journal_mode.lower() == "delete"
    assert result.table_count == len(EXPECTED_TABLES)
    assert result.alembic_version


@pytest.mark.parametrize("damage", ["garbage", "truncated"])
def test_verify_rejects_corrupted_or_truncated_backup(
    valid_backup, tmp_path, damage
):
    target = tmp_path / "damaged-{}.sqlite3".format(damage)
    data = valid_backup.read_bytes()
    if damage == "garbage":
        target.write_bytes(b"this is not a sqlite database" * 64)
    else:
        target.write_bytes(data[: len(data) // 2])

    with pytest.raises(BackupVerificationError) as exc_info:
        verify_backup(target)

    assert exc_info.value.reason in {"unreadable", "integrity_check"}


@pytest.mark.parametrize(
    "statement",
    [
        "DELETE FROM alembic_version",
        "UPDATE alembic_version SET version_num = ''",
    ],
)
def test_verify_rejects_missing_or_invalid_alembic_version(
    valid_backup, tmp_path, statement
):
    target = tmp_path / "alembic.sqlite3"
    shutil.copyfile(valid_backup, target)
    connection = sqlite3.connect(str(target))
    try:
        connection.execute(statement)
        connection.commit()
    finally:
        connection.close()

    with pytest.raises(BackupVerificationError) as exc_info:
        verify_backup(target)

    assert exc_info.value.reason == "alembic_version"


def test_verify_rejects_wal_mode_backup(valid_backup, tmp_path):
    target = tmp_path / "wal.sqlite3"
    shutil.copyfile(valid_backup, target)
    connection = sqlite3.connect(str(target))
    try:
        assert connection.execute("PRAGMA journal_mode=WAL").fetchone()[0].lower() == "wal"
    finally:
        connection.close()

    with pytest.raises(BackupVerificationError) as exc_info:
        verify_backup(target)

    assert exc_info.value.reason == "journal_mode"


def test_verify_rejects_missing_file(tmp_path):
    with pytest.raises(BackupVerificationError) as exc_info:
        verify_backup(tmp_path / "missing.sqlite3")

    assert exc_info.value.reason == "missing"


def test_create_backup_refuses_existing_target(inventory_database, tmp_path):
    moment = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
    backup_dir = tmp_path / "backups"
    backup_dir.mkdir(mode=0o700)
    target = backup_dir / "security-agent-20260102T030405Z.sqlite3"
    target.write_bytes(b"keep me")

    with pytest.raises(BackupError):
        create_backup(inventory_database, backup_dir, now=moment)

    assert target.read_bytes() == b"keep me"
    assert list(backup_dir.glob("*.partial")) == []


def test_create_backup_requires_existing_source(tmp_path):
    backup_dir = tmp_path / "backups"

    with pytest.raises(BackupConfigurationError):
        create_backup(tmp_path / "missing.sqlite3", backup_dir)

    assert not backup_dir.exists()


def test_retention_keeps_newest_seven(inventory_database, tmp_path):
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    backup_dir = tmp_path / "backups"
    seeded = _seed_backups(
        inventory_database,
        backup_dir,
        [base + timedelta(seconds=index) for index in range(9)],
    )

    result = create_backup(
        inventory_database,
        backup_dir,
        keep=7,
        now=base + timedelta(days=1),
    )

    remaining = list_backups(backup_dir)
    assert len(remaining) == 7
    assert result.path in remaining
    assert all(path.exists() for path in seeded[3:])
    assert all(not path.exists() for path in seeded[:3])
    assert len(result.pruned) == 3
    assert len(result.kept) == 7


def test_failed_backup_does_not_prune_existing_backups(
    inventory_database, tmp_path, monkeypatch
):
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    backup_dir = tmp_path / "backups"
    seeded = _seed_backups(
        inventory_database,
        backup_dir,
        [base + timedelta(seconds=index) for index in range(9)],
    )

    def fail_copy(source, destination):
        raise BackupError("simulated backup failure")

    monkeypatch.setattr(backup_service, "_copy_database", fail_copy)

    with pytest.raises(BackupError):
        create_backup(
            inventory_database,
            backup_dir,
            keep=1,
            now=base + timedelta(days=1),
        )

    assert all(path.exists() for path in seeded)
    assert len(list_backups(backup_dir)) == 9
    assert list(backup_dir.glob("*.partial")) == []


def test_retention_never_deletes_unrelated_or_partial_files(
    inventory_database, tmp_path
):
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    backup_dir = tmp_path / "backups"
    seeded = _seed_backups(
        inventory_database,
        backup_dir,
        [base + timedelta(seconds=index) for index in range(8)],
    )
    notes = backup_dir / "notes.txt"
    notes.write_text("operator notes")
    partial = backup_dir / "security-agent-20260101T000000Z.sqlite3.partial"
    partial.write_bytes(b"incomplete")
    unparseable = backup_dir / "security-agent-not-a-timestamp.sqlite3"
    unparseable.write_bytes(b"unparseable")
    backup_like_directory = backup_dir / "security-agent-20250101T000000Z.sqlite3"
    backup_like_directory.mkdir()

    create_backup(
        inventory_database,
        backup_dir,
        keep=7,
        now=base + timedelta(days=1),
    )

    assert notes.read_text() == "operator notes"
    assert partial.read_bytes() == b"incomplete"
    assert unparseable.read_bytes() == b"unparseable"
    assert backup_like_directory.is_dir()
    assert all(path.exists() for path in seeded[2:])
    assert len(list_backups(backup_dir)) == 7


def test_source_database_is_never_a_deletion_target(
    inventory_database, tmp_path
):
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    source = tmp_path / "security-agent-20200101T000000Z.sqlite3"
    shutil.copyfile(inventory_database, source)
    source_digest = _sha256(source)
    seeded = _seed_backups(
        inventory_database,
        tmp_path,
        [base + timedelta(seconds=index) for index in range(8)],
    )

    result = create_backup(
        source,
        tmp_path,
        keep=7,
        now=base + timedelta(days=1),
    )

    assert source.exists()
    assert _sha256(source) == source_digest
    assert source not in result.pruned
    assert all(path.exists() for path in seeded[2:])
    assert all(not path.exists() for path in seeded[:2])
    assert result.path.exists()


def test_prune_failure_preserves_new_backup(
    inventory_database, tmp_path, monkeypatch
):
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    backup_dir = tmp_path / "backups"
    seeded = _seed_backups(
        inventory_database,
        backup_dir,
        [base + timedelta(seconds=index) for index in range(8)],
    )

    def fail_remove(path):
        raise BackupRetentionError("simulated retention failure")

    monkeypatch.setattr(backup_service, "_remove_backup", fail_remove)

    result = create_backup(
        inventory_database,
        backup_dir,
        keep=7,
        now=base + timedelta(days=1),
    )

    assert result.prune_error == "simulated retention failure"
    assert result.pruned == ()
    assert result.path.exists()
    assert all(path.exists() for path in seeded)
    assert len(list_backups(backup_dir)) == 9


def test_prune_backups_requires_positive_keep(inventory_database, tmp_path):
    with pytest.raises(BackupConfigurationError):
        prune_backups(tmp_path, keep=0)


def test_default_backup_dir_resolution():
    assert default_backup_dir("/var/lib/security-agent/security-agent.sqlite3") == (
        Path("/var/lib/security-agent/backups")
    )
    assert default_backup_dir("data/security-agent.sqlite3") == Path("data/backups")


def test_expected_tables_match_migrated_schema(inventory_database):
    connection = sqlite3.connect(
        "file:{}?mode=ro".format(inventory_database), uri=True
    )
    try:
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
    finally:
        connection.close()

    assert tables == set(EXPECTED_TABLES)
