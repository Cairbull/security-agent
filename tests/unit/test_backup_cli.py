import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from security_agent.backup import BackupVerificationError
from security_agent.backup import service as backup_service
from security_agent.cli import main


def _use_database(monkeypatch, path: Path) -> None:
    monkeypatch.setenv("SECURITY_AGENT_DATABASE_PATH", str(path))


def _seed_backups(source: Path, directory: Path, count: int) -> list[Path]:
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    seeded = []
    for index in range(count):
        target = directory / "security-agent-{}.sqlite3".format(
            (base + timedelta(seconds=index)).strftime("%Y%m%dT%H%M%SZ")
        )
        shutil.copyfile(source, target)
        target.chmod(0o600)
        seeded.append(target)
    return seeded


def test_backup_run_creates_and_verifies_backup(
    inventory_database, tmp_path, monkeypatch, capsys
):
    _use_database(monkeypatch, inventory_database)
    backup_dir = tmp_path / "backups"

    result = main(["backup", "run", "--backup-dir", str(backup_dir)])
    captured = capsys.readouterr()

    assert result == 0
    files = list(backup_dir.glob("security-agent-*.sqlite3"))
    assert len(files) == 1
    assert "Backup created: {}".format(files[0]) in captured.out
    assert "SHA-256: " in captured.out
    assert "Journal mode: delete" in captured.out
    assert "Retention: kept 1; pruned 0." in captured.out

    verify_result = main(["backup", "verify", str(files[0])])
    verify_captured = capsys.readouterr()

    assert verify_result == 0
    assert "Backup verified." in verify_captured.out
    assert "Journal mode: delete" in verify_captured.out


def test_backup_run_uses_default_backup_directory(
    inventory_database, monkeypatch, capsys
):
    _use_database(monkeypatch, inventory_database)

    result = main(["backup", "run"])

    capsys.readouterr()
    assert result == 0
    assert (inventory_database.parent / "backups").is_dir()
    assert list(
        (inventory_database.parent / "backups").glob("security-agent-*.sqlite3")
    )


def test_backup_run_missing_database_exits_2(
    tmp_path, monkeypatch, capsys
):
    _use_database(monkeypatch, tmp_path / "missing.sqlite3")

    result = main(["backup", "run"])

    captured = capsys.readouterr()
    assert result == 2
    assert "Backup cannot run" in captured.err
    assert not (tmp_path / "backups").exists()


def test_backup_run_invalid_configuration_exits_2(
    inventory_database, monkeypatch, capsys
):
    _use_database(monkeypatch, inventory_database)
    monkeypatch.setenv("SECURITY_AGENT_LOG_LEVEL", "not-a-level")

    result = main(["backup", "run"])

    captured = capsys.readouterr()
    assert result == 2
    assert "Invalid application configuration" in captured.err
    assert "not-a-level" not in captured.err


@pytest.mark.parametrize("value", ["0", "-1", "abc"])
def test_backup_run_rejects_invalid_keep(value, capsys):
    with pytest.raises(SystemExit) as exc_info:
        main(["backup", "run", "--keep", value])

    captured = capsys.readouterr()
    assert exc_info.value.code == 2
    assert "must be a positive integer" in captured.err


def test_backup_requires_a_subcommand(capsys):
    with pytest.raises(SystemExit) as exc_info:
        main(["backup"])

    assert exc_info.value.code == 2


def test_backup_list_is_not_available(capsys):
    with pytest.raises(SystemExit) as exc_info:
        main(["backup", "list"])

    assert exc_info.value.code == 2


def test_backup_verify_rejects_corrupted_file(tmp_path, capsys):
    target = tmp_path / "corrupted.sqlite3"
    target.write_bytes(b"not a sqlite database")

    result = main(["backup", "verify", str(target)])

    captured = capsys.readouterr()
    assert result == 1
    assert "Backup verification failed" in captured.err


def test_backup_verify_missing_file_exits_1(tmp_path, capsys):
    result = main(["backup", "verify", str(tmp_path / "missing.sqlite3")])

    captured = capsys.readouterr()
    assert result == 1
    assert "Backup verification failed" in captured.err


def test_backup_run_verification_failure_exits_1(
    inventory_database, tmp_path, monkeypatch, capsys
):
    _use_database(monkeypatch, inventory_database)
    backup_dir = tmp_path / "backups"
    seeded = _seed_backups(inventory_database, backup_dir, count=2)

    def fail_verification(path):
        raise BackupVerificationError(
            "simulated verification failure", reason="integrity_check"
        )

    monkeypatch.setattr(backup_service, "verify_backup", fail_verification)

    result = main(
        [
            "backup",
            "run",
            "--backup-dir",
            str(backup_dir),
            "--keep",
            "1",
        ]
    )

    captured = capsys.readouterr()
    assert result == 1
    assert "Backup failed" in captured.err
    assert all(path.exists() for path in seeded)
    assert list(backup_dir.glob("*.partial")) == []


def test_backup_run_retention_failure_exits_1(
    inventory_database, tmp_path, monkeypatch, capsys
):
    _use_database(monkeypatch, inventory_database)
    backup_dir = tmp_path / "backups"
    seeded = _seed_backups(inventory_database, backup_dir, count=2)

    def fail_remove(path):
        raise backup_service.BackupRetentionError("simulated retention failure")

    monkeypatch.setattr(backup_service, "_remove_backup", fail_remove)

    result = main(
        ["backup", "run", "--backup-dir", str(backup_dir), "--keep", "1"]
    )

    captured = capsys.readouterr()
    assert result == 1
    assert "Retention failed" in captured.err
    assert "The new verified backup was preserved." in captured.err
    assert all(path.exists() for path in seeded)
    assert len(list(backup_dir.glob("security-agent-*.sqlite3"))) == 3


def test_backup_run_output_contains_no_configured_secrets(
    inventory_database, tmp_path, monkeypatch, capsys
):
    _use_database(monkeypatch, inventory_database)
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "super-secret-telegram-token")
    monkeypatch.setenv("NVD_API_KEY", "super-secret-nvd-key")

    result = main(
        ["backup", "run", "--backup-dir", str(tmp_path / "backups")]
    )

    captured = capsys.readouterr()
    assert result == 0
    assert "super-secret-telegram-token" not in captured.out
    assert "super-secret-telegram-token" not in captured.err
    assert "super-secret-nvd-key" not in captured.out
    assert "super-secret-nvd-key" not in captured.err
