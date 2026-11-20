"""Seal Inventory snapshots after their components are written."""

from alembic import op


revision = "0004_inventory_snapshot_seal"
down_revision = "0003_source_record_storage"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # IF NOT EXISTS and INSERT OR IGNORE make a failed, partially applied
    # SQLite migration safe to retry without changing historical timestamps.
    op.execute(
        "CREATE TABLE IF NOT EXISTS inventory_snapshot_seal ("
        "snapshot_id INTEGER NOT NULL PRIMARY KEY, "
        "sealed_at VARCHAR(32) NOT NULL, "
        "FOREIGN KEY(snapshot_id) REFERENCES inventory_snapshot(id) ON DELETE RESTRICT"
        ")"
    )
    op.execute(
        "INSERT OR IGNORE INTO inventory_snapshot_seal (snapshot_id, sealed_at) "
        "SELECT id, created_at FROM inventory_snapshot"
    )
    op.execute(
        "CREATE TRIGGER IF NOT EXISTS inventory_snapshot_seal_no_duplicate_insert "
        "BEFORE INSERT ON inventory_snapshot_seal "
        "WHEN EXISTS (SELECT 1 FROM inventory_snapshot_seal "
        "WHERE snapshot_id = NEW.snapshot_id) BEGIN "
        "SELECT RAISE(ABORT, 'inventory snapshot seals are immutable'); END"
    )
    op.execute(
        "CREATE TRIGGER IF NOT EXISTS inventory_snapshot_seal_no_update "
        "BEFORE UPDATE ON inventory_snapshot_seal BEGIN "
        "SELECT RAISE(ABORT, 'inventory snapshot seals are immutable'); END"
    )
    op.execute(
        "CREATE TRIGGER IF NOT EXISTS inventory_snapshot_seal_no_delete "
        "BEFORE DELETE ON inventory_snapshot_seal BEGIN "
        "SELECT RAISE(ABORT, 'inventory snapshot seals are immutable'); END"
    )
    op.execute(
        "CREATE TRIGGER IF NOT EXISTS inventory_component_insert_guard "
        "BEFORE INSERT ON inventory_component BEGIN "
        "SELECT CASE WHEN EXISTS (SELECT 1 FROM inventory_snapshot_seal "
        "WHERE snapshot_id = NEW.snapshot_id) "
        "THEN RAISE(ABORT, 'inventory components are immutable') END; "
        "SELECT CASE WHEN (NEW.id IS NOT NULL AND EXISTS ("
        "SELECT 1 FROM inventory_component WHERE id = NEW.id)) OR EXISTS ("
        "SELECT 1 FROM inventory_component WHERE snapshot_id = NEW.snapshot_id "
        "AND component_type = NEW.component_type) "
        "THEN RAISE(ABORT, 'inventory components cannot be replaced') END; "
        "END"
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS inventory_component_insert_guard")
    op.execute("DROP TRIGGER IF EXISTS inventory_snapshot_seal_no_delete")
    op.execute("DROP TRIGGER IF EXISTS inventory_snapshot_seal_no_update")
    op.execute("DROP TRIGGER IF EXISTS inventory_snapshot_seal_no_duplicate_insert")
    op.execute("DROP TABLE IF EXISTS inventory_snapshot_seal")
