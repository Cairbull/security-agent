"""Create the manual Inventory MVP schema."""

from datetime import datetime, timezone

from alembic import op
import sqlalchemy as sa


revision = "0001_inventory"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "inventory_asset",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("asset_key", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.String(length=32), nullable=False),
        sa.CheckConstraint("asset_key = 'default'", name="ck_inventory_asset_default_only"),
        sa.UniqueConstraint("asset_key", name="uq_inventory_asset_asset_key"),
    )
    op.create_table(
        "inventory_snapshot",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("asset_id", sa.Integer(), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.String(length=32), nullable=False),
        sa.CheckConstraint("revision > 0", name="ck_inventory_snapshot_revision_positive"),
        sa.ForeignKeyConstraint(
            ["asset_id"], ["inventory_asset.id"], ondelete="RESTRICT"
        ),
        sa.UniqueConstraint(
            "asset_id", "revision", name="uq_inventory_snapshot_revision"
        ),
    )
    op.create_table(
        "inventory_component",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("snapshot_id", sa.Integer(), nullable=False),
        sa.Column("component_type", sa.String(length=32), nullable=False),
        sa.Column("presence_state", sa.String(length=16), nullable=False),
        sa.Column("distribution_name", sa.String(length=128)),
        sa.Column("distribution_version", sa.String(length=128)),
        sa.Column("package_name", sa.String(length=256)),
        sa.Column("package_id", sa.String(length=256)),
        sa.Column("package_version", sa.String(length=256)),
        sa.Column("installation_source", sa.String(length=256)),
        sa.Column("upstream_version", sa.String(length=256)),
        sa.Column(
            "source_type",
            sa.String(length=32),
            nullable=False,
            server_default="manual_cli",
        ),
        sa.Column("source_reference", sa.Text()),
        sa.CheckConstraint(
            "(component_type = 'operating_system' AND presence_state IN ('present', 'unknown')) "
            "OR (component_type = 'nginx' AND presence_state IN ('present', 'absent', 'unknown'))",
            name="ck_inventory_component_type_presence",
        ),
        sa.CheckConstraint(
            "(component_type = 'operating_system' AND package_name IS NULL AND package_id IS NULL "
            "AND package_version IS NULL AND installation_source IS NULL AND upstream_version IS NULL) "
            "OR (component_type = 'nginx' AND distribution_name IS NULL AND distribution_version IS NULL)",
            name="ck_inventory_component_fields_by_type",
        ),
        sa.CheckConstraint(
            "(component_type = 'operating_system' AND presence_state = 'present' "
            "AND distribution_name IS NOT NULL AND length(trim(distribution_name)) > 0 "
            "AND distribution_version IS NOT NULL AND length(trim(distribution_version)) > 0) "
            "OR (component_type = 'operating_system' AND presence_state = 'unknown' "
            "AND distribution_name IS NULL AND distribution_version IS NULL) "
            "OR (component_type = 'nginx' AND presence_state = 'present' "
            "AND package_name IS NOT NULL AND length(trim(package_name)) > 0 "
            "AND package_version IS NOT NULL AND length(trim(package_version)) > 0 "
            "AND installation_source IS NOT NULL AND length(trim(installation_source)) > 0) "
            "OR (component_type = 'nginx' AND presence_state IN ('absent', 'unknown') "
            "AND package_name IS NULL AND package_id IS NULL AND package_version IS NULL "
            "AND installation_source IS NULL AND upstream_version IS NULL)",
            name="ck_inventory_component_required_values",
        ),
        sa.CheckConstraint(
            "length(trim(source_type)) > 0",
            name="ck_inventory_component_source_type_nonempty",
        ),
        sa.ForeignKeyConstraint(
            ["snapshot_id"], ["inventory_snapshot.id"], ondelete="RESTRICT"
        ),
        sa.UniqueConstraint(
            "snapshot_id", "component_type", name="uq_inventory_component_snapshot_type"
        ),
    )

    connection = op.get_bind()
    now = datetime.now(timezone.utc).isoformat(timespec="microseconds").replace(
        "+00:00", "Z"
    )
    connection.execute(
        sa.text(
            "INSERT INTO inventory_asset (asset_key, created_at) "
            "VALUES (:asset_key, :created_at)"
        ),
        {"asset_key": "default", "created_at": now},
    )

    op.execute(
        "CREATE TRIGGER inventory_snapshot_no_update "
        "BEFORE UPDATE ON inventory_snapshot BEGIN "
        "SELECT RAISE(ABORT, 'inventory snapshots are immutable'); END"
    )
    op.execute(
        "CREATE TRIGGER inventory_snapshot_no_delete "
        "BEFORE DELETE ON inventory_snapshot BEGIN "
        "SELECT RAISE(ABORT, 'inventory snapshots are immutable'); END"
    )
    op.execute(
        "CREATE TRIGGER inventory_component_no_update "
        "BEFORE UPDATE ON inventory_component BEGIN "
        "SELECT RAISE(ABORT, 'inventory components are immutable'); END"
    )
    op.execute(
        "CREATE TRIGGER inventory_component_no_delete "
        "BEFORE DELETE ON inventory_component BEGIN "
        "SELECT RAISE(ABORT, 'inventory components are immutable'); END"
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS inventory_component_no_delete")
    op.execute("DROP TRIGGER IF EXISTS inventory_component_no_update")
    op.execute("DROP TRIGGER IF EXISTS inventory_snapshot_no_delete")
    op.execute("DROP TRIGGER IF EXISTS inventory_snapshot_no_update")
    op.drop_table("inventory_component")
    op.drop_table("inventory_snapshot")
    op.drop_table("inventory_asset")
