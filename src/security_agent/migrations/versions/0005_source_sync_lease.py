"""Add fenced lease ownership to Source Sync State."""

from datetime import datetime, timezone

from alembic import op
import sqlalchemy as sa


revision = "0005_source_sync_lease"
down_revision = "0004_inventory_snapshot_seal"
branch_labels = None
depends_on = None


def upgrade() -> None:
    now = datetime.now(timezone.utc).isoformat(timespec="microseconds").replace(
        "+00:00", "Z"
    )
    connection = op.get_bind()
    interrupted_source_ids = connection.execute(
        sa.text("SELECT DISTINCT source_id FROM source_run WHERE status = 'running'")
    ).scalars().all()

    # A legacy running row has no owner or expiry and cannot safely be resumed.
    # Preserve its history and checkpoint while closing it as interrupted.
    connection.execute(
        sa.text(
            "UPDATE source_run SET status = 'failed', finished_at = :now, "
            "error_code = 'RUN_INTERRUPTED' WHERE status = 'running'"
        ),
        {"now": now},
    )
    if interrupted_source_ids:
        connection.execute(
            sa.text(
                "UPDATE source_sync_state SET status = 'failed', "
                "last_error_code = 'RUN_INTERRUPTED', "
                "consecutive_failures = consecutive_failures + 1 "
                "WHERE source_id IN :source_ids"
            ).bindparams(sa.bindparam("source_ids", expanding=True)),
            {"source_ids": interrupted_source_ids},
        )

    with op.batch_alter_table("source_sync_state", recreate="always") as batch_op:
        batch_op.add_column(sa.Column("active_run_id", sa.Integer(), nullable=True))
        batch_op.add_column(
            sa.Column("lease_expires_at", sa.String(length=32), nullable=True)
        )
        batch_op.create_check_constraint(
            "ck_source_sync_state_active_run_lease_pair",
            "(active_run_id IS NULL AND lease_expires_at IS NULL) OR "
            "(active_run_id IS NOT NULL AND lease_expires_at IS NOT NULL)",
        )
        batch_op.create_foreign_key(
            "fk_source_sync_state_active_run_source",
            "source_run",
            ["active_run_id", "source_id"],
            ["id", "source_id"],
            ondelete="RESTRICT",
        )


def downgrade() -> None:
    with op.batch_alter_table("source_sync_state", recreate="always") as batch_op:
        batch_op.drop_constraint(
            "fk_source_sync_state_active_run_source", type_="foreignkey"
        )
        batch_op.drop_constraint(
            "ck_source_sync_state_active_run_lease_pair", type_="check"
        )
        batch_op.drop_column("lease_expires_at")
        batch_op.drop_column("active_run_id")

    # Legacy running runs were closed during upgrade and intentionally remain
    # failed on downgrade; the old database cannot represent lease ownership.
