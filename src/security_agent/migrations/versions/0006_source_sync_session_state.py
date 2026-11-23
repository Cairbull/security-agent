"""Add persistent sync session state to Source Sync State."""

from alembic import op
import sqlalchemy as sa


revision = "0006_source_sync_session_state"
down_revision = "0005_source_sync_lease"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("source_sync_state", recreate="always") as batch_op:
        batch_op.add_column(
            sa.Column("data_watermark", sa.String(length=32), nullable=True)
        )
        batch_op.add_column(
            sa.Column("active_sync_session", sa.Text(), nullable=True)
        )
        batch_op.add_column(
            sa.Column(
                "last_reconciliation_upper_bound",
                sa.String(length=32),
                nullable=True,
            )
        )


def downgrade() -> None:
    with op.batch_alter_table("source_sync_state", recreate="always") as batch_op:
        batch_op.drop_column("last_reconciliation_upper_bound")
        batch_op.drop_column("active_sync_session")
        batch_op.drop_column("data_watermark")
