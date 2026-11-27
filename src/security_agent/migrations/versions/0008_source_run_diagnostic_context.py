"""Store allowlisted diagnostics for failed source record validation."""

from alembic import op
import sqlalchemy as sa


revision = "0008_source_run_diagnostic_context"
down_revision = "0007_scheduler_state"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "source_run",
        sa.Column("diagnostic_context", sa.Text(), nullable=True),
    )


def downgrade() -> None:
    connection = op.get_bind()
    diagnostic_count = connection.execute(
        sa.text(
            "SELECT COUNT(*) FROM source_run WHERE diagnostic_context IS NOT NULL"
        )
    ).scalar_one()
    if diagnostic_count:
        raise RuntimeError(
            "Cannot downgrade 0008: source_run diagnostic contexts exist; "
            "export or explicitly clear them first."
        )
    op.drop_column("source_run", "diagnostic_context")
