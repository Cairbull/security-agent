"""Allow the full_snapshot phase in sync_page_errors.

Full-snapshot sources (CISA KEV, NGINX Security, Ubuntu OVAL) run with a
``full_snapshot`` session, so their page errors need that phase value in the
``ck_sync_page_errors_phase`` CHECK constraint. The rebuild only changes that
one constraint: every existing row, column, the other CHECK constraints, the
source uniqueness, the foreign key and the primary key are preserved.

Downgrade refuses while ``full_snapshot`` page errors exist, because the
previous CHECK constraint would reject those rows; resolve or export them
first, then downgrade rebuilds the table with the original constraint.
"""

from alembic import op
import sqlalchemy as sa


revision = "0017_page_error_full_snapshot"
down_revision = "0016_inventory_codename"
branch_labels = None
depends_on = None

_PHASE_CONSTRAINT = "ck_sync_page_errors_phase"
_LEGACY_PHASES = (
    "('initial_history', 'initial_catchup', 'incremental', 'reconciliation')"
)
_FULL_SNAPSHOT_PHASES = (
    "('initial_history', 'initial_catchup', 'incremental', 'reconciliation', "
    "'full_snapshot')"
)


def upgrade() -> None:
    with op.batch_alter_table("sync_page_errors", recreate="always") as batch_op:
        batch_op.drop_constraint(_PHASE_CONSTRAINT, type_="check")
        batch_op.create_check_constraint(
            _PHASE_CONSTRAINT,
            "phase IN " + _FULL_SNAPSHOT_PHASES,
        )


def downgrade() -> None:
    connection = op.get_bind()

    full_snapshot_count = connection.execute(
        sa.text("SELECT COUNT(*) FROM sync_page_errors WHERE phase = 'full_snapshot'")
    ).scalar_one()
    if full_snapshot_count:
        raise RuntimeError(
            "Cannot downgrade 0017: sync_page_errors contains full_snapshot "
            "records; resolve or export those records first."
        )

    with op.batch_alter_table("sync_page_errors", recreate="always") as batch_op:
        batch_op.drop_constraint(_PHASE_CONSTRAINT, type_="check")
        batch_op.create_check_constraint(
            _PHASE_CONSTRAINT,
            "phase IN " + _LEGACY_PHASES,
        )