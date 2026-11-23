"""Persist scheduler completion, review, and page retry state.

Before downgrading, take a database backup and inspect the downgrade preflight.
The migration refuses to remove scheduler data. The immutable system clock row
must be deliberately removed before downgrade by dropping its three protection
triggers and deleting ``system_state.id = 1``; this is an explicit operator
action because downgrade discards the recorded system start time.
"""

from datetime import datetime, timezone

from alembic import op
import sqlalchemy as sa


revision = "0007_scheduler_state"
down_revision = "0006_source_sync_session_state"
branch_labels = None
depends_on = None


_SYSTEM_STATE_TRIGGERS = (
    "system_state_no_insert_duplicate",
    "system_state_no_update",
    "system_state_no_delete",
)


def upgrade() -> None:
    op.create_table(
        "system_state",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("system_started_at", sa.String(length=32), nullable=False),
        sa.CheckConstraint("id = 1", name="ck_system_state_singleton_id"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.execute(
        "CREATE TRIGGER system_state_no_insert_duplicate "
        "BEFORE INSERT ON system_state WHEN EXISTS "
        "(SELECT 1 FROM system_state) BEGIN "
        "SELECT RAISE(ABORT, 'system state singleton already exists'); END"
    )
    op.execute(
        "CREATE TRIGGER system_state_no_update BEFORE UPDATE ON system_state BEGIN "
        "SELECT RAISE(ABORT, 'system state is immutable'); END"
    )
    op.execute(
        "CREATE TRIGGER system_state_no_delete BEFORE DELETE ON system_state BEGIN "
        "SELECT RAISE(ABORT, 'system state is immutable'); END"
    )

    started_at = datetime.now(timezone.utc).isoformat(timespec="microseconds").replace(
        "+00:00", "Z"
    )
    op.get_bind().execute(
        sa.text(
            "INSERT INTO system_state (id, system_started_at) "
            "SELECT 1, :started_at WHERE NOT EXISTS "
            "(SELECT 1 FROM system_state WHERE id = 1)"
        ),
        {"started_at": started_at},
    )

    with op.batch_alter_table("source_sync_state", recreate="always") as batch_op:
        batch_op.add_column(
            sa.Column("last_initial_completed_at", sa.String(length=32), nullable=True)
        )
        batch_op.add_column(
            sa.Column(
                "last_incremental_completed_at", sa.String(length=32), nullable=True
            )
        )
        batch_op.add_column(
            sa.Column(
                "last_reconciliation_completed_at",
                sa.String(length=32),
                nullable=True,
            )
        )
        batch_op.add_column(
            sa.Column(
                "needs_review",
                sa.Boolean(),
                nullable=False,
                server_default="0",
            )
        )
        batch_op.create_check_constraint(
            "ck_source_sync_state_needs_review_boolean", "needs_review IN (0, 1)"
        )

    op.get_bind().execute(
        sa.text(
            "UPDATE source_sync_state SET "
            "last_initial_completed_at = NULL, "
            "last_incremental_completed_at = NULL, "
            "last_reconciliation_completed_at = NULL, needs_review = 0"
        )
    )

    op.create_table(
        "sync_page_errors",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("source_id", sa.Integer(), nullable=False),
        sa.Column("page_error_key", sa.String(length=64), nullable=False),
        sa.Column("session_id", sa.String(length=128), nullable=False),
        sa.Column("phase", sa.String(length=32), nullable=False),
        sa.Column("window_index", sa.Integer(), nullable=False),
        sa.Column("failure_count", sa.Integer(), nullable=False),
        sa.Column("next_retry_at", sa.String(length=32), nullable=False),
        sa.Column("last_error_code", sa.String(length=64), nullable=True),
        sa.Column("created_at", sa.String(length=32), nullable=False),
        sa.Column("updated_at", sa.String(length=32), nullable=False),
        sa.CheckConstraint(
            "length(trim(page_error_key)) > 0",
            name="ck_sync_page_errors_page_error_key_nonempty",
        ),
        sa.CheckConstraint(
            "length(page_error_key) = 64 AND "
            "page_error_key NOT GLOB '*[^0-9a-f]*'",
            name="ck_sync_page_errors_page_error_key_sha256_hex",
        ),
        sa.CheckConstraint(
            "length(trim(session_id)) > 0",
            name="ck_sync_page_errors_session_id_nonempty",
        ),
        sa.CheckConstraint(
            "phase IN ('initial_history', 'initial_catchup', 'incremental', 'reconciliation')",
            name="ck_sync_page_errors_phase",
        ),
        sa.CheckConstraint("window_index >= 0", name="ck_sync_page_errors_window_index"),
        sa.CheckConstraint("failure_count >= 1", name="ck_sync_page_errors_failure_count"),
        sa.ForeignKeyConstraint(
            ["source_id"],
            ["source_sync_state.source_id"],
            ondelete="RESTRICT",
            name="fk_sync_page_errors_source_sync_state",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("source_id", name="uq_sync_page_errors_source"),
    )


def downgrade() -> None:
    connection = op.get_bind()

    page_error_count = connection.execute(
        sa.text("SELECT COUNT(*) FROM sync_page_errors")
    ).scalar_one()
    if page_error_count:
        raise RuntimeError(
            "Cannot downgrade 0007: sync_page_errors contains data; "
            "resolve or export those records first."
        )

    used_state_count = connection.execute(
        sa.text(
            "SELECT COUNT(*) FROM source_sync_state WHERE "
            "last_initial_completed_at IS NOT NULL OR "
            "last_incremental_completed_at IS NOT NULL OR "
            "last_reconciliation_completed_at IS NOT NULL OR needs_review != 0"
        )
    ).scalar_one()
    if used_state_count:
        raise RuntimeError(
            "Cannot downgrade 0007: scheduler completion or review state is present; "
            "export or explicitly clear it first."
        )

    system_state_count = connection.execute(
        sa.text("SELECT COUNT(*) FROM system_state")
    ).scalar_one()
    if system_state_count:
        raise RuntimeError(
            "Cannot downgrade 0007 while system_state exists. After taking a backup, "
            "explicitly prepare for loss of system_started_at by dropping triggers "
            "system_state_no_insert_duplicate, system_state_no_update, and "
            "system_state_no_delete, then deleting system_state.id = 1; retry downgrade."
        )

    op.drop_table("sync_page_errors")

    with op.batch_alter_table("source_sync_state", recreate="always") as batch_op:
        batch_op.drop_constraint(
            "ck_source_sync_state_needs_review_boolean", type_="check"
        )
        batch_op.drop_column("needs_review")
        batch_op.drop_column("last_reconciliation_completed_at")
        batch_op.drop_column("last_incremental_completed_at")
        batch_op.drop_column("last_initial_completed_at")

    for trigger_name in _SYSTEM_STATE_TRIGGERS:
        op.execute("DROP TRIGGER IF EXISTS " + trigger_name)
    op.drop_table("system_state")
