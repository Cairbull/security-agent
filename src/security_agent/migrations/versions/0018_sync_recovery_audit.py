"""Add the durable recovery audit table.

Confirmed operator recovery actions (``recovery retry`` / ``recovery abandon``
for scheduled Ubuntu OVAL sessions) must leave a durable, append-only audit
history: old session id, page identity, cursor fingerprint (never the raw
cursor), failure count, action, relevant run id, operator reason and UTC
timestamp. The table is insert-only; recovery state mutations and their audit
event share one caller-owned SQLite transaction.

Downgrade refuses while audit events exist, because the history must be
exported deliberately rather than dropped silently.
"""

from alembic import op
import sqlalchemy as sa


revision = "0018_sync_recovery_audit"
down_revision = "0017_page_error_full_snapshot"
branch_labels = None
depends_on = None


def _utc_timestamp_check(column):
    return (
        "length({0}) = 27 "
        "AND substr({0}, 5, 1) = '-' "
        "AND substr({0}, 8, 1) = '-' "
        "AND substr({0}, 11, 1) = 'T' "
        "AND substr({0}, 14, 1) = ':' "
        "AND substr({0}, 17, 1) = ':' "
        "AND substr({0}, 20, 1) = '.' "
        "AND substr({0}, 27, 1) = 'Z' "
        "AND substr({0}, 1, 4) NOT GLOB '*[^0-9]*' "
        "AND substr({0}, 6, 2) NOT GLOB '*[^0-9]*' "
        "AND substr({0}, 9, 2) NOT GLOB '*[^0-9]*' "
        "AND substr({0}, 12, 2) NOT GLOB '*[^0-9]*' "
        "AND substr({0}, 15, 2) NOT GLOB '*[^0-9]*' "
        "AND substr({0}, 18, 2) NOT GLOB '*[^0-9]*' "
        "AND substr({0}, 21, 6) NOT GLOB '*[^0-9]*' "
        "AND substr({0}, 6, 2) BETWEEN '01' AND '12' "
        "AND substr({0}, 9, 2) BETWEEN '01' AND '31' "
        "AND substr({0}, 12, 2) BETWEEN '00' AND '23' "
        "AND substr({0}, 15, 2) BETWEEN '00' AND '59' "
        "AND substr({0}, 18, 2) BETWEEN '00' AND '59'"
    ).format(column)


def upgrade() -> None:
    op.create_table(
        "sync_recovery_audit",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("source_id", sa.Integer(), nullable=False),
        sa.Column("action", sa.String(length=16), nullable=False),
        sa.Column("session_id", sa.String(length=128), nullable=False),
        sa.Column("phase", sa.String(length=32), nullable=False),
        sa.Column("window_index", sa.Integer(), nullable=False),
        sa.Column("cursor_fingerprint", sa.String(length=64), nullable=False),
        sa.Column("failure_count", sa.Integer(), nullable=False),
        sa.Column("run_id", sa.Integer(), nullable=False),
        sa.Column("operator_reason", sa.String(length=512), nullable=False),
        sa.Column("created_at", sa.String(length=32), nullable=False),
        sa.CheckConstraint(
            "action IN ('retry', 'abandon')",
            name="ck_sync_recovery_audit_action",
        ),
        sa.CheckConstraint(
            "length(trim(session_id)) > 0",
            name="ck_sync_recovery_audit_session_id_nonempty",
        ),
        sa.CheckConstraint(
            "phase IN ('initial_history', 'initial_catchup', 'incremental', "
            "'reconciliation', 'full_snapshot')",
            name="ck_sync_recovery_audit_phase",
        ),
        sa.CheckConstraint(
            "window_index >= 0", name="ck_sync_recovery_audit_window_index"
        ),
        sa.CheckConstraint(
            "failure_count >= 1",
            name="ck_sync_recovery_audit_failure_count",
        ),
        sa.CheckConstraint(
            "length(cursor_fingerprint) = 64 AND "
            "cursor_fingerprint NOT GLOB '*[^0-9a-f]*'",
            name="ck_sync_recovery_audit_cursor_fingerprint_sha256_hex",
        ),
        sa.CheckConstraint(
            "length(trim(operator_reason)) > 0",
            name="ck_sync_recovery_audit_operator_reason_nonempty",
        ),
        sa.CheckConstraint(
            _utc_timestamp_check("created_at"),
            name="ck_sync_recovery_audit_created_at_utc_format",
        ),
        sa.ForeignKeyConstraint(
            ["source_id"],
            ["source.id"],
            ondelete="RESTRICT",
            name="fk_sync_recovery_audit_source",
        ),
        sa.ForeignKeyConstraint(
            ["run_id", "source_id"],
            ["source_run.id", "source_run.source_id"],
            ondelete="RESTRICT",
            name="fk_sync_recovery_audit_run_source",
        ),
    )
    # Newest-first audit listing per source orders by id descending.
    op.create_index(
        "ix_sync_recovery_audit_source",
        "sync_recovery_audit",
        ["source_id"],
    )


def downgrade() -> None:
    connection = op.get_bind()
    count = connection.execute(
        sa.text("SELECT COUNT(*) FROM sync_recovery_audit")
    ).scalar_one()
    if count:
        raise RuntimeError(
            "Cannot downgrade 0018_sync_recovery_audit while recovery audit "
            "events exist: {} rows; export them first.".format(count)
        )

    op.drop_index("ix_sync_recovery_audit_source", table_name="sync_recovery_audit")
    op.drop_table("sync_recovery_audit")
