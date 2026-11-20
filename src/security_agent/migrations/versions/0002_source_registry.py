"""Add the Source Registry Core."""

from datetime import datetime, timezone

from alembic import op
import sqlalchemy as sa


revision = "0002_source_registry"
down_revision = "0001_inventory"
branch_labels = None
depends_on = None


SOURCES = (
    ("nvd", "NVD", "vulnerability_database", "NIST"),
    ("cisa_kev", "CISA KEV", "exploitation_catalog", "CISA"),
    ("nginx_security", "Nginx Security Advisories", "vendor_advisory", "F5 NGINX"),
)


def upgrade() -> None:
    op.create_table(
        "source",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("code", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=256), nullable=False),
        sa.Column("source_type", sa.String(length=32), nullable=False),
        sa.Column("provider", sa.String(length=128), nullable=False),
        sa.Column("reference_url", sa.Text()),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", sa.String(length=32), nullable=False),
        sa.Column("updated_at", sa.String(length=32), nullable=False),
        sa.CheckConstraint(
            "source_type IN ('vulnerability_database', 'exploitation_catalog', "
            "'vendor_advisory')",
            name="ck_source_source_type",
        ),
        sa.CheckConstraint("length(trim(code)) > 0", name="ck_source_code_nonempty"),
        sa.CheckConstraint("length(trim(name)) > 0", name="ck_source_name_nonempty"),
        sa.CheckConstraint(
            "length(trim(provider)) > 0", name="ck_source_provider_nonempty"
        ),
        sa.CheckConstraint("enabled IN (0, 1)", name="ck_source_enabled_boolean"),
        sa.UniqueConstraint("code", name="uq_source_code"),
    )
    op.create_table(
        "source_sync_state",
        sa.Column("source_id", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("last_attempt_at", sa.String(length=32)),
        sa.Column("last_success_at", sa.String(length=32)),
        sa.Column("cursor", sa.Text()),
        sa.Column("last_error_code", sa.String(length=64)),
        sa.Column("consecutive_failures", sa.Integer(), nullable=False),
        sa.Column("updated_at", sa.String(length=32), nullable=False),
        sa.CheckConstraint(
            "status IN ('never_run', 'running', 'succeeded', 'failed')",
            name="ck_source_sync_state_status",
        ),
        sa.CheckConstraint(
            "consecutive_failures >= 0",
            name="ck_source_sync_state_failures_nonnegative",
        ),
        sa.ForeignKeyConstraint(["source_id"], ["source.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("source_id"),
    )
    op.create_table(
        "source_run",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("source_id", sa.Integer(), nullable=False),
        sa.Column("started_at", sa.String(length=32), nullable=False),
        sa.Column("finished_at", sa.String(length=32)),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("records_received", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("records_processed", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("records_created", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("records_updated", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("error_code", sa.String(length=64)),
        sa.CheckConstraint(
            "status IN ('running', 'succeeded', 'failed')", name="ck_source_run_status"
        ),
        sa.CheckConstraint(
            "(status = 'running' AND finished_at IS NULL) OR "
            "(status IN ('succeeded', 'failed') AND finished_at IS NOT NULL)",
            name="ck_source_run_finished_at_by_status",
        ),
        sa.CheckConstraint(
            "records_received >= 0 AND records_processed >= 0 AND "
            "records_created >= 0 AND records_updated >= 0",
            name="ck_source_run_counts_nonnegative",
        ),
        sa.ForeignKeyConstraint(["source_id"], ["source.id"], ondelete="RESTRICT"),
    )
    op.create_index(
        "ix_source_run_source_started",
        "source_run",
        ["source_id", "started_at"],
    )

    now = datetime.now(timezone.utc).isoformat(timespec="microseconds").replace(
        "+00:00", "Z"
    )
    connection = op.get_bind()
    _register_sources(connection, now)


def _register_sources(connection, now: str) -> None:
    """Add missing registry rows without resetting any persisted state."""
    for code, name, source_type, provider in SOURCES:
        connection.execute(
            sa.text(
                "INSERT INTO source "
                "(code, name, source_type, provider, reference_url, enabled, created_at, updated_at) "
                "VALUES (:code, :name, :source_type, :provider, NULL, 0, :now, :now) "
                "ON CONFLICT(code) DO NOTHING"
            ),
            {
                "code": code,
                "name": name,
                "source_type": source_type,
                "provider": provider,
                "now": now,
            },
        )
    connection.execute(
        sa.text(
            "INSERT INTO source_sync_state "
            "(source_id, status, consecutive_failures, updated_at) "
            "SELECT source.id, 'never_run', 0, :now FROM source "
            "WHERE source.code IN ('nvd', 'cisa_kev', 'nginx_security') "
            "AND NOT EXISTS (SELECT 1 FROM source_sync_state "
            "WHERE source_sync_state.source_id = source.id)"
        ),
        {"now": now},
    )


def downgrade() -> None:
    op.drop_index("ix_source_run_source_started", table_name="source_run")
    op.drop_table("source_run")
    op.drop_table("source_sync_state")
    op.drop_table("source")
