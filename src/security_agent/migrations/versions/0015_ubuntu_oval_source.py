"""Register the Ubuntu OVAL CVE source for Ubuntu 26.04 LTS (resolute)."""

from datetime import datetime, timezone

from alembic import op
import sqlalchemy as sa


revision = "0015_ubuntu_oval_source"
down_revision = "0014_outbox"
branch_labels = None
depends_on = None


SOURCE = (
    "ubuntu_oval_cve_resolute",
    "Ubuntu OVAL CVE (Resolute)",
    "vendor_advisory",
    "Canonical",
)


def upgrade() -> None:
    now = datetime.now(timezone.utc).isoformat(timespec="microseconds").replace(
        "+00:00", "Z"
    )
    connection = op.get_bind()
    _register_ubuntu_oval_source(connection, now)


def _register_ubuntu_oval_source(connection, now: str) -> None:
    """Add the missing registry row without resetting any persisted state."""
    code, name, source_type, provider = SOURCE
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
            "WHERE source.code = :code "
            "AND NOT EXISTS (SELECT 1 FROM source_sync_state "
            "WHERE source_sync_state.source_id = source.id)"
        ),
        {"code": code, "now": now},
    )


def downgrade() -> None:
    code = SOURCE[0]
    connection = op.get_bind()
    connection.execute(
        sa.text(
            "DELETE FROM source_sync_state WHERE source_id IN ("
            "SELECT id FROM source WHERE code = :code)"
        ),
        {"code": code},
    )
    connection.execute(
        sa.text("DELETE FROM source WHERE code = :code"),
        {"code": code},
    )