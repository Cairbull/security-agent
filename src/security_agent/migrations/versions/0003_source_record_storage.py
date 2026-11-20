"""Add immutable source record revisions with source-scoped run references."""

from alembic import op
import sqlalchemy as sa


revision = "0003_source_record_storage"
down_revision = "0002_source_registry"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # SQLite requires a unique parent key for the composite SourceRun foreign key.
    op.create_index(
        "uq_source_run_id_source",
        "source_run",
        ["id", "source_id"],
        unique=True,
    )
    op.create_table(
        "source_record",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("source_id", sa.Integer(), nullable=False),
        sa.Column("external_record_id", sa.Text(), nullable=False),
        sa.Column("created_at", sa.String(length=32), nullable=False),
        sa.CheckConstraint(
            "length(trim(external_record_id)) > 0",
            name="ck_source_record_external_id_nonempty",
        ),
        sa.ForeignKeyConstraint(["source_id"], ["source.id"], ondelete="RESTRICT"),
        sa.UniqueConstraint(
            "source_id", "external_record_id", name="uq_source_record_source_external_id"
        ),
        sa.UniqueConstraint("id", "source_id", name="uq_source_record_id_source"),
    )
    op.create_table(
        "source_record_revision",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("source_record_id", sa.Integer(), nullable=False),
        sa.Column("source_run_id", sa.Integer(), nullable=False),
        sa.Column("source_id", sa.Integer(), nullable=False),
        sa.Column("revision_number", sa.Integer(), nullable=False),
        sa.Column("content_hash", sa.String(length=64), nullable=False),
        sa.Column(
            "hash_scheme",
            sa.String(length=64),
            nullable=False,
            server_default="json-canonical-v1",
        ),
        sa.Column("payload_json", sa.Text(), nullable=False),
        sa.Column("source_published_at", sa.String(length=64)),
        sa.Column("source_updated_at", sa.String(length=64)),
        sa.Column("source_url", sa.Text()),
        sa.Column("observed_at", sa.String(length=32), nullable=False),
        sa.CheckConstraint(
            "revision_number > 0", name="ck_source_record_revision_positive"
        ),
        sa.CheckConstraint(
            "length(content_hash) = 64 AND content_hash NOT GLOB '*[^0-9a-f]*'",
            name="ck_source_record_revision_sha256_hex",
        ),
        sa.CheckConstraint(
            "length(trim(hash_scheme)) > 0",
            name="ck_source_record_revision_hash_scheme",
        ),
        sa.CheckConstraint(
            "length(CAST(payload_json AS BLOB)) <= 1048576",
            name="ck_source_record_revision_payload_size",
        ),
        sa.CheckConstraint(
            "length(trim(payload_json)) > 0",
            name="ck_source_record_revision_payload_nonempty",
        ),
        sa.ForeignKeyConstraint(
            ["source_record_id", "source_id"],
            ["source_record.id", "source_record.source_id"],
            ondelete="RESTRICT",
            name="fk_source_record_revision_record_source",
        ),
        sa.ForeignKeyConstraint(
            ["source_run_id", "source_id"],
            ["source_run.id", "source_run.source_id"],
            ondelete="RESTRICT",
            name="fk_source_record_revision_run_source",
        ),
        sa.UniqueConstraint(
            "source_record_id",
            "revision_number",
            name="uq_source_record_revision_number",
        ),
    )
    op.execute(
        "CREATE TRIGGER source_record_identity_immutable "
        "BEFORE UPDATE OF source_id, external_record_id ON source_record "
        "WHEN OLD.source_id IS NOT NEW.source_id "
        "OR OLD.external_record_id IS NOT NEW.external_record_id BEGIN "
        "SELECT RAISE(ABORT, 'source record identity is immutable'); END"
    )
    op.create_index(
        "ix_source_record_revision_run_source",
        "source_record_revision",
        ["source_run_id", "source_id"],
    )
    op.execute(
        "CREATE TRIGGER source_record_revision_no_update "
        "BEFORE UPDATE ON source_record_revision BEGIN "
        "SELECT RAISE(ABORT, 'source record revisions are immutable'); END"
    )
    op.execute(
        "CREATE TRIGGER source_record_revision_no_delete "
        "BEFORE DELETE ON source_record_revision BEGIN "
        "SELECT RAISE(ABORT, 'source record revisions are immutable'); END"
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS source_record_revision_no_delete")
    op.execute("DROP TRIGGER IF EXISTS source_record_revision_no_update")
    op.execute("DROP TRIGGER IF EXISTS source_record_identity_immutable")
    op.drop_index(
        "ix_source_record_revision_run_source", table_name="source_record_revision"
    )
    op.drop_table("source_record_revision")
    op.drop_table("source_record")
    op.drop_index("uq_source_run_id_source", table_name="source_run")
