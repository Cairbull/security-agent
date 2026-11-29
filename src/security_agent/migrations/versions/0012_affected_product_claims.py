"""Add immutable affected-product claims and extraction results."""

from alembic import op
import sqlalchemy as sa


revision = "0012_affected_product_claims"
down_revision = "0011_vulnerability_source_record"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "affected_product_extraction",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("source_record_id", sa.Integer(), nullable=False),
        sa.Column("source_record_revision_id", sa.Integer(), nullable=False),
        sa.Column("extractor_code", sa.String(length=64), nullable=False),
        sa.Column("extractor_version", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("claims_count", sa.Integer(), nullable=False),
        sa.Column("completed_at", sa.String(length=32), nullable=False),
        sa.Column("created_at", sa.String(length=32), nullable=False),
        sa.CheckConstraint(
            "length(trim(extractor_code)) > 0",
            name="ck_affected_product_extraction_code_nonempty",
        ),
        sa.CheckConstraint(
            "length(trim(extractor_version)) > 0",
            name="ck_affected_product_extraction_version_nonempty",
        ),
        sa.CheckConstraint(
            "status = 'completed'",
            name="ck_affected_product_extraction_status",
        ),
        sa.CheckConstraint(
            "claims_count >= 0",
            name="ck_affected_product_extraction_claims_count_nonnegative",
        ),
        sa.ForeignKeyConstraint(
            ["source_record_revision_id", "source_record_id"],
            ["source_record_revision.id", "source_record_revision.source_record_id"],
            ondelete="RESTRICT",
            name="fk_affected_product_extraction_revision_record",
        ),
        sa.UniqueConstraint(
            "source_record_revision_id",
            "extractor_code",
            "extractor_version",
            name="uq_affected_product_extraction_revision_extractor",
        ),
        sa.UniqueConstraint(
            "id",
            "source_record_revision_id",
            "source_record_id",
            name="uq_affected_product_extraction_id_revision_record",
        ),
    )
    op.create_index(
        "ix_affected_product_extraction_source_record_id",
        "affected_product_extraction",
        ["source_record_id"],
    )
    op.create_index(
        "ix_affected_product_extraction_revision_id",
        "affected_product_extraction",
        ["source_record_revision_id"],
    )

    op.create_table(
        "affected_product_claim",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("vulnerability_id", sa.Integer(), nullable=False),
        sa.Column("source_record_id", sa.Integer(), nullable=False),
        sa.Column("source_record_revision_id", sa.Integer(), nullable=False),
        sa.Column("extraction_id", sa.Integer(), nullable=False),
        sa.Column("vendor", sa.String(length=256)),
        sa.Column("product", sa.String(length=256)),
        sa.Column("vulnerable", sa.Boolean()),
        sa.Column("cpe_2_3", sa.String(length=1024)),
        sa.Column("ecosystem", sa.String(length=64)),
        sa.Column("package_identifier", sa.String(length=512)),
        sa.Column("version_scheme", sa.String(length=64)),
        sa.Column("version_expression", sa.Text()),
        sa.Column("lower_version", sa.String(length=256)),
        sa.Column("lower_inclusive", sa.Boolean()),
        sa.Column("upper_version", sa.String(length=256)),
        sa.Column("upper_inclusive", sa.Boolean()),
        sa.Column("fixed_versions", sa.JSON()),
        sa.Column("parser_status", sa.String(length=16), nullable=False),
        sa.Column("source_locator", sa.Text(), nullable=False),
        sa.Column("configuration_context", sa.JSON()),
        sa.Column("created_at", sa.String(length=32), nullable=False),
        sa.CheckConstraint(
            "parser_status IN ('parsed', 'incomplete', 'unsupported')",
            name="ck_affected_product_claim_parser_status",
        ),
        sa.CheckConstraint(
            "length(trim(source_locator)) > 0",
            name="ck_affected_product_claim_source_locator_nonempty",
        ),
        sa.CheckConstraint(
            "(lower_version IS NULL AND lower_inclusive IS NULL) "
            "OR (lower_version IS NOT NULL AND lower_inclusive IN (0, 1))",
            name="ck_affected_product_claim_lower_boundary_pair",
        ),
        sa.CheckConstraint(
            "(upper_version IS NULL AND upper_inclusive IS NULL) "
            "OR (upper_version IS NOT NULL AND upper_inclusive IN (0, 1))",
            name="ck_affected_product_claim_upper_boundary_pair",
        ),
        sa.ForeignKeyConstraint(
            ["extraction_id", "source_record_revision_id", "source_record_id"],
            [
                "affected_product_extraction.id",
                "affected_product_extraction.source_record_revision_id",
                "affected_product_extraction.source_record_id",
            ],
            ondelete="RESTRICT",
            name="fk_affected_product_claim_extraction_revision_record",
        ),
        sa.ForeignKeyConstraint(
            ["source_record_revision_id", "source_record_id"],
            ["source_record_revision.id", "source_record_revision.source_record_id"],
            ondelete="RESTRICT",
            name="fk_affected_product_claim_revision_record",
        ),
        sa.ForeignKeyConstraint(
            ["vulnerability_id"], ["vulnerability.id"],
            ondelete="RESTRICT",
            name="fk_affected_product_claim_vulnerability",
        ),
        sa.UniqueConstraint(
            "extraction_id",
            "vulnerability_id",
            "source_locator",
            name="uq_affected_product_claim_extraction_vulnerability_locator",
        ),
    )
    for index_name, columns in (
        ("ix_affected_product_claim_vulnerability_id", ["vulnerability_id"]),
        ("ix_affected_product_claim_source_record_id", ["source_record_id"]),
        (
            "ix_affected_product_claim_source_record_revision_id",
            ["source_record_revision_id"],
        ),
        ("ix_affected_product_claim_extraction_id", ["extraction_id"]),
        ("ix_affected_product_claim_cpe_2_3", ["cpe_2_3"]),
    ):
        op.create_index(index_name, "affected_product_claim", columns)

    op.execute(
        "CREATE TRIGGER affected_product_extraction_no_update "
        "BEFORE UPDATE ON affected_product_extraction BEGIN "
        "SELECT RAISE(ABORT, 'affected product extractions are immutable'); END"
    )
    op.execute(
        "CREATE TRIGGER affected_product_extraction_no_delete "
        "BEFORE DELETE ON affected_product_extraction BEGIN "
        "SELECT RAISE(ABORT, 'affected product extractions are immutable'); END"
    )
    op.execute(
        "CREATE TRIGGER affected_product_claim_no_update "
        "BEFORE UPDATE ON affected_product_claim BEGIN "
        "SELECT RAISE(ABORT, 'affected product claims are immutable'); END"
    )
    op.execute(
        "CREATE TRIGGER affected_product_claim_no_delete "
        "BEFORE DELETE ON affected_product_claim BEGIN "
        "SELECT RAISE(ABORT, 'affected product claims are immutable'); END"
    )
    op.execute(
        "CREATE TRIGGER affected_product_extraction_no_replace "
        "BEFORE INSERT ON affected_product_extraction "
        "WHEN EXISTS (SELECT 1 FROM affected_product_extraction "
        "WHERE id = NEW.id OR (source_record_revision_id = NEW.source_record_revision_id "
        "AND extractor_code = NEW.extractor_code "
        "AND extractor_version = NEW.extractor_version)) BEGIN "
        "SELECT RAISE(ABORT, 'affected product extractions are immutable'); END"
    )
    op.execute(
        "CREATE TRIGGER affected_product_claim_no_replace "
        "BEFORE INSERT ON affected_product_claim "
        "WHEN EXISTS (SELECT 1 FROM affected_product_claim "
        "WHERE id = NEW.id OR (extraction_id = NEW.extraction_id "
        "AND vulnerability_id = NEW.vulnerability_id "
        "AND source_locator = NEW.source_locator)) BEGIN "
        "SELECT RAISE(ABORT, 'affected product claims are immutable'); END"
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS affected_product_claim_no_replace")
    op.execute("DROP TRIGGER IF EXISTS affected_product_extraction_no_replace")
    op.execute("DROP TRIGGER IF EXISTS affected_product_claim_no_delete")
    op.execute("DROP TRIGGER IF EXISTS affected_product_claim_no_update")
    op.execute("DROP TRIGGER IF EXISTS affected_product_extraction_no_delete")
    op.execute("DROP TRIGGER IF EXISTS affected_product_extraction_no_update")
    op.drop_table("affected_product_claim")
    op.drop_table("affected_product_extraction")
