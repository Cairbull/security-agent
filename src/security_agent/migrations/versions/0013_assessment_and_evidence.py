"""Add immutable vulnerability assessments and their selected evidence."""

from alembic import op
import sqlalchemy as sa


revision = "0013_assessment_and_evidence"
down_revision = "0012_affected_product_claims"
branch_labels = None
depends_on = None


_EVALUATED_AT_CHECK = (
    "length(evaluated_at) = 27 "
    "AND substr(evaluated_at, 5, 1) = '-' "
    "AND substr(evaluated_at, 8, 1) = '-' "
    "AND substr(evaluated_at, 11, 1) = 'T' "
    "AND substr(evaluated_at, 14, 1) = ':' "
    "AND substr(evaluated_at, 17, 1) = ':' "
    "AND substr(evaluated_at, 20, 1) = '.' "
    "AND substr(evaluated_at, 27, 1) = 'Z' "
    "AND substr(evaluated_at, 1, 4) NOT GLOB '*[^0-9]*' "
    "AND substr(evaluated_at, 6, 2) NOT GLOB '*[^0-9]*' "
    "AND substr(evaluated_at, 9, 2) NOT GLOB '*[^0-9]*' "
    "AND substr(evaluated_at, 12, 2) NOT GLOB '*[^0-9]*' "
    "AND substr(evaluated_at, 15, 2) NOT GLOB '*[^0-9]*' "
    "AND substr(evaluated_at, 18, 2) NOT GLOB '*[^0-9]*' "
    "AND substr(evaluated_at, 21, 6) NOT GLOB '*[^0-9]*' "
    "AND substr(evaluated_at, 6, 2) BETWEEN '01' AND '12' "
    "AND substr(evaluated_at, 9, 2) BETWEEN '01' AND '31' "
    "AND substr(evaluated_at, 12, 2) BETWEEN '00' AND '23' "
    "AND substr(evaluated_at, 15, 2) BETWEEN '00' AND '59' "
    "AND substr(evaluated_at, 18, 2) BETWEEN '00' AND '59'"
)

_INPUT_TYPE_CHECK = (
    "(input_type = 'inventory_component' "
    "AND inventory_component_id IS NOT NULL AND affected_product_claim_id IS NULL "
    "AND source_record_revision_id IS NULL AND affected_product_extraction_id IS NULL "
    "AND vulnerability_source_record_id IS NULL AND component_type IS NULL AND descriptor_json IS NULL) "
    "OR (input_type = 'inventory_component_slot' "
    "AND inventory_component_id IS NULL AND affected_product_claim_id IS NULL "
    "AND source_record_revision_id IS NULL AND affected_product_extraction_id IS NULL "
    "AND vulnerability_source_record_id IS NULL AND component_type IS NOT NULL "
    "AND component_type IN ('operating_system', 'nginx') AND descriptor_json IS NOT NULL) "
    "OR (input_type = 'source_record_revision' "
    "AND inventory_component_id IS NULL AND affected_product_claim_id IS NULL "
    "AND source_record_revision_id IS NOT NULL AND affected_product_extraction_id IS NULL "
    "AND vulnerability_source_record_id IS NOT NULL AND component_type IS NULL AND descriptor_json IS NULL) "
    "OR (input_type = 'vulnerability_source_record' "
    "AND inventory_component_id IS NULL AND affected_product_claim_id IS NULL "
    "AND source_record_revision_id IS NOT NULL AND affected_product_extraction_id IS NULL "
    "AND vulnerability_source_record_id IS NOT NULL AND component_type IS NULL AND descriptor_json IS NULL) "
    "OR (input_type = 'affected_product_extraction' "
    "AND inventory_component_id IS NULL AND affected_product_claim_id IS NULL "
    "AND source_record_revision_id IS NOT NULL AND affected_product_extraction_id IS NOT NULL "
    "AND vulnerability_source_record_id IS NOT NULL AND component_type IS NULL AND descriptor_json IS NULL) "
    "OR (input_type = 'affected_product_claim' "
    "AND inventory_component_id IS NULL AND affected_product_claim_id IS NOT NULL "
    "AND source_record_revision_id IS NOT NULL AND affected_product_extraction_id IS NOT NULL "
    "AND vulnerability_source_record_id IS NOT NULL AND component_type IS NULL AND descriptor_json IS NULL)"
)


def upgrade() -> None:
    # SQLite composite foreign keys require exact unique parent keys.
    op.create_index(
        "uq_inventory_component_id_snapshot",
        "inventory_component",
        ["id", "snapshot_id"],
        unique=True,
    )
    op.create_index(
        "uq_vulnerability_source_record_id_vulnerability_revision",
        "vulnerability_source_record",
        ["id", "vulnerability_id", "source_record_revision_id"],
        unique=True,
    )
    op.create_index(
        "uq_affected_product_extraction_id_revision",
        "affected_product_extraction",
        ["id", "source_record_revision_id"],
        unique=True,
    )
    op.create_index(
        "uq_affected_product_claim_id_vulnerability_revision_extraction",
        "affected_product_claim",
        ["id", "vulnerability_id", "source_record_revision_id", "extraction_id"],
        unique=True,
    )

    op.create_table(
        "assessment",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("vulnerability_id", sa.Integer(), nullable=False),
        sa.Column("inventory_snapshot_id", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("policy_version", sa.String(length=64), nullable=False),
        sa.Column("engine_version", sa.String(length=64), nullable=False),
        sa.Column("engine_build_ref", sa.String(length=256)),
        sa.Column("input_fingerprint", sa.String(length=64), nullable=False),
        sa.Column("fingerprint_scheme", sa.String(length=64), nullable=False),
        sa.Column("decision_trace", sa.JSON(), nullable=False),
        sa.Column("reason_code", sa.String(length=128), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("supersedes_assessment_id", sa.Integer()),
        sa.Column("evaluated_at", sa.String(length=32), nullable=False),
        sa.CheckConstraint(
            "status IN ('affected', 'not_affected', 'unknown', 'needs_review')",
            name="ck_assessment_status",
        ),
        sa.CheckConstraint(
            "length(trim(policy_version)) > 0", name="ck_assessment_policy_version"
        ),
        sa.CheckConstraint(
            "length(trim(engine_version)) > 0", name="ck_assessment_engine_version"
        ),
        sa.CheckConstraint(
            "length(input_fingerprint) = 64 AND "
            "input_fingerprint NOT GLOB '*[^0-9a-f]*'",
            name="ck_assessment_input_fingerprint_sha256",
        ),
        sa.CheckConstraint(
            "length(trim(fingerprint_scheme)) > 0",
            name="ck_assessment_fingerprint_scheme",
        ),
        sa.CheckConstraint(
            "length(trim(reason_code)) > 0", name="ck_assessment_reason_code"
        ),
        sa.CheckConstraint(
            "supersedes_assessment_id IS NULL OR supersedes_assessment_id <> id",
            name="ck_assessment_no_self_supersede",
        ),
        sa.CheckConstraint(
            _EVALUATED_AT_CHECK, name="ck_assessment_evaluated_at_utc_format"
        ),
        sa.ForeignKeyConstraint(
            ["vulnerability_id"], ["vulnerability.id"],
            ondelete="RESTRICT", name="fk_assessment_vulnerability",
        ),
        sa.ForeignKeyConstraint(
            ["inventory_snapshot_id"], ["inventory_snapshot_seal.snapshot_id"],
            ondelete="RESTRICT", name="fk_assessment_inventory_snapshot_seal",
        ),
        sa.ForeignKeyConstraint(
            ["supersedes_assessment_id", "vulnerability_id", "inventory_snapshot_id"],
            ["assessment.id", "assessment.vulnerability_id", "assessment.inventory_snapshot_id"],
            ondelete="RESTRICT", name="fk_assessment_supersedes_same_scope",
        ),
        sa.UniqueConstraint(
            "id", "vulnerability_id", "inventory_snapshot_id",
            name="uq_assessment_id_vulnerability_snapshot",
        ),
        sa.UniqueConstraint(
            "supersedes_assessment_id", name="uq_assessment_successor"
        ),
    )
    op.create_index(
        "uq_assessment_root_vulnerability_snapshot",
        "assessment",
        ["vulnerability_id", "inventory_snapshot_id"],
        unique=True,
        sqlite_where=sa.text("supersedes_assessment_id IS NULL"),
    )
    op.create_index(
        "ix_assessment_vulnerability_snapshot_evaluated",
        "assessment",
        ["vulnerability_id", "inventory_snapshot_id", "evaluated_at"],
    )

    op.create_table(
        "assessment_input",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("assessment_id", sa.Integer(), nullable=False),
        sa.Column("vulnerability_id", sa.Integer(), nullable=False),
        sa.Column("inventory_snapshot_id", sa.Integer(), nullable=False),
        sa.Column("input_type", sa.String(length=40), nullable=False),
        sa.Column("inventory_component_id", sa.Integer()),
        sa.Column("affected_product_claim_id", sa.Integer()),
        sa.Column("source_record_revision_id", sa.Integer()),
        sa.Column("affected_product_extraction_id", sa.Integer()),
        sa.Column("vulnerability_source_record_id", sa.Integer()),
        sa.Column("component_type", sa.String(length=32)),
        sa.Column("descriptor_json", sa.JSON()),
        sa.Column("content_hash", sa.String(length=64), nullable=False),
        sa.Column("hash_scheme", sa.String(length=64), nullable=False),
        sa.Column("selection_reason", sa.Text(), nullable=False),
        sa.Column("created_at", sa.String(length=32), nullable=False),
        sa.CheckConstraint(
            "input_type IN ('inventory_component', 'inventory_component_slot', "
            "'source_record_revision', 'vulnerability_source_record', "
            "'affected_product_extraction', 'affected_product_claim')",
            name="ck_assessment_input_type",
        ),
        sa.CheckConstraint(
            "length(content_hash) = 64 AND content_hash NOT GLOB '*[^0-9a-f]*'",
            name="ck_assessment_input_content_hash_sha256",
        ),
        sa.CheckConstraint(
            "length(trim(hash_scheme)) > 0", name="ck_assessment_input_hash_scheme"
        ),
        sa.CheckConstraint(
            "length(trim(selection_reason)) > 0",
            name="ck_assessment_input_selection_reason",
        ),
        sa.CheckConstraint(
            _INPUT_TYPE_CHECK, name="ck_assessment_input_typed_references"
        ),
        sa.ForeignKeyConstraint(
            ["assessment_id", "vulnerability_id", "inventory_snapshot_id"],
            ["assessment.id", "assessment.vulnerability_id", "assessment.inventory_snapshot_id"],
            ondelete="RESTRICT", name="fk_assessment_input_assessment_scope",
        ),
        sa.ForeignKeyConstraint(
            ["inventory_component_id", "inventory_snapshot_id"],
            ["inventory_component.id", "inventory_component.snapshot_id"],
            ondelete="RESTRICT", name="fk_assessment_input_component_snapshot",
        ),
        sa.ForeignKeyConstraint(
            ["affected_product_claim_id", "vulnerability_id", "source_record_revision_id", "affected_product_extraction_id"],
            ["affected_product_claim.id", "affected_product_claim.vulnerability_id", "affected_product_claim.source_record_revision_id", "affected_product_claim.extraction_id"],
            ondelete="RESTRICT", name="fk_assessment_input_claim_scope",
        ),
        sa.ForeignKeyConstraint(
            ["affected_product_extraction_id", "source_record_revision_id"],
            ["affected_product_extraction.id", "affected_product_extraction.source_record_revision_id"],
            ondelete="RESTRICT", name="fk_assessment_input_extraction_revision",
        ),
        sa.ForeignKeyConstraint(
            ["vulnerability_source_record_id", "vulnerability_id", "source_record_revision_id"],
            ["vulnerability_source_record.id", "vulnerability_source_record.vulnerability_id", "vulnerability_source_record.source_record_revision_id"],
            ondelete="RESTRICT", name="fk_assessment_input_correlation_scope",
        ),
        sa.ForeignKeyConstraint(
            ["source_record_revision_id"], ["source_record_revision.id"],
            ondelete="RESTRICT", name="fk_assessment_input_source_revision",
        ),
        sa.UniqueConstraint(
            "id", "assessment_id", name="uq_assessment_input_id_assessment"
        ),
    )
    op.create_index(
        "uq_assessment_input_component_slot",
        "assessment_input",
        ["assessment_id", "component_type"],
        unique=True,
        sqlite_where=sa.text("input_type = 'inventory_component_slot'"),
    )
    for name, columns in (
        ("ix_assessment_input_assessment_id", ["assessment_id"]),
        ("ix_assessment_input_component_id", ["inventory_component_id"]),
        ("ix_assessment_input_claim_id", ["affected_product_claim_id"]),
        ("ix_assessment_input_revision_id", ["source_record_revision_id"]),
        ("ix_assessment_input_extraction_id", ["affected_product_extraction_id"]),
        ("ix_assessment_input_correlation_id", ["vulnerability_source_record_id"]),
    ):
        op.create_index(name, "assessment_input", columns)

    op.create_table(
        "assessment_evidence",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("assessment_id", sa.Integer(), nullable=False),
        sa.Column("assessment_input_id", sa.Integer(), nullable=False),
        sa.Column("evidence_type", sa.String(length=40), nullable=False),
        sa.Column("polarity", sa.String(length=32), nullable=False),
        sa.Column("details_json", sa.JSON()),
        sa.Column("explanation", sa.Text(), nullable=False),
        sa.Column("created_at", sa.String(length=32), nullable=False),
        sa.CheckConstraint(
            "evidence_type IN ('inventory_state', 'affected_product_claim', "
            "'source_revision', 'assessment_context')",
            name="ck_assessment_evidence_type",
        ),
        sa.CheckConstraint(
            "polarity IN ('supports_affected', 'supports_not_affected', 'neutral', 'insufficient')",
            name="ck_assessment_evidence_polarity",
        ),
        sa.CheckConstraint(
            "length(trim(explanation)) > 0",
            name="ck_assessment_evidence_explanation",
        ),
        sa.ForeignKeyConstraint(
            ["assessment_id"], ["assessment.id"],
            ondelete="RESTRICT", name="fk_assessment_evidence_assessment",
        ),
        sa.ForeignKeyConstraint(
            ["assessment_input_id", "assessment_id"],
            ["assessment_input.id", "assessment_input.assessment_id"],
            ondelete="RESTRICT", name="fk_assessment_evidence_input_assessment",
        ),
    )
    op.create_index(
        "ix_assessment_evidence_assessment_id", "assessment_evidence", ["assessment_id"]
    )
    op.create_index(
        "ix_assessment_evidence_input_assessment",
        "assessment_evidence",
        ["assessment_input_id", "assessment_id"],
    )

    op.execute(
        "CREATE TRIGGER assessment_supersedes_validate "
        "BEFORE INSERT ON assessment WHEN NEW.supersedes_assessment_id IS NOT NULL "
        "BEGIN "
        "SELECT CASE WHEN NOT EXISTS (SELECT 1 FROM assessment AS predecessor "
        "WHERE predecessor.id = NEW.supersedes_assessment_id) "
        "THEN RAISE(ABORT, 'assessment predecessor does not exist') END; "
        "SELECT CASE WHEN EXISTS (SELECT 1 FROM assessment AS predecessor "
        "WHERE predecessor.id = NEW.supersedes_assessment_id AND "
        "(predecessor.vulnerability_id <> NEW.vulnerability_id OR "
        "predecessor.inventory_snapshot_id <> NEW.inventory_snapshot_id)) "
        "THEN RAISE(ABORT, 'assessment predecessor scope mismatch') END; "
        "SELECT CASE WHEN EXISTS (SELECT 1 FROM assessment AS predecessor "
        "WHERE predecessor.id = NEW.supersedes_assessment_id "
        "AND predecessor.evaluated_at > NEW.evaluated_at) "
        "THEN RAISE(ABORT, 'assessment evaluated_at precedes predecessor') END; "
        "END"
    )
    op.execute(
        "CREATE TRIGGER assessment_input_slot_absent "
        "BEFORE INSERT ON assessment_input "
        "WHEN NEW.input_type = 'inventory_component_slot' BEGIN "
        "SELECT CASE WHEN NOT EXISTS (SELECT 1 FROM assessment AS a "
        "JOIN inventory_snapshot_seal AS seal ON seal.snapshot_id = a.inventory_snapshot_id "
        "WHERE a.id = NEW.assessment_id AND a.vulnerability_id = NEW.vulnerability_id "
        "AND a.inventory_snapshot_id = NEW.inventory_snapshot_id) "
        "THEN RAISE(ABORT, 'component slot requires a sealed assessment snapshot') END; "
        "SELECT CASE WHEN EXISTS (SELECT 1 FROM inventory_component AS component "
        "WHERE component.snapshot_id = NEW.inventory_snapshot_id "
        "AND component.component_type = NEW.component_type) "
        "THEN RAISE(ABORT, 'component slot already has a component') END; "
        "END"
    )

    for table in ("assessment", "assessment_input", "assessment_evidence"):
        op.execute(
            "CREATE TRIGGER {0}_no_update BEFORE UPDATE ON {0} BEGIN "
            "SELECT RAISE(ABORT, '{0} rows are immutable'); END".format(table)
        )
        op.execute(
            "CREATE TRIGGER {0}_no_delete BEFORE DELETE ON {0} BEGIN "
            "SELECT RAISE(ABORT, '{0} rows are immutable'); END".format(table)
        )

    op.execute(
        "CREATE TRIGGER assessment_no_replace BEFORE INSERT ON assessment "
        "WHEN EXISTS (SELECT 1 FROM assessment WHERE id = NEW.id) "
        "OR (NEW.supersedes_assessment_id IS NULL AND EXISTS (SELECT 1 FROM assessment "
        "WHERE vulnerability_id = NEW.vulnerability_id "
        "AND inventory_snapshot_id = NEW.inventory_snapshot_id "
        "AND supersedes_assessment_id IS NULL)) "
        "OR (NEW.supersedes_assessment_id IS NOT NULL AND EXISTS (SELECT 1 "
        "FROM assessment WHERE supersedes_assessment_id = NEW.supersedes_assessment_id)) "
        "BEGIN SELECT RAISE(ABORT, 'assessment rows are immutable'); END"
    )
    op.execute(
        "CREATE TRIGGER assessment_input_no_replace BEFORE INSERT ON assessment_input "
        "WHEN EXISTS (SELECT 1 FROM assessment_input WHERE id = NEW.id) "
        "OR (NEW.input_type = 'inventory_component_slot' AND EXISTS ("
        "SELECT 1 FROM assessment_input WHERE assessment_id = NEW.assessment_id "
        "AND component_type = NEW.component_type "
        "AND input_type = 'inventory_component_slot')) "
        "BEGIN SELECT RAISE(ABORT, 'assessment input rows are immutable'); END"
    )
    op.execute(
        "CREATE TRIGGER assessment_evidence_no_replace "
        "BEFORE INSERT ON assessment_evidence "
        "WHEN EXISTS (SELECT 1 FROM assessment_evidence WHERE id = NEW.id) "
        "BEGIN SELECT RAISE(ABORT, 'assessment evidence rows are immutable'); END"
    )


def downgrade() -> None:
    connection = op.get_bind()
    counts = {
        table: connection.exec_driver_sql(
            "SELECT COUNT(*) FROM {}".format(table)
        ).scalar_one()
        for table in ("assessment", "assessment_input", "assessment_evidence")
    }
    if any(counts.values()):
        raise RuntimeError(
            "Cannot downgrade 0013_assessment_and_evidence while assessment data exists: "
            "{}".format(counts)
        )

    for trigger in (
        "assessment_evidence_no_replace",
        "assessment_input_no_replace",
        "assessment_no_replace",
        "assessment_evidence_no_delete",
        "assessment_evidence_no_update",
        "assessment_input_no_delete",
        "assessment_input_no_update",
        "assessment_no_delete",
        "assessment_no_update",
        "assessment_input_slot_absent",
        "assessment_supersedes_validate",
    ):
        op.execute("DROP TRIGGER IF EXISTS {}".format(trigger))

    op.drop_table("assessment_evidence")
    op.drop_table("assessment_input")
    op.drop_table("assessment")

    for name, table in (
        (
            "uq_affected_product_claim_id_vulnerability_revision_extraction",
            "affected_product_claim",
        ),
        ("uq_affected_product_extraction_id_revision", "affected_product_extraction"),
        (
            "uq_vulnerability_source_record_id_vulnerability_revision",
            "vulnerability_source_record",
        ),
        ("uq_inventory_component_id_snapshot", "inventory_component"),
    ):
        op.drop_index(name, table_name=table)
