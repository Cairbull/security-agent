"""Add Assessment state versions and per-Assessment state receipts.

Stage 1 of the Assessment prefiltering architecture: a dedicated
``assessment_state_version`` table records one monotonically increasing
version token per logical state owner (``inventory_asset``,
``inventory_snapshot``, ``vulnerability``, ``source``, ``source_record``),
maintained by AFTER triggers on every owner and child table. Owner inserts
create version 1, updates increment, deletes remove the token so a reused
row id can never inherit history, and child events bump their parent owner
(child rows without their own version row; a claim/extraction/revision bump
its ``source_record``, an identifier/correlation bumps its
``vulnerability``, a snapshot bumps its ``inventory_asset``).

``assessment_state_receipt`` stores one immutable receipt per persisted
Assessment: the assessment scope, the schema version, the runtime semantics
/build identity digest, the canonical state manifest of every owner the
assessment depended on (all correlated source records and their sources, not
only the selected draft inputs) and the manifest digest. Receipts are written
inside the caller-owned persistence transaction.

Missing parent or version rows abort the statement (``RAISE(ABORT, ...)``),
so state tracking fails closed instead of silently losing invalidation
signal. Downgrade refuses while receipts exist, because the receipts document
which assessment saw which state and must be exported deliberately.
"""

from datetime import datetime, timezone

from alembic import op
import sqlalchemy as sa


revision = "0019_assessment_state_receipts"
down_revision = "0018_sync_recovery_audit"
branch_labels = None
depends_on = None


_OWNER_TYPES = (
    "inventory_asset",
    "inventory_snapshot",
    "vulnerability",
    "source",
    "source_record",
)

# SQLite's clock exposes milliseconds; trigger-written updated_at values use
# this 24-character shape (Python-written receipt created_at keeps 27).
_NOW_SQL = "strftime('%Y-%m-%dT%H:%M:%fZ', 'now')"

_STATE_TRIGGER_NAMES = (
    "astate_inventory_asset_insert",
    "astate_inventory_asset_update",
    "astate_inventory_asset_delete",
    "astate_inventory_snapshot_insert",
    "astate_inventory_component_insert",
    "astate_inventory_snapshot_seal_insert",
    "astate_source_insert",
    "astate_source_update",
    "astate_source_delete",
    "astate_source_record_insert",
    "astate_source_record_update",
    "astate_source_record_delete",
    "astate_source_record_revision_insert",
    "astate_affected_product_extraction_insert",
    "astate_affected_product_claim_insert",
    "astate_vulnerability_insert",
    "astate_vulnerability_update",
    "astate_vulnerability_delete",
    "astate_vulnerability_identifier_insert",
    "astate_vulnerability_identifier_update",
    "astate_vulnerability_identifier_delete",
    "astate_vulnerability_source_record_insert",
    "astate_vulnerability_source_record_update",
    "astate_vulnerability_source_record_delete",
    "assessment_state_receipt_scope_consistent",
    "assessment_state_receipt_no_update",
    "assessment_state_receipt_no_delete",
)


def _utc_timestamp_ms_check(column):
    return (
        "length({0}) = 24 "
        "AND substr({0}, 5, 1) = '-' "
        "AND substr({0}, 8, 1) = '-' "
        "AND substr({0}, 11, 1) = 'T' "
        "AND substr({0}, 14, 1) = ':' "
        "AND substr({0}, 17, 1) = ':' "
        "AND substr({0}, 20, 1) = '.' "
        "AND substr({0}, 24, 1) = 'Z' "
        "AND substr({0}, 1, 4) NOT GLOB '*[^0-9]*' "
        "AND substr({0}, 6, 2) NOT GLOB '*[^0-9]*' "
        "AND substr({0}, 9, 2) NOT GLOB '*[^0-9]*' "
        "AND substr({0}, 12, 2) NOT GLOB '*[^0-9]*' "
        "AND substr({0}, 15, 2) NOT GLOB '*[^0-9]*' "
        "AND substr({0}, 18, 2) NOT GLOB '*[^0-9]*' "
        "AND substr({0}, 21, 3) NOT GLOB '*[^0-9]*' "
        "AND substr({0}, 6, 2) BETWEEN '01' AND '12' "
        "AND substr({0}, 9, 2) BETWEEN '01' AND '31' "
        "AND substr({0}, 12, 2) BETWEEN '00' AND '23' "
        "AND substr({0}, 15, 2) BETWEEN '00' AND '59' "
        "AND substr({0}, 18, 2) BETWEEN '00' AND '59'"
    ).format(column)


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


def _sha256_hex_check(column):
    return "length({0}) = 64 AND {0} NOT GLOB '*[^0-9a-f]*'".format(column)


def _bump_statement(owner_type, key_expression):
    """Increment one owner's version and fail closed when the row is missing."""
    return (
        "UPDATE assessment_state_version "
        "SET version = version + 1, updated_at = {0} "
        "WHERE owner_type = '{1}' AND owner_id = {2}; "
        "SELECT RAISE(ABORT, 'missing assessment state version for {1}') "
        "WHERE NOT EXISTS (SELECT 1 FROM assessment_state_version "
        "WHERE owner_type = '{1}' AND owner_id = {2})"
    ).format(_NOW_SQL, owner_type, key_expression)


def _create_version_table():
    owner_type_list = ", ".join("'{}'".format(item) for item in _OWNER_TYPES)
    op.create_table(
        "assessment_state_version",
        sa.Column("owner_type", sa.String(length=32), nullable=False),
        sa.Column("owner_id", sa.Integer(), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("updated_at", sa.String(length=32), nullable=False),
        sa.CheckConstraint(
            "owner_type IN ({})".format(owner_type_list),
            name="ck_assessment_state_version_owner_type",
        ),
        sa.CheckConstraint("version > 0", name="ck_assessment_state_version_positive"),
        sa.CheckConstraint(
            _utc_timestamp_ms_check("updated_at"),
            name="ck_assessment_state_version_updated_at_utc_format",
        ),
        sa.PrimaryKeyConstraint("owner_type", "owner_id"),
    )


def _create_receipt_table():
    op.create_table(
        "assessment_state_receipt",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("assessment_id", sa.Integer(), nullable=False),
        sa.Column("vulnerability_id", sa.Integer(), nullable=False),
        sa.Column("inventory_snapshot_id", sa.Integer(), nullable=False),
        sa.Column("schema_version", sa.String(length=64), nullable=False),
        sa.Column("semantics_digest", sa.String(length=64), nullable=False),
        sa.Column("manifest_json", sa.Text(), nullable=False),
        sa.Column("manifest_digest", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.String(length=32), nullable=False),
        sa.CheckConstraint(
            "length(trim(schema_version)) > 0",
            name="ck_assessment_state_receipt_schema_version",
        ),
        sa.CheckConstraint(
            _sha256_hex_check("semantics_digest"),
            name="ck_assessment_state_receipt_semantics_digest_sha256",
        ),
        sa.CheckConstraint(
            "length(trim(manifest_json)) > 0",
            name="ck_assessment_state_receipt_manifest_nonempty",
        ),
        sa.CheckConstraint(
            _sha256_hex_check("manifest_digest"),
            name="ck_assessment_state_receipt_manifest_digest_sha256",
        ),
        sa.CheckConstraint(
            _utc_timestamp_check("created_at"),
            name="ck_assessment_state_receipt_created_at_utc_format",
        ),
        sa.ForeignKeyConstraint(
            ["assessment_id"], ["assessment.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["vulnerability_id"], ["vulnerability.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["inventory_snapshot_id"],
            ["inventory_snapshot.id"],
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("assessment_id", name="uq_assessment_state_receipt_assessment"),
    )
    op.create_index(
        "ix_assessment_state_receipt_scope",
        "assessment_state_receipt",
        ["vulnerability_id", "inventory_snapshot_id"],
    )


def _backfill_versions():
    """Give every owner that exists at 0018 its initial version token."""
    moment = datetime.now(timezone.utc)
    # Match the trigger-written millisecond shape of the version column.
    now = "{}.{:03d}Z".format(
        moment.strftime("%Y-%m-%dT%H:%M:%S"), moment.microsecond // 1000
    )
    connection = op.get_bind()
    for owner_type in _OWNER_TYPES:
        connection.execute(
            sa.text(
                "INSERT INTO assessment_state_version "
                "(owner_type, owner_id, version, updated_at) "
                "SELECT :owner_type, id, 1, :now FROM {0}".format(owner_type)
            ),
            {"owner_type": owner_type, "now": now},
        )


def _create_owner_triggers():
    for owner_type in ("inventory_asset", "source", "vulnerability"):
        # A plain INSERT fails closed on an unexpected existing version row.
        op.execute(
            "CREATE TRIGGER astate_{0}_insert AFTER INSERT ON {0} BEGIN "
            "INSERT INTO assessment_state_version "
            "(owner_type, owner_id, version, updated_at) "
            "VALUES ('{0}', NEW.id, 1, {1}); END".format(owner_type, _NOW_SQL)
        )
        op.execute(
            "CREATE TRIGGER astate_{0}_update AFTER UPDATE ON {0} BEGIN "
            "{1}; END".format(owner_type, _bump_statement(owner_type, "NEW.id"))
        )
        op.execute(
            "CREATE TRIGGER astate_{0}_delete AFTER DELETE ON {0} BEGIN "
            "DELETE FROM assessment_state_version "
            "WHERE owner_type = '{0}' AND owner_id = OLD.id; END".format(owner_type)
        )


def _create_child_triggers():
    # inventory_snapshot is both an owner (for components/seals) and a child
    # of inventory_asset. Its UPDATE/DELETE events are unreachable behind the
    # existing inventory_snapshot_no_update/no_delete guards.
    op.execute(
        "CREATE TRIGGER astate_inventory_snapshot_insert "
        "AFTER INSERT ON inventory_snapshot BEGIN "
        "INSERT INTO assessment_state_version "
        "(owner_type, owner_id, version, updated_at) "
        "VALUES ('inventory_snapshot', NEW.id, 1, {0}); "
        "{1}; END".format(_NOW_SQL, _bump_statement("inventory_asset", "NEW.asset_id"))
    )
    op.execute(
        "CREATE TRIGGER astate_inventory_component_insert "
        "AFTER INSERT ON inventory_component BEGIN "
        "{0}; END".format(_bump_statement("inventory_snapshot", "NEW.snapshot_id"))
    )
    op.execute(
        "CREATE TRIGGER astate_inventory_snapshot_seal_insert "
        "AFTER INSERT ON inventory_snapshot_seal BEGIN "
        "{0}; END".format(_bump_statement("inventory_snapshot", "NEW.snapshot_id"))
    )
    # source_record is both an owner (for revisions/extractions/claims) and a
    # child of source. Its identity columns are immutable
    # (source_record_identity_immutable), so ownership cannot change.
    op.execute(
        "CREATE TRIGGER astate_source_record_insert "
        "AFTER INSERT ON source_record BEGIN "
        "INSERT INTO assessment_state_version "
        "(owner_type, owner_id, version, updated_at) "
        "VALUES ('source_record', NEW.id, 1, {0}); "
        "{1}; END".format(_NOW_SQL, _bump_statement("source", "NEW.source_id"))
    )
    op.execute(
        "CREATE TRIGGER astate_source_record_update "
        "AFTER UPDATE ON source_record BEGIN "
        "{0}; {1}; END".format(
            _bump_statement("source_record", "NEW.id"),
            _bump_statement("source", "NEW.source_id"),
        )
    )
    op.execute(
        "CREATE TRIGGER astate_source_record_delete "
        "AFTER DELETE ON source_record BEGIN "
        "DELETE FROM assessment_state_version "
        "WHERE owner_type = 'source_record' AND owner_id = OLD.id; "
        "{0}; END".format(_bump_statement("source", "OLD.source_id"))
    )
    for table in (
        "source_record_revision",
        "affected_product_extraction",
        "affected_product_claim",
    ):
        # These tables are insert-only behind their no_update/no_delete guards.
        op.execute(
            "CREATE TRIGGER astate_{0}_insert AFTER INSERT ON {0} BEGIN "
            "{1}; END".format(
                table, _bump_statement("source_record", "NEW.source_record_id")
            )
        )
    for table in ("vulnerability_identifier", "vulnerability_source_record"):
        op.execute(
            "CREATE TRIGGER astate_{0}_insert AFTER INSERT ON {0} BEGIN "
            "{1}; END".format(
                table, _bump_statement("vulnerability", "NEW.vulnerability_id")
            )
        )
        op.execute(
            "CREATE TRIGGER astate_{0}_update AFTER UPDATE ON {0} BEGIN "
            "{1}; "
            "UPDATE assessment_state_version "
            "SET version = version + 1, updated_at = {2} "
            "WHERE owner_type = 'vulnerability' AND owner_id = OLD.vulnerability_id "
            "AND OLD.vulnerability_id <> NEW.vulnerability_id; "
            "SELECT RAISE(ABORT, 'missing assessment state version for vulnerability') "
            "WHERE OLD.vulnerability_id <> NEW.vulnerability_id "
            "AND NOT EXISTS (SELECT 1 FROM assessment_state_version "
            "WHERE owner_type = 'vulnerability' AND owner_id = OLD.vulnerability_id); "
            "END".format(
                table,
                _bump_statement("vulnerability", "NEW.vulnerability_id"),
                _NOW_SQL,
            )
        )
        op.execute(
            "CREATE TRIGGER astate_{0}_delete AFTER DELETE ON {0} BEGIN "
            "{1}; END".format(
                table, _bump_statement("vulnerability", "OLD.vulnerability_id")
            )
        )


def _create_receipt_triggers():
    op.execute(
        "CREATE TRIGGER assessment_state_receipt_scope_consistent "
        "BEFORE INSERT ON assessment_state_receipt "
        "WHEN NOT EXISTS (SELECT 1 FROM assessment "
        "WHERE id = NEW.assessment_id "
        "AND vulnerability_id = NEW.vulnerability_id "
        "AND inventory_snapshot_id = NEW.inventory_snapshot_id) BEGIN "
        "SELECT RAISE(ABORT, "
        "'assessment state receipt scope does not match its assessment'); END"
    )
    op.execute(
        "CREATE TRIGGER assessment_state_receipt_no_update "
        "BEFORE UPDATE ON assessment_state_receipt BEGIN "
        "SELECT RAISE(ABORT, 'assessment state receipts are immutable'); END"
    )
    op.execute(
        "CREATE TRIGGER assessment_state_receipt_no_delete "
        "BEFORE DELETE ON assessment_state_receipt BEGIN "
        "SELECT RAISE(ABORT, 'assessment state receipts are immutable'); END"
    )


def upgrade() -> None:
    _create_version_table()
    _create_receipt_table()
    _backfill_versions()
    _create_owner_triggers()
    _create_child_triggers()
    _create_receipt_triggers()


def downgrade() -> None:
    connection = op.get_bind()
    count = connection.execute(
        sa.text("SELECT COUNT(*) FROM assessment_state_receipt")
    ).scalar_one()
    if count:
        raise RuntimeError(
            "Cannot downgrade 0019_assessment_state_receipts while assessment "
            "state receipts exist: {} rows; export them first.".format(count)
        )

    for name in reversed(_STATE_TRIGGER_NAMES):
        op.execute("DROP TRIGGER IF EXISTS {}".format(name))
    op.drop_index(
        "ix_assessment_state_receipt_scope", table_name="assessment_state_receipt"
    )
    op.drop_table("assessment_state_receipt")
    op.drop_table("assessment_state_version")