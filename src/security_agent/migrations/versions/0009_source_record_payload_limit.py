"""Increase the maximum stored source-record payload to 2 MiB."""

from alembic import op
import sqlalchemy as sa


revision = "0009_source_record_payload_limit"
down_revision = "0008_source_run_diagnostic_context"
branch_labels = None
depends_on = None

_PAYLOAD_SIZE_CONSTRAINT = "ck_source_record_revision_payload_size"
_ONE_MIB_BYTES = 1_048_576
_TWO_MIB_BYTES = 2_097_152


def _restore_immutable_triggers() -> None:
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


def upgrade() -> None:
    with op.batch_alter_table("source_record_revision", recreate="always") as batch_op:
        batch_op.drop_constraint(_PAYLOAD_SIZE_CONSTRAINT, type_="check")
        batch_op.create_check_constraint(
            _PAYLOAD_SIZE_CONSTRAINT,
            "length(CAST(payload_json AS BLOB)) <= {}".format(_TWO_MIB_BYTES),
        )

    _restore_immutable_triggers()


def downgrade() -> None:
    connection = op.get_bind()
    oversized_count = connection.execute(
        sa.text(
            "SELECT COUNT(*) FROM source_record_revision "
            "WHERE length(CAST(payload_json AS BLOB)) > :limit"
        ),
        {"limit": _ONE_MIB_BYTES},
    ).scalar_one()
    if oversized_count:
        raise RuntimeError(
            "Cannot downgrade 0009: {} source record revision(s) exceed the "
            "1 MiB payload limit. Export or remove those records using an "
            "explicit data migration before retrying the downgrade.".format(
                oversized_count
            )
        )

    with op.batch_alter_table("source_record_revision", recreate="always") as batch_op:
        batch_op.drop_constraint(_PAYLOAD_SIZE_CONSTRAINT, type_="check")
        batch_op.create_check_constraint(
            _PAYLOAD_SIZE_CONSTRAINT,
            "length(CAST(payload_json AS BLOB)) <= {}".format(_ONE_MIB_BYTES),
        )

    _restore_immutable_triggers()
