"""Add the transactional Outbox message table."""

from alembic import op
import sqlalchemy as sa


revision = "0014_outbox"
down_revision = "0013_assessment_and_evidence"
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
        "outbox_message",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("event_key", sa.String(length=256), nullable=False),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("channel", sa.String(length=32), nullable=False),
        sa.Column("priority", sa.Integer(), nullable=False),
        sa.Column("payload_json", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("next_attempt_at", sa.String(length=32), nullable=False),
        sa.Column("claimed_at", sa.String(length=32)),
        sa.Column("last_error_code", sa.String(length=128)),
        sa.Column("delivered_at", sa.String(length=32)),
        sa.Column("external_id", sa.String(length=256)),
        sa.Column("created_at", sa.String(length=32), nullable=False),
        sa.CheckConstraint(
            "status IN ('pending', 'sending', 'delivered', "
            "'failed_permanent', 'uncertain')",
            name="ck_outbox_message_status",
        ),
        sa.CheckConstraint(
            "attempts >= 0", name="ck_outbox_message_attempts_non_negative"
        ),
        sa.CheckConstraint(
            "length(trim(event_key)) > 0", name="ck_outbox_message_event_key_nonempty"
        ),
        sa.CheckConstraint(
            "length(trim(event_type)) > 0",
            name="ck_outbox_message_event_type_nonempty",
        ),
        sa.CheckConstraint(
            "length(trim(channel)) > 0", name="ck_outbox_message_channel_nonempty"
        ),
        sa.CheckConstraint(
            _utc_timestamp_check("created_at"),
            name="ck_outbox_message_created_at_utc_format",
        ),
        sa.CheckConstraint(
            _utc_timestamp_check("next_attempt_at"),
            name="ck_outbox_message_next_attempt_at_utc_format",
        ),
        sa.CheckConstraint(
            "claimed_at IS NULL OR ({0})".format(_utc_timestamp_check("claimed_at")),
            name="ck_outbox_message_claimed_at_utc_format",
        ),
        sa.CheckConstraint(
            "delivered_at IS NULL OR ({0})".format(
                _utc_timestamp_check("delivered_at")
            ),
            name="ck_outbox_message_delivered_at_utc_format",
        ),
        sa.UniqueConstraint(
            "event_key", "channel", name="uq_outbox_message_event_key_channel"
        ),
    )
    # Due lookup claims pending messages in next-attempt order.
    op.create_index(
        "ix_outbox_message_due",
        "outbox_message",
        ["status", "next_attempt_at", "id"],
    )


def downgrade() -> None:
    connection = op.get_bind()
    count = connection.exec_driver_sql(
        "SELECT COUNT(*) FROM outbox_message"
    ).scalar_one()
    if count:
        raise RuntimeError(
            "Cannot downgrade 0014_outbox while outbox messages exist: "
            "{} rows".format(count)
        )

    op.drop_index("ix_outbox_message_due", table_name="outbox_message")
    op.drop_table("outbox_message")
