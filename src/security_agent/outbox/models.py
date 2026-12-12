"""SQLAlchemy model for the transactional Outbox."""

from sqlalchemy import CheckConstraint, Index, Integer, JSON, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from security_agent.inventory.models import Base, utc_timestamp


OUTBOX_STATUSES = ("pending", "sending", "delivered", "failed_permanent", "uncertain")


def utc_timestamp_format_check(column: str) -> str:
    """Return the canonical UTC timestamp shape check for one column."""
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


class OutboxMessage(Base):
    __tablename__ = "outbox_message"
    __table_args__ = (
        CheckConstraint(
            "status IN ('pending', 'sending', 'delivered', "
            "'failed_permanent', 'uncertain')",
            name="ck_outbox_message_status",
        ),
        CheckConstraint("attempts >= 0", name="ck_outbox_message_attempts_non_negative"),
        CheckConstraint(
            "length(trim(event_key)) > 0", name="ck_outbox_message_event_key_nonempty"
        ),
        CheckConstraint(
            "length(trim(event_type)) > 0", name="ck_outbox_message_event_type_nonempty"
        ),
        CheckConstraint(
            "length(trim(channel)) > 0", name="ck_outbox_message_channel_nonempty"
        ),
        CheckConstraint(
            utc_timestamp_format_check("created_at"),
            name="ck_outbox_message_created_at_utc_format",
        ),
        CheckConstraint(
            utc_timestamp_format_check("next_attempt_at"),
            name="ck_outbox_message_next_attempt_at_utc_format",
        ),
        CheckConstraint(
            "claimed_at IS NULL OR ({0})".format(
                utc_timestamp_format_check("claimed_at")
            ),
            name="ck_outbox_message_claimed_at_utc_format",
        ),
        CheckConstraint(
            "delivered_at IS NULL OR ({0})".format(
                utc_timestamp_format_check("delivered_at")
            ),
            name="ck_outbox_message_delivered_at_utc_format",
        ),
        UniqueConstraint(
            "event_key", "channel", name="uq_outbox_message_event_key_channel"
        ),
        Index(
            "ix_outbox_message_due",
            "status",
            "next_attempt_at",
            "id",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    event_key: Mapped[str] = mapped_column(String(256), nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    channel: Mapped[str] = mapped_column(String(32), nullable=False)
    priority: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    payload_json: Mapped[dict | list] = mapped_column(JSON, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="pending")
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    next_attempt_at: Mapped[str] = mapped_column(String(32), nullable=False)
    claimed_at: Mapped[str | None] = mapped_column(String(32))
    last_error_code: Mapped[str | None] = mapped_column(String(128))
    delivered_at: Mapped[str | None] = mapped_column(String(32))
    external_id: Mapped[str | None] = mapped_column(String(256))
    created_at: Mapped[str] = mapped_column(
        String(32), nullable=False, default=utc_timestamp
    )
