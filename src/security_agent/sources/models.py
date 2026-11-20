"""SQLAlchemy models for the vulnerability source registry."""

from sqlalchemy import Boolean, CheckConstraint, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from security_agent.inventory.models import Base, utc_timestamp


class Source(Base):
    __tablename__ = "source"
    __table_args__ = (
        CheckConstraint(
            "source_type IN ('vulnerability_database', 'exploitation_catalog', "
            "'vendor_advisory')",
            name="ck_source_source_type",
        ),
        CheckConstraint("length(trim(code)) > 0", name="ck_source_code_nonempty"),
        CheckConstraint("length(trim(name)) > 0", name="ck_source_name_nonempty"),
        CheckConstraint("length(trim(provider)) > 0", name="ck_source_provider_nonempty"),
        CheckConstraint("enabled IN (0, 1)", name="ck_source_enabled_boolean"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    code: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    name: Mapped[str] = mapped_column(String(256), nullable=False)
    source_type: Mapped[str] = mapped_column(String(32), nullable=False)
    provider: Mapped[str] = mapped_column(String(128), nullable=False)
    reference_url: Mapped[str | None] = mapped_column(Text)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[str] = mapped_column(
        String(32), nullable=False, default=utc_timestamp
    )
    updated_at: Mapped[str] = mapped_column(
        String(32), nullable=False, default=utc_timestamp
    )


class SourceSyncState(Base):
    __tablename__ = "source_sync_state"
    __table_args__ = (
        CheckConstraint(
            "status IN ('never_run', 'running', 'succeeded', 'failed')",
            name="ck_source_sync_state_status",
        ),
        CheckConstraint(
            "consecutive_failures >= 0", name="ck_source_sync_state_failures_nonnegative"
        ),
    )

    source_id: Mapped[int] = mapped_column(
        ForeignKey("source.id", ondelete="RESTRICT"), primary_key=True
    )
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="never_run")
    last_attempt_at: Mapped[str | None] = mapped_column(String(32))
    last_success_at: Mapped[str | None] = mapped_column(String(32))
    cursor: Mapped[str | None] = mapped_column(Text)
    last_error_code: Mapped[str | None] = mapped_column(String(64))
    consecutive_failures: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0
    )
    updated_at: Mapped[str] = mapped_column(
        String(32), nullable=False, default=utc_timestamp
    )


class SourceRun(Base):
    __tablename__ = "source_run"
    __table_args__ = (
        CheckConstraint(
            "status IN ('running', 'succeeded', 'failed')", name="ck_source_run_status"
        ),
        CheckConstraint(
            "(status = 'running' AND finished_at IS NULL) OR "
            "(status IN ('succeeded', 'failed') AND finished_at IS NOT NULL)",
            name="ck_source_run_finished_at_by_status",
        ),
        CheckConstraint(
            "records_received >= 0 AND records_processed >= 0 AND "
            "records_created >= 0 AND records_updated >= 0",
            name="ck_source_run_counts_nonnegative",
        ),
        Index("ix_source_run_source_started", "source_id", "started_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_id: Mapped[int] = mapped_column(
        ForeignKey("source.id", ondelete="RESTRICT"), nullable=False
    )
    started_at: Mapped[str] = mapped_column(String(32), nullable=False)
    finished_at: Mapped[str | None] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    records_received: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    records_processed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    records_created: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    records_updated: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    error_code: Mapped[str | None] = mapped_column(String(64))
