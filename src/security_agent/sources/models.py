"""SQLAlchemy models for the vulnerability source registry."""

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from security_agent.inventory.models import Base, utc_timestamp
from security_agent.outbox.models import utc_timestamp_format_check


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
        CheckConstraint(
            "(active_run_id IS NULL AND lease_expires_at IS NULL) OR "
            "(active_run_id IS NOT NULL AND lease_expires_at IS NOT NULL)",
            name="ck_source_sync_state_active_run_lease_pair",
        ),
        CheckConstraint(
            "needs_review IN (0, 1)", name="ck_source_sync_state_needs_review_boolean"
        ),
        ForeignKeyConstraint(
            ["active_run_id", "source_id"],
            ["source_run.id", "source_run.source_id"],
            ondelete="RESTRICT",
            name="fk_source_sync_state_active_run_source",
        ),
    )

    source_id: Mapped[int] = mapped_column(
        ForeignKey("source.id", ondelete="RESTRICT"), primary_key=True
    )
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="never_run")
    last_attempt_at: Mapped[str | None] = mapped_column(String(32))
    last_success_at: Mapped[str | None] = mapped_column(String(32))
    data_watermark: Mapped[str | None] = mapped_column(String(32), nullable=True)
    active_sync_session: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_initial_completed_at: Mapped[str | None] = mapped_column(
        String(32), nullable=True
    )
    last_incremental_completed_at: Mapped[str | None] = mapped_column(
        String(32), nullable=True
    )
    last_reconciliation_completed_at: Mapped[str | None] = mapped_column(
        String(32), nullable=True
    )
    needs_review: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="0"
    )
    last_reconciliation_upper_bound: Mapped[str | None] = mapped_column(
        String(32), nullable=True
    )
    cursor: Mapped[str | None] = mapped_column(Text)
    active_run_id: Mapped[int | None] = mapped_column(Integer)
    lease_expires_at: Mapped[str | None] = mapped_column(String(32))
    last_error_code: Mapped[str | None] = mapped_column(String(64))
    consecutive_failures: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0
    )
    updated_at: Mapped[str] = mapped_column(
        String(32), nullable=False, default=utc_timestamp
    )


class SystemState(Base):
    __tablename__ = "system_state"
    __table_args__ = (
        CheckConstraint("id = 1", name="ck_system_state_singleton_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    system_started_at: Mapped[str] = mapped_column(String(32), nullable=False)


class SyncPageError(Base):
    __tablename__ = "sync_page_errors"
    __table_args__ = (
        CheckConstraint(
            "length(trim(page_error_key)) > 0",
            name="ck_sync_page_errors_page_error_key_nonempty",
        ),
        CheckConstraint(
            "length(page_error_key) = 64 AND "
            "page_error_key NOT GLOB '*[^0-9a-f]*'",
            name="ck_sync_page_errors_page_error_key_sha256_hex",
        ),
        CheckConstraint(
            "length(trim(session_id)) > 0",
            name="ck_sync_page_errors_session_id_nonempty",
        ),
        CheckConstraint(
            "phase IN ('initial_history', 'initial_catchup', 'incremental', "
            "'reconciliation', 'full_snapshot')",
            name="ck_sync_page_errors_phase",
        ),
        CheckConstraint("window_index >= 0", name="ck_sync_page_errors_window_index"),
        CheckConstraint("failure_count >= 1", name="ck_sync_page_errors_failure_count"),
        ForeignKeyConstraint(
            ["source_id"],
            ["source_sync_state.source_id"],
            ondelete="RESTRICT",
            name="fk_sync_page_errors_source_sync_state",
        ),
        UniqueConstraint("source_id", name="uq_sync_page_errors_source"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_id: Mapped[int] = mapped_column(Integer, nullable=False)
    page_error_key: Mapped[str] = mapped_column(String(64), nullable=False)
    session_id: Mapped[str] = mapped_column(String(128), nullable=False)
    phase: Mapped[str] = mapped_column(String(32), nullable=False)
    window_index: Mapped[int] = mapped_column(Integer, nullable=False)
    failure_count: Mapped[int] = mapped_column(Integer, nullable=False)
    next_retry_at: Mapped[str] = mapped_column(String(32), nullable=False)
    last_error_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[str] = mapped_column(String(32), nullable=False)
    updated_at: Mapped[str] = mapped_column(String(32), nullable=False)


class SyncRecoveryAudit(Base):
    """Append-only audit history of confirmed operator recovery actions.

    One row per ``recovery retry``/``recovery abandon``, committed in the same
    caller-owned SQLite transaction as the recovery state mutation. The row
    records the abandoned/retried session identity without the raw cursor:
    only the SHA-256 cursor fingerprint is stored. Rows are never updated or
    deleted; the downgrade of migration 0018 refuses while rows exist.
    """

    __tablename__ = "sync_recovery_audit"
    __table_args__ = (
        CheckConstraint(
            "action IN ('retry', 'abandon')",
            name="ck_sync_recovery_audit_action",
        ),
        CheckConstraint(
            "length(trim(session_id)) > 0",
            name="ck_sync_recovery_audit_session_id_nonempty",
        ),
        CheckConstraint(
            "phase IN ('initial_history', 'initial_catchup', 'incremental', "
            "'reconciliation', 'full_snapshot')",
            name="ck_sync_recovery_audit_phase",
        ),
        CheckConstraint(
            "window_index >= 0", name="ck_sync_recovery_audit_window_index"
        ),
        CheckConstraint(
            "failure_count >= 1", name="ck_sync_recovery_audit_failure_count"
        ),
        CheckConstraint(
            "length(cursor_fingerprint) = 64 AND "
            "cursor_fingerprint NOT GLOB '*[^0-9a-f]*'",
            name="ck_sync_recovery_audit_cursor_fingerprint_sha256_hex",
        ),
        CheckConstraint(
            "length(trim(operator_reason)) > 0",
            name="ck_sync_recovery_audit_operator_reason_nonempty",
        ),
        CheckConstraint(
            utc_timestamp_format_check("created_at"),
            name="ck_sync_recovery_audit_created_at_utc_format",
        ),
        ForeignKeyConstraint(
            ["source_id"],
            ["source.id"],
            ondelete="RESTRICT",
            name="fk_sync_recovery_audit_source",
        ),
        ForeignKeyConstraint(
            ["run_id", "source_id"],
            ["source_run.id", "source_run.source_id"],
            ondelete="RESTRICT",
            name="fk_sync_recovery_audit_run_source",
        ),
        Index("ix_sync_recovery_audit_source", "source_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_id: Mapped[int] = mapped_column(Integer, nullable=False)
    action: Mapped[str] = mapped_column(String(16), nullable=False)
    session_id: Mapped[str] = mapped_column(String(128), nullable=False)
    phase: Mapped[str] = mapped_column(String(32), nullable=False)
    window_index: Mapped[int] = mapped_column(Integer, nullable=False)
    cursor_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    failure_count: Mapped[int] = mapped_column(Integer, nullable=False)
    run_id: Mapped[int] = mapped_column(Integer, nullable=False)
    operator_reason: Mapped[str] = mapped_column(String(512), nullable=False)
    created_at: Mapped[str] = mapped_column(String(32), nullable=False)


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
        Index("uq_source_run_id_source", "id", "source_id", unique=True),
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
    diagnostic_context: Mapped[str | None] = mapped_column(Text, nullable=True)


class SourceRecord(Base):
    __tablename__ = "source_record"
    __table_args__ = (
        UniqueConstraint(
            "source_id", "external_record_id", name="uq_source_record_source_external_id"
        ),
        UniqueConstraint("id", "source_id", name="uq_source_record_id_source"),
        CheckConstraint(
            "length(trim(external_record_id)) > 0",
            name="ck_source_record_external_id_nonempty",
        ),
        ForeignKeyConstraint(["source_id"], ["source.id"], ondelete="RESTRICT"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_id: Mapped[int] = mapped_column(Integer, nullable=False)
    external_record_id: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[str] = mapped_column(
        String(32), nullable=False, default=utc_timestamp
    )


class SourceRecordRevision(Base):
    __tablename__ = "source_record_revision"
    __table_args__ = (
        UniqueConstraint(
            "source_record_id", "revision_number", name="uq_source_record_revision_number"
        ),
        CheckConstraint("revision_number > 0", name="ck_source_record_revision_positive"),
        CheckConstraint(
            "length(content_hash) = 64 AND content_hash NOT GLOB '*[^0-9a-f]*'",
            name="ck_source_record_revision_sha256_hex",
        ),
        CheckConstraint(
            "length(trim(hash_scheme)) > 0", name="ck_source_record_revision_hash_scheme"
        ),
        CheckConstraint(
            "length(CAST(payload_json AS BLOB)) <= 2097152",
            name="ck_source_record_revision_payload_size",
        ),
        CheckConstraint(
            "length(trim(payload_json)) > 0", name="ck_source_record_revision_payload_nonempty"
        ),
        ForeignKeyConstraint(
            ["source_record_id", "source_id"],
            ["source_record.id", "source_record.source_id"],
            ondelete="RESTRICT",
            name="fk_source_record_revision_record_source",
        ),
        ForeignKeyConstraint(
            ["source_run_id", "source_id"],
            ["source_run.id", "source_run.source_id"],
            ondelete="RESTRICT",
            name="fk_source_record_revision_run_source",
        ),
        Index(
            "ix_source_record_revision_run_source", "source_run_id", "source_id"
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_record_id: Mapped[int] = mapped_column(Integer, nullable=False)
    source_run_id: Mapped[int] = mapped_column(Integer, nullable=False)
    source_id: Mapped[int] = mapped_column(Integer, nullable=False)
    revision_number: Mapped[int] = mapped_column(Integer, nullable=False)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    hash_scheme: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        default="json-canonical-v1",
        server_default="json-canonical-v1",
    )
    payload_json: Mapped[str] = mapped_column(Text, nullable=False)
    source_published_at: Mapped[str | None] = mapped_column(String(64))
    source_updated_at: Mapped[str | None] = mapped_column(String(64))
    source_url: Mapped[str | None] = mapped_column(Text)
    observed_at: Mapped[str] = mapped_column(
        String(32), nullable=False, default=utc_timestamp
    )
