from pathlib import Path

from alembic import command
from alembic.config import Config
import pytest
from sqlalchemy import insert, inspect, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from security_agent.db import create_sqlite_engine
from security_agent.sources.models import Source, SourceRun, SourceRecordRevision
from security_agent.sources.record_store import save_record_revision
from security_agent.vulnerability.models import (
    AffectedProductClaim,
    AffectedProductExtraction,
    Vulnerability,
)


def _config_for(database_path):
    project_root = Path(__file__).parents[2]
    package_directory = project_root / "src" / "security_agent"
    config = Config(str(project_root / "alembic.ini"))
    config.set_main_option("script_location", str(package_directory / "migrations"))
    config.attributes["database_path"] = str(database_path.resolve())
    return config


def _upgrade(database_path, revision):
    command.upgrade(_config_for(database_path), revision)


def _downgrade(database_path, revision):
    command.downgrade(_config_for(database_path), revision)


def _save_revision(engine, external_record_id):
    with engine.begin() as connection:
        source_id = connection.execute(
            select(Source.id).where(Source.code == "nvd")
        ).scalar_one()
        run_id = connection.execute(
            insert(SourceRun.__table__)
            .values(
                source_id=source_id,
                started_at="2026-01-01T00:00:00Z",
                status="running",
            )
            .returning(SourceRun.id)
        ).scalar_one()
        return save_record_revision(
            connection,
            source_id=source_id,
            source_run_id=run_id,
            external_record_id=external_record_id,
            payload_json='{"id":"CVE-2026-12345"}',
            observed_at="2026-01-02T00:00:00Z",
        )


def test_migration_round_trip_preserves_existing_data_and_adds_constraints(
    tmp_path,
):
    database_path = tmp_path / "affected-products.sqlite3"
    _upgrade(database_path, "0011_vulnerability_source_record")
    engine = create_sqlite_engine(database_path)
    try:
        revision = _save_revision(engine, "CVE-2026-12345")
        with Session(engine) as session:
            vulnerability = Vulnerability()
            session.add(vulnerability)
            session.commit()
            vulnerability_id = vulnerability.id
        with engine.connect() as connection:
            revision_payload = connection.execute(
                select(SourceRecordRevision.payload_json).where(
                    SourceRecordRevision.id == revision.revision_id
                )
            ).scalar_one()
    finally:
        engine.dispose()

    _upgrade(database_path, "head")
    engine = create_sqlite_engine(database_path)
    try:
        inspector = inspect(engine)
        assert {
            "affected_product_claim",
            "affected_product_extraction",
        }.issubset(set(inspector.get_table_names()))
        assert {
            "ix_affected_product_claim_vulnerability_id",
            "ix_affected_product_claim_source_record_id",
            "ix_affected_product_claim_source_record_revision_id",
            "ix_affected_product_claim_extraction_id",
            "ix_affected_product_claim_cpe_2_3",
        }.issubset(
            {index["name"] for index in inspector.get_indexes("affected_product_claim")}
        )
        assert {
            "uq_affected_product_extraction_revision_extractor",
            "uq_affected_product_extraction_id_revision_record",
        }.issubset(
            {
                constraint["name"]
                for constraint in inspector.get_unique_constraints(
                    "affected_product_extraction"
                )
            }
        )
        assert len(inspector.get_foreign_keys("affected_product_claim")) == 3
        assert len(inspector.get_foreign_keys("affected_product_extraction")) == 1

        with Session(engine) as session:
            extraction = AffectedProductExtraction(
                source_record_id=revision.source_record_id,
                source_record_revision_id=revision.revision_id,
                extractor_code="nvd-cpe",
                extractor_version="1",
                status="completed",
                claims_count=2,
                completed_at="2026-01-03T00:00:00Z",
            )
            session.add(extraction)
            session.flush()
            second_vulnerability = Vulnerability()
            session.add(second_vulnerability)
            session.flush()
            session.add(
                AffectedProductClaim(
                    vulnerability_id=vulnerability_id,
                    source_record_id=revision.source_record_id,
                    source_record_revision_id=revision.revision_id,
                    extraction_id=extraction.id,
                    vendor="example-vendor",
                    product="example-product",
                    vulnerable=True,
                    cpe_2_3="cpe:2.3:a:example-vendor:example-product:*:*:*:*:*:*:*:*",
                    ecosystem="npm",
                    version_scheme="cpe",
                    lower_version="1.0",
                    lower_inclusive=True,
                    parser_status="parsed",
                    source_locator="/configurations/0/nodes/0/cpeMatch/0",
                    configuration_context={"operator": "OR", "negate": False},
                )
            )
            session.add(
                AffectedProductClaim(
                    vulnerability_id=second_vulnerability.id,
                    source_record_id=revision.source_record_id,
                    source_record_revision_id=revision.revision_id,
                    extraction_id=extraction.id,
                    parser_status="incomplete",
                    source_locator="/configurations/0/nodes/0/cpeMatch/0",
                )
            )
            extraction_id = extraction.id
            second_vulnerability_id = second_vulnerability.id
            session.commit()
            stored_claim = session.scalar(
                select(AffectedProductClaim).where(
                    AffectedProductClaim.vulnerability_id == vulnerability_id
                )
            )
            assert stored_claim.vulnerable is True
            assert stored_claim.ecosystem == "npm"

        with Session(engine) as session:
            claims = session.scalars(
                select(AffectedProductClaim).where(
                    AffectedProductClaim.extraction_id == extraction_id,
                    AffectedProductClaim.source_locator
                    == "/configurations/0/nodes/0/cpeMatch/0",
                )
            ).all()
            assert {claim.vulnerability_id for claim in claims} == {
                vulnerability_id,
                second_vulnerability_id,
            }

        with Session(engine) as session:
            session.add(
                AffectedProductClaim(
                    vulnerability_id=vulnerability_id,
                    source_record_id=revision.source_record_id,
                    source_record_revision_id=revision.revision_id,
                    extraction_id=extraction_id,
                    parser_status="parsed",
                    source_locator="/configurations/0/nodes/0/cpeMatch/0",
                )
            )
            with pytest.raises(IntegrityError):
                session.commit()

        with engine.connect() as connection:
            assert connection.exec_driver_sql("PRAGMA foreign_keys").scalar_one() == 1
            assert connection.execute(
                select(SourceRecordRevision.payload_json).where(
                    SourceRecordRevision.id == revision.revision_id
                )
            ).scalar_one() == revision_payload
            assert connection.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one() == "0019_assessment_state_receipts"
            triggers = set(
                connection.execute(
                    text("SELECT name FROM sqlite_master WHERE type = 'trigger'")
                ).scalars()
            )
            assert {
                "affected_product_extraction_no_update",
                "affected_product_extraction_no_delete",
                "affected_product_extraction_no_replace",
                "affected_product_claim_no_update",
                "affected_product_claim_no_delete",
                "affected_product_claim_no_replace",
            }.issubset(triggers)
    finally:
        engine.dispose()

    _downgrade(database_path, "0011_vulnerability_source_record")
    engine = create_sqlite_engine(database_path)
    try:
        inspector = inspect(engine)
        assert "affected_product_claim" not in inspector.get_table_names()
        assert "affected_product_extraction" not in inspector.get_table_names()
        with engine.connect() as connection:
            assert connection.execute(
                select(SourceRecordRevision.payload_json).where(
                    SourceRecordRevision.id == revision.revision_id
                )
            ).scalar_one() == revision_payload
            assert connection.execute(
                select(Vulnerability.id).where(Vulnerability.id == vulnerability_id)
            ).scalar_one() == vulnerability_id
            assert connection.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one() == "0011_vulnerability_source_record"
    finally:
        engine.dispose()

    _upgrade(database_path, "head")
    engine = create_sqlite_engine(database_path)
    try:
        assert {
            "affected_product_claim",
            "affected_product_extraction",
        }.issubset(set(inspect(engine).get_table_names()))
    finally:
        engine.dispose()
