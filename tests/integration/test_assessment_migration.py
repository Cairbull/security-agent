from pathlib import Path

from alembic import command
from alembic.config import Config
import pytest
from sqlalchemy import inspect, text
from sqlalchemy.exc import IntegrityError

from security_agent.db import create_sqlite_engine


PROJECT_ROOT = Path(__file__).parents[2]
PREVIOUS_REVISION = "0012_affected_product_claims"
NEW_REVISION = "0019_assessment_state_receipts"
NOW = "2026-01-02T03:04:05.123456Z"


def _config(database_path):
    config = Config(str(PROJECT_ROOT / "alembic.ini"))
    config.set_main_option(
        "script_location", str(PROJECT_ROOT / "src" / "security_agent" / "migrations")
    )
    config.attributes["database_path"] = str(database_path.resolve())
    return config


def _upgrade(database_path, revision="head"):
    command.upgrade(_config(database_path), revision)


def _downgrade(database_path, revision=PREVIOUS_REVISION):
    command.downgrade(_config(database_path), revision)


def _seed(engine, *, with_component=False):
    with engine.begin() as connection:
        snapshot_id = connection.execute(
            text(
                "INSERT INTO inventory_snapshot (asset_id, revision, created_at) "
                "SELECT id, 100, :now FROM inventory_asset WHERE asset_key = 'default' "
                "RETURNING id"
            ),
            {"now": NOW},
        ).scalar_one()
        component_id = None
        if with_component:
            component_id = connection.execute(
                text(
                    "INSERT INTO inventory_component "
                    "(snapshot_id, component_type, presence_state, package_name, "
                    "package_id, package_version, installation_source, source_type) "
                    "VALUES (:snapshot, 'nginx', 'absent', NULL, NULL, NULL, NULL, 'test') "
                    "RETURNING id"
                ),
                {"snapshot": snapshot_id},
            ).scalar_one()
        connection.execute(
            text(
                "INSERT INTO inventory_snapshot_seal (snapshot_id, sealed_at) "
                "VALUES (:snapshot, :now)"
            ),
            {"snapshot": snapshot_id, "now": NOW},
        )
        vulnerability_id = connection.execute(
            text("INSERT INTO vulnerability (created_at, updated_at) VALUES (:now, :now) RETURNING id"),
            {"now": NOW},
        ).scalar_one()
        other_vulnerability_id = connection.execute(
            text("INSERT INTO vulnerability (created_at, updated_at) VALUES (:now, :now) RETURNING id"),
            {"now": NOW},
        ).scalar_one()
        source_id = connection.execute(
            text("SELECT id FROM source WHERE code = 'nvd'")
        ).scalar_one()
        run_id = connection.execute(
            text(
                "INSERT INTO source_run (source_id, started_at, finished_at, status) "
                "VALUES (:source, :now, :now, 'succeeded') RETURNING id"
            ),
            {"source": source_id, "now": NOW},
        ).scalar_one()
        source_record_id = connection.execute(
            text(
                "INSERT INTO source_record (source_id, external_record_id, created_at) "
                "VALUES (:source, 'CVE-2026-0001', :now) RETURNING id"
            ),
            {"source": source_id, "now": NOW},
        ).scalar_one()
        revision_id = connection.execute(
            text(
                "INSERT INTO source_record_revision "
                "(source_record_id, source_run_id, source_id, revision_number, content_hash, "
                "hash_scheme, payload_json, observed_at) "
                "VALUES (:record, :run, :source, 1, :hash, 'json-canonical-v1', '{}', :now) "
                "RETURNING id"
            ),
            {
                "record": source_record_id,
                "run": run_id,
                "source": source_id,
                "hash": "a" * 64,
                "now": NOW,
            },
        ).scalar_one()
        identifier_id = connection.execute(
            text(
                "INSERT INTO vulnerability_identifier "
                "(vulnerability_id, namespace, value, created_at) "
                "VALUES (:vulnerability, 'cve', 'CVE-2026-0001', :now) RETURNING id"
            ),
            {"vulnerability": vulnerability_id, "now": NOW},
        ).scalar_one()
        correlation_id = connection.execute(
            text(
                "INSERT INTO vulnerability_source_record "
                "(vulnerability_id, source_record_id, source_record_revision_id, "
                "vulnerability_identifier_id, created_at) "
                "VALUES (:vulnerability, :record, :revision, :identifier, :now) RETURNING id"
            ),
            {
                "vulnerability": vulnerability_id,
                "record": source_record_id,
                "revision": revision_id,
                "identifier": identifier_id,
                "now": NOW,
            },
        ).scalar_one()
        extraction_id = connection.execute(
            text(
                "INSERT INTO affected_product_extraction "
                "(source_record_id, source_record_revision_id, extractor_code, extractor_version, "
                "status, claims_count, completed_at, created_at) "
                "VALUES (:record, :revision, 'test', '1', 'completed', 0, :now, :now) "
                "RETURNING id"
            ),
            {"record": source_record_id, "revision": revision_id, "now": NOW},
        ).scalar_one()
        claim_id = connection.execute(
            text(
                "INSERT INTO affected_product_claim "
                "(vulnerability_id, source_record_id, source_record_revision_id, extraction_id, "
                "parser_status, source_locator, created_at) "
                "VALUES (:vulnerability, :record, :revision, :extraction, 'parsed', '/test', :now) "
                "RETURNING id"
            ),
            {
                "vulnerability": vulnerability_id,
                "record": source_record_id,
                "revision": revision_id,
                "extraction": extraction_id,
                "now": NOW,
            },
        ).scalar_one()
        other_identifier_id = connection.execute(
            text(
                "INSERT INTO vulnerability_identifier "
                "(vulnerability_id, namespace, value, created_at) "
                "VALUES (:vulnerability, 'cve', 'CVE-2026-0002', :now) RETURNING id"
            ),
            {"vulnerability": other_vulnerability_id, "now": NOW},
        ).scalar_one()
        other_correlation_id = connection.execute(
            text(
                "INSERT INTO vulnerability_source_record "
                "(vulnerability_id, source_record_id, source_record_revision_id, "
                "vulnerability_identifier_id, created_at) "
                "VALUES (:vulnerability, :record, :revision, :identifier, :now) RETURNING id"
            ),
            {
                "vulnerability": other_vulnerability_id,
                "record": source_record_id,
                "revision": revision_id,
                "identifier": other_identifier_id,
                "now": NOW,
            },
        ).scalar_one()
    return {
        "snapshot_id": snapshot_id,
        "component_id": component_id,
        "vulnerability_id": vulnerability_id,
        "other_vulnerability_id": other_vulnerability_id,
        "revision_id": revision_id,
        "correlation_id": correlation_id,
        "other_correlation_id": other_correlation_id,
        "extraction_id": extraction_id,
        "claim_id": claim_id,
    }


def _insert_assessment(
    connection,
    data,
    *,
    supersedes=None,
    vulnerability_id=None,
    snapshot_id=None,
    evaluated_at=NOW,
):
    return connection.execute(
        text(
            "INSERT INTO assessment "
            "(vulnerability_id, inventory_snapshot_id, status, policy_version, engine_version, "
            "input_fingerprint, fingerprint_scheme, decision_trace, reason_code, summary, "
            "supersedes_assessment_id, evaluated_at) "
            "VALUES (:vulnerability, :snapshot, 'unknown', 'policy-1', 'engine-1', :fingerprint, "
            "'sa-canonical-json-v1-sha256', '{}', 'insufficient_data', 'test result', :supersedes, :time) "
            "RETURNING id"
        ),
        {
            "vulnerability": vulnerability_id or data["vulnerability_id"],
            "snapshot": snapshot_id or data["snapshot_id"],
            "fingerprint": "b" * 64,
            "supersedes": supersedes,
            "time": evaluated_at,
        },
    ).scalar_one()


def _insert_input(connection, data, assessment_id, **overrides):
    values = {
        "assessment_id": assessment_id,
        "vulnerability_id": data["vulnerability_id"],
        "inventory_snapshot_id": data["snapshot_id"],
        "input_type": "source_record_revision",
        "inventory_component_id": None,
        "affected_product_claim_id": None,
        "source_record_revision_id": data["revision_id"],
        "affected_product_extraction_id": None,
        "vulnerability_source_record_id": data["correlation_id"],
        "component_type": None,
        "descriptor_json": None,
        "content_hash": "c" * 64,
        "hash_scheme": "sa-canonical-json-v1-sha256",
        "selection_reason": "Selected as correlated source revision; no extraction exists.",
        "created_at": NOW,
    }
    values.update(overrides)
    return connection.execute(
        text(
            "INSERT INTO assessment_input "
            "(assessment_id, vulnerability_id, inventory_snapshot_id, input_type, "
            "inventory_component_id, affected_product_claim_id, source_record_revision_id, "
            "affected_product_extraction_id, vulnerability_source_record_id, component_type, "
            "descriptor_json, content_hash, hash_scheme, selection_reason, created_at) "
            "VALUES (:assessment_id, :vulnerability_id, :inventory_snapshot_id, :input_type, "
            ":inventory_component_id, :affected_product_claim_id, :source_record_revision_id, "
            ":affected_product_extraction_id, :vulnerability_source_record_id, :component_type, "
            ":descriptor_json, :content_hash, :hash_scheme, :selection_reason, :created_at) "
            "RETURNING id"
        ),
        values,
    ).scalar_one()


def _insert_evidence(connection, assessment_id, input_id):
    return connection.execute(
        text(
            "INSERT INTO assessment_evidence "
            "(assessment_id, assessment_input_id, evidence_type, polarity, explanation, created_at) "
            "VALUES (:assessment, :input, 'source_revision', 'insufficient', 'test evidence', :now) "
            "RETURNING id"
        ),
        {"assessment": assessment_id, "input": input_id, "now": NOW},
    ).scalar_one()


def test_0013_upgrade_creates_tables_parent_keys_and_constraints(tmp_path):
    database_path = tmp_path / "assessment-schema.sqlite3"
    _upgrade(database_path)
    engine = create_sqlite_engine(database_path)
    try:
        inspector = inspect(engine)
        assert {"assessment", "assessment_input", "assessment_evidence"}.issubset(
            set(inspector.get_table_names())
        )
        assert {"content_hash", "hash_scheme", "selection_reason"}.issubset(
            {column["name"] for column in inspector.get_columns("assessment_input")}
        )
        assert inspector.get_columns("assessment_input")[
            next(i for i, c in enumerate(inspector.get_columns("assessment_input")) if c["name"] == "selection_reason")
        ]["type"].__class__.__name__ == "TEXT"
        expected = {
            "uq_inventory_component_id_snapshot",
            "uq_vulnerability_source_record_id_vulnerability_revision",
            "uq_affected_product_extraction_id_revision",
            "uq_affected_product_claim_id_vulnerability_revision_extraction",
        }
        found = {
            index["name"]
            for table in (
                "inventory_component",
                "vulnerability_source_record",
                "affected_product_extraction",
                "affected_product_claim",
            )
            for index in inspector.get_indexes(table)
        }
        assert expected <= found
        with engine.connect() as connection:
            assert connection.exec_driver_sql("PRAGMA foreign_keys").scalar_one() == 1
            assert connection.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one() == NEW_REVISION
            trigger_names = set(
                connection.execute(
                    text("SELECT name FROM sqlite_master WHERE type = 'trigger'")
                ).scalars()
            )
        assert {
            "assessment_supersedes_validate",
            "assessment_input_slot_absent",
            "assessment_no_update",
            "assessment_no_delete",
            "assessment_no_replace",
            "assessment_input_no_update",
            "assessment_input_no_delete",
            "assessment_input_no_replace",
            "assessment_evidence_no_update",
            "assessment_evidence_no_delete",
            "assessment_evidence_no_replace",
            "inventory_component_insert_guard",
        } <= trigger_names
        assert "inventory_component_no_insert_after_seal" not in trigger_names
    finally:
        engine.dispose()


def test_assessment_accepts_linear_history_and_rejects_branch_and_bad_scope(inventory_engine):
    data = _seed(inventory_engine)
    with inventory_engine.begin() as connection:
        first = _insert_assessment(connection, data)
        second = _insert_assessment(connection, data, supersedes=first, evaluated_at="2026-01-02T03:04:05.123457Z")
        third = _insert_assessment(connection, data, supersedes=second, evaluated_at="2026-01-02T03:04:05.123458Z")
        assert third > second > first
        with pytest.raises(IntegrityError):
            _insert_assessment(connection, data, supersedes=first, evaluated_at="2026-01-02T03:04:05.123459Z")
        with pytest.raises(IntegrityError):
            _insert_assessment(connection, data, supersedes=first, vulnerability_id=data["other_vulnerability_id"])
        with pytest.raises(IntegrityError):
            _insert_assessment(connection, data, supersedes=third, evaluated_at="2026-01-02T03:04:05.123457Z")
        connection.rollback()


def test_assessment_timestamp_and_status_checks(inventory_engine):
    data = _seed(inventory_engine)
    with inventory_engine.begin() as connection:
        for bad_time in (
            "2026-01-02T03:04:05Z",
            "2026-13-02T03:04:05.123456Z",
            "2026-01-02T24:04:05.123456Z",
            "2026-01-02T03:04:05.12345+00:00",
        ):
            with pytest.raises(IntegrityError):
                _insert_assessment(connection, data, evaluated_at=bad_time)
        with pytest.raises(IntegrityError):
            connection.execute(
                text(
                    "INSERT INTO assessment (vulnerability_id, inventory_snapshot_id, status, "
                    "policy_version, engine_version, input_fingerprint, fingerprint_scheme, "
                    "decision_trace, reason_code, summary, evaluated_at) VALUES "
                    "(:vuln, :snapshot, 'invalid', 'p', 'e', :hash, 's', '{}', 'r', 's', :now)"
                ),
                {"vuln": data["vulnerability_id"], "snapshot": data["snapshot_id"], "hash": "a" * 64, "now": NOW},
            )
        connection.rollback()


def test_assessment_requires_a_sealed_snapshot(inventory_engine):
    data = _seed(inventory_engine)
    with inventory_engine.begin() as connection:
        unsealed_snapshot_id = connection.execute(
            text(
                "INSERT INTO inventory_snapshot (asset_id, revision, created_at) "
                "SELECT id, 102, :now FROM inventory_asset WHERE asset_key = 'default' RETURNING id"
            ),
            {"now": NOW},
        ).scalar_one()
        with pytest.raises(IntegrityError):
            _insert_assessment(connection, data, snapshot_id=unsealed_snapshot_id)
        connection.rollback()


def test_assessment_input_revision_requires_matching_correlation(inventory_engine):
    data = _seed(inventory_engine)
    with inventory_engine.begin() as connection:
        assessment_id = _insert_assessment(connection, data)
        valid_id = _insert_input(connection, data, assessment_id)
        assert valid_id > 0
        with pytest.raises(IntegrityError):
            _insert_input(
                connection,
                data,
                assessment_id,
                vulnerability_source_record_id=None,
            )
        with pytest.raises(IntegrityError):
            _insert_input(
                connection,
                data,
                assessment_id,
                vulnerability_source_record_id=data["other_correlation_id"],
            )
        connection.rollback()


def test_assessment_input_accepts_each_typed_input_and_rejects_unknown_type(inventory_engine):
    data = _seed(inventory_engine, with_component=True)
    with inventory_engine.begin() as connection:
        assessment_id = _insert_assessment(connection, data)
        common = {
            "source_record_revision_id": data["revision_id"],
            "vulnerability_source_record_id": data["correlation_id"],
        }
        valid_inputs = (
            {
                "input_type": "inventory_component",
                "inventory_component_id": data["component_id"],
                "source_record_revision_id": None,
                "vulnerability_source_record_id": None,
            },
            {
                "input_type": "inventory_component_slot",
                "source_record_revision_id": None,
                "vulnerability_source_record_id": None,
                "component_type": "operating_system",
                "descriptor_json": '{"presence_state":"unknown"}',
            },
            {"input_type": "source_record_revision", **common},
            {"input_type": "vulnerability_source_record", **common},
            {
                "input_type": "affected_product_extraction",
                **common,
                "affected_product_extraction_id": data["extraction_id"],
            },
            {
                "input_type": "affected_product_claim",
                **common,
                "affected_product_extraction_id": data["extraction_id"],
                "affected_product_claim_id": data["claim_id"],
            },
        )
        for values in valid_inputs:
            _insert_input(connection, data, assessment_id, **values)
        with pytest.raises(IntegrityError):
            _insert_input(connection, data, assessment_id, input_type="made_up")
        with pytest.raises(IntegrityError):
            _insert_input(
                connection,
                data,
                assessment_id,
                input_type="inventory_component_slot",
                component_type="package",
                descriptor_json="{}",
                source_record_revision_id=None,
                vulnerability_source_record_id=None,
            )
        connection.rollback()


def test_assessment_input_component_must_belong_to_assessment_snapshot(inventory_engine):
    data = _seed(inventory_engine, with_component=True)
    with inventory_engine.begin() as connection:
        other_snapshot_id = connection.execute(
            text(
                "INSERT INTO inventory_snapshot (asset_id, revision, created_at) "
                "SELECT id, 103, :now FROM inventory_asset WHERE asset_key = 'default' RETURNING id"
            ),
            {"now": NOW},
        ).scalar_one()
        other_component_id = connection.execute(
            text(
                "INSERT INTO inventory_component "
                "(snapshot_id, component_type, presence_state, package_name, package_id, "
                "package_version, installation_source, source_type) "
                "VALUES (:snapshot, 'nginx', 'absent', NULL, NULL, NULL, NULL, 'test') RETURNING id"
            ),
            {"snapshot": other_snapshot_id},
        ).scalar_one()
        connection.execute(
            text("INSERT INTO inventory_snapshot_seal (snapshot_id, sealed_at) VALUES (:id, :now)"),
            {"id": other_snapshot_id, "now": NOW},
        )
        assessment_id = _insert_assessment(connection, data)
        with pytest.raises(IntegrityError):
            _insert_input(
                connection,
                data,
                assessment_id,
                input_type="inventory_component",
                inventory_component_id=other_component_id,
                source_record_revision_id=None,
                vulnerability_source_record_id=None,
            )
        connection.rollback()


def test_assessment_input_requires_sha256_and_nonempty_scheme_and_reason(inventory_engine):
    data = _seed(inventory_engine)
    with inventory_engine.begin() as connection:
        assessment_id = _insert_assessment(connection, data)
        for overrides in (
            {"content_hash": "ABC"},
            {"hash_scheme": "  "},
            {"selection_reason": "  "},
        ):
            with pytest.raises(IntegrityError):
                _insert_input(connection, data, assessment_id, **overrides)
        connection.rollback()


def test_assessment_input_component_claim_and_slot_consistency(inventory_engine):
    data = _seed(inventory_engine, with_component=True)
    with inventory_engine.begin() as connection:
        assessment_id = _insert_assessment(connection, data)
        component_input_id = _insert_input(
            connection,
            data,
            assessment_id,
            input_type="inventory_component",
            inventory_component_id=data["component_id"],
            source_record_revision_id=None,
            vulnerability_source_record_id=None,
        )
        assert component_input_id > 0
        with pytest.raises(IntegrityError):
            _insert_input(
                connection,
                data,
                assessment_id,
                input_type="inventory_component_slot",
                source_record_revision_id=None,
                vulnerability_source_record_id=None,
                component_type="nginx",
                descriptor_json='{"presence":"unknown"}',
            )
        slot_input_id = _insert_input(
            connection,
            data,
            assessment_id,
            input_type="inventory_component_slot",
            source_record_revision_id=None,
            vulnerability_source_record_id=None,
            component_type="operating_system",
            descriptor_json='{"presence":"unknown"}',
        )
        assert slot_input_id > 0
        with pytest.raises(IntegrityError):
            _insert_input(
                connection,
                data,
                assessment_id,
                input_type="affected_product_claim",
                affected_product_claim_id=data["claim_id"],
                affected_product_extraction_id=data["extraction_id"],
                vulnerability_source_record_id=data["correlation_id"],
                source_record_revision_id=data["revision_id"],
                vulnerability_id=data["other_vulnerability_id"],
            )
        connection.rollback()


def test_evidence_requires_input_from_same_assessment(inventory_engine):
    data = _seed(inventory_engine)
    with inventory_engine.begin() as connection:
        first_assessment = _insert_assessment(connection, data)
        first_input = _insert_input(connection, data, first_assessment)
        _insert_evidence(connection, first_assessment, first_input)
        second_assessment = _insert_assessment(
            connection, data, supersedes=first_assessment, evaluated_at="2026-01-02T03:04:06.000000Z"
        )
        second_input = _insert_input(connection, data, second_assessment)
        with pytest.raises(IntegrityError):
            _insert_evidence(connection, second_assessment, first_input)
        with pytest.raises(IntegrityError):
            connection.execute(
                text(
                    "INSERT INTO assessment_evidence "
                    "(assessment_id, assessment_input_id, evidence_type, polarity, explanation, created_at) "
                    "VALUES (:assessment, :input, 'made_up', 'neutral', 'test', :now)"
                ),
                {"assessment": second_assessment, "input": second_input, "now": NOW},
            )
        connection.rollback()


@pytest.mark.parametrize("table", ["assessment", "assessment_input", "assessment_evidence"])
def test_assessment_records_are_immutable_and_replace_is_rejected(inventory_engine, table):
    data = _seed(inventory_engine)
    with inventory_engine.begin() as connection:
        assessment_id = _insert_assessment(connection, data)
        input_id = _insert_input(connection, data, assessment_id)
        evidence_id = _insert_evidence(connection, assessment_id, input_id)
        row_id = {"assessment": assessment_id, "assessment_input": input_id, "assessment_evidence": evidence_id}[table]
        with pytest.raises(IntegrityError):
            connection.execute(text("UPDATE {} SET id = id WHERE id = :id".format(table)), {"id": row_id})
        connection.rollback()

    with inventory_engine.begin() as connection:
        assessment_id = _insert_assessment(connection, data)
        input_id = _insert_input(connection, data, assessment_id)
        evidence_id = _insert_evidence(connection, assessment_id, input_id)
        row_id = {"assessment": assessment_id, "assessment_input": input_id, "assessment_evidence": evidence_id}[table]
        with pytest.raises(IntegrityError):
            connection.execute(text("DELETE FROM {} WHERE id = :id".format(table)), {"id": row_id})
        connection.rollback()

    with inventory_engine.begin() as connection:
        assessment_id = _insert_assessment(connection, data)
        input_id = _insert_input(connection, data, assessment_id)
        evidence_id = _insert_evidence(connection, assessment_id, input_id)
        row_id = {"assessment": assessment_id, "assessment_input": input_id, "assessment_evidence": evidence_id}[table]
        if table == "assessment":
            stmt = text(
                "INSERT OR REPLACE INTO assessment "
                "(id, vulnerability_id, inventory_snapshot_id, status, policy_version, engine_version, "
                "input_fingerprint, fingerprint_scheme, decision_trace, reason_code, summary, evaluated_at) "
                "SELECT id, vulnerability_id, inventory_snapshot_id, status, policy_version, engine_version, "
                "input_fingerprint, fingerprint_scheme, decision_trace, reason_code, summary, evaluated_at "
                "FROM assessment WHERE id = :id"
            )
        elif table == "assessment_input":
            stmt = text(
                "INSERT OR REPLACE INTO assessment_input "
                "(id, assessment_id, vulnerability_id, inventory_snapshot_id, input_type, source_record_revision_id, "
                "vulnerability_source_record_id, content_hash, hash_scheme, selection_reason, created_at) "
                "SELECT id, assessment_id, vulnerability_id, inventory_snapshot_id, input_type, source_record_revision_id, "
                "vulnerability_source_record_id, content_hash, hash_scheme, selection_reason, created_at "
                "FROM assessment_input WHERE id = :id"
            )
        else:
            stmt = text(
                "INSERT OR REPLACE INTO assessment_evidence "
                "(id, assessment_id, assessment_input_id, evidence_type, polarity, explanation, created_at) "
                "SELECT id, assessment_id, assessment_input_id, evidence_type, polarity, explanation, created_at "
                "FROM assessment_evidence WHERE id = :id"
            )
        with pytest.raises(IntegrityError):
            connection.execute(stmt, {"id": row_id})
        connection.rollback()


def test_existing_inventory_insert_guard_covers_before_and_after_seal(tmp_path):
    database_path = tmp_path / "inventory-seal-insert-guard.sqlite3"
    _upgrade(database_path)
    engine = create_sqlite_engine(database_path)
    try:
        with engine.begin() as connection:
            snapshot_id = connection.execute(
                text(
                    "INSERT INTO inventory_snapshot (asset_id, revision, created_at) "
                    "SELECT id, 101, :now FROM inventory_asset WHERE asset_key = 'default' "
                    "RETURNING id"
                ),
                {"now": NOW},
            ).scalar_one()
            connection.execute(
                text(
                    "INSERT INTO inventory_component "
                    "(snapshot_id, component_type, presence_state, package_name, package_id, "
                    "package_version, installation_source, source_type) "
                    "VALUES (:snapshot, 'nginx', 'absent', NULL, NULL, NULL, NULL, 'test')"
                ),
                {"snapshot": snapshot_id},
            )
            connection.execute(
                text("INSERT INTO inventory_snapshot_seal (snapshot_id, sealed_at) VALUES (:id, :now)"),
                {"id": snapshot_id, "now": NOW},
            )
            with pytest.raises(IntegrityError, match="inventory components are immutable"):
                connection.execute(
                    text(
                        "INSERT INTO inventory_component "
                        "(snapshot_id, component_type, presence_state, package_name, package_id, "
                        "package_version, installation_source, source_type) "
                        "VALUES (:snapshot, 'operating_system', 'unknown', NULL, NULL, NULL, NULL, 'test')"
                    ),
                    {"snapshot": snapshot_id},
                )
            with pytest.raises(IntegrityError, match="inventory components are immutable"):
                connection.execute(
                    text(
                        "INSERT OR REPLACE INTO inventory_component "
                        "(snapshot_id, component_type, presence_state, package_name, package_id, "
                        "package_version, installation_source, source_type) "
                        "VALUES (:snapshot, 'nginx', 'absent', NULL, NULL, NULL, NULL, 'test')"
                    ),
                    {"snapshot": snapshot_id},
                )
    finally:
        engine.dispose()


@pytest.mark.parametrize("populated_table", [None, "assessment", "assessment_input", "assessment_evidence"])
def test_downgrade_is_safe_and_refuses_any_assessment_data(tmp_path, populated_table):
    database_path = tmp_path / "assessment-downgrade-{}.sqlite3".format(populated_table)
    _upgrade(database_path)
    engine = create_sqlite_engine(database_path)
    try:
        if populated_table:
            data = _seed(engine)
            with engine.begin() as connection:
                assessment_id = _insert_assessment(connection, data)
                if populated_table in {"assessment_input", "assessment_evidence"}:
                    input_id = _insert_input(connection, data, assessment_id)
                    if populated_table == "assessment_evidence":
                        _insert_evidence(connection, assessment_id, input_id)
        else:
            data = None
    finally:
        engine.dispose()

    if populated_table is None:
        _downgrade(database_path)
        engine = create_sqlite_engine(database_path)
        try:
            assert not {"assessment", "assessment_input", "assessment_evidence"} & set(
                inspect(engine).get_table_names()
            )
            with engine.connect() as connection:
                assert connection.execute(
                    text("SELECT version_num FROM alembic_version")
                ).scalar_one() == PREVIOUS_REVISION
                trigger_names = set(
                    connection.execute(text("SELECT name FROM sqlite_master WHERE type='trigger'")).scalars()
                )
                assert "inventory_component_insert_guard" in trigger_names
                assert "inventory_component_no_insert_after_seal" not in trigger_names
        finally:
            engine.dispose()
        _upgrade(database_path)
        engine = create_sqlite_engine(database_path)
        try:
            assert {"assessment", "assessment_input", "assessment_evidence"} <= set(
                inspect(engine).get_table_names()
            )
            with engine.connect() as connection:
                assert connection.execute(
                    text("SELECT version_num FROM alembic_version")
                ).scalar_one() == NEW_REVISION
                trigger_names = set(
                    connection.execute(text("SELECT name FROM sqlite_master WHERE type='trigger'")).scalars()
                )
                assert "inventory_component_insert_guard" in trigger_names
        finally:
            engine.dispose()
    else:
        with pytest.raises(RuntimeError, match="Cannot downgrade 0013_assessment_and_evidence"):
            _downgrade(database_path)
        engine = create_sqlite_engine(database_path)
        try:
            assert {"assessment", "assessment_input", "assessment_evidence"} <= set(
                inspect(engine).get_table_names()
            )
            with engine.connect() as connection:
                # The newer 0014 step is dropped first; 0013 then refuses and
                # leaves the database at its own revision.
                assert connection.execute(
                    text("SELECT version_num FROM alembic_version")
                ).scalar_one() == "0013_assessment_and_evidence"
        finally:
            engine.dispose()
