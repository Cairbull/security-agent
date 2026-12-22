"""Integration tests for the Stage 2 shadow receipt validation.

Every scenario runs against a temporary migrated SQLite database with the
real production persistence path. Two construction notes:

* Invalid Assessment chain states (rootless cycle, multiple roots, branching)
  are unreachable through the production schema: ``assessment_no_replace``,
  ``assessment_supersedes_validate``, ``assessment_no_update``/``no_delete``,
  the partial-unique root index and ``uq_assessment_successor`` all enforce a
  single linear chain. The differential tests therefore reconstruct those
  states on the disposable database only by dropping the specific guards that
  block them (or rebuilding the table from its own DDL without the successor
  unique constraint, which is an auto-index and cannot be dropped by name).
  Foreign keys stay enabled and every inserted row remains referentially
  valid.
* A few receipt-side reason codes (malformed digest/semantics shape, column
  scope mismatch, duplicate receipts) are enforced by database CHECK
  constraints or triggers and are therefore unreachable through inserts; the
  shadow keeps them as defensive fail-closed checks. Reachable receipt
  corruption is tested directly.
"""

import re

import pytest
from sqlalchemy import create_engine, insert, select, text
from sqlalchemy.engine import URL
from sqlalchemy.exc import OperationalError

from security_agent import application
from security_agent.assessment import shadow_validation as shadow_module
from security_agent.assessment.exceptions import AssessmentSemanticsError
from security_agent.assessment.hashing import ASSESSMENT_HASH_SCHEME, CanonicalJSON
from security_agent.assessment.semantics_identity import get_semantics_identity
from security_agent.assessment.shadow_validation import (
    CHAIN_STATUS_EMPTY,
    CHAIN_STATUS_HEAD,
    CHAIN_STATUS_INVALID,
    REASON_CHAIN_BRANCH,
    REASON_CHAIN_ROOT_MISSING_OR_AMBIGUOUS,
    REASON_CHAIN_HEAD_HAS_NO_RECEIPT,
    REASON_MANIFEST_DIGEST_MISMATCH,
    REASON_MANIFEST_NOT_JSON,
    REASON_MANIFEST_OWNERS_MALFORMED,
    REASON_NO_ASSESSMENT_FOR_SCOPE,
    REASON_SCOPE_MISMATCH,
    REASON_SCOPE_UNAVAILABLE,
    REASON_SEMANTICS_IDENTITY_CHANGED,
    REASON_SHADOW_VALIDATION_ERROR,
    REASON_STATE_MANIFEST_CHANGED,
    REASON_UNSUPPORTED_MANIFEST_SCHEME,
    REASON_UNSUPPORTED_SCHEMA_VERSION,
    SHADOW_ASSESS_DECISIONS,
    SHADOW_DECISION_ASSESS_CHAIN_INVALID,
    SHADOW_DECISION_ASSESS_DEPENDENCIES_CHANGED,
    SHADOW_DECISION_ASSESS_INCOMPLETE_STATE,
    SHADOW_DECISION_ASSESS_INVALID_RECEIPT,
    SHADOW_DECISION_ASSESS_NO_RECEIPT,
    SHADOW_DECISION_ASSESS_SEMANTICS_CHANGED,
    SHADOW_DECISION_ASSESS_VALIDATION_ERROR,
    SHADOW_DECISION_SKIP_UNCHANGED,
    ShadowAssessmentValidator,
)
from security_agent.assessment.state_receipts import (
    ASSESSMENT_STATE_MANIFEST_SCHEME,
    AssessmentStateReceiptService,
)
from security_agent.db import create_sqlite_engine
from security_agent.inventory.models import InventorySnapshot, InventorySnapshotSeal
from security_agent.vulnerability.models import AffectedProductClaim

from test_ubuntu_assessment_runner import (
    NOW,
    UBUNTU_EXTRACTOR,
    _seed_extraction,
    _seed_record,
    _seed_ubuntu_claims,
    _seed_vulnerability,
    _set_inventory,
    _upgrade,
)
from test_post_sync_assessment_state import (
    SOURCE_CODE,
    _run_phase,
    _seed_ubuntu_vulnerability,
)


STALE_SEMANTICS_DIGEST = "d" * 64


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _engine_setup(tmp_path, name):
    database = tmp_path / name
    _upgrade(database)
    return database, create_sqlite_engine(database)


def _sealed_snapshot_id(connection):
    return connection.execute(
        select(InventorySnapshot.id)
        .join(
            InventorySnapshotSeal,
            InventorySnapshotSeal.snapshot_id == InventorySnapshot.id,
        )
        .order_by(InventorySnapshot.id.desc())
        .limit(1)
    ).scalar_one()


def _snapshot_id(engine):
    with engine.connect() as connection:
        return _sealed_snapshot_id(connection)


def _insert_assessment(
    connection,
    *,
    vulnerability_id,
    snapshot_id,
    supersedes=None,
    evaluated_at=NOW,
    fingerprint="a" * 64,
):
    return connection.execute(
        text(
            "INSERT INTO assessment "
            "(vulnerability_id, inventory_snapshot_id, status, policy_version, "
            "engine_version, engine_build_ref, input_fingerprint, fingerprint_scheme, "
            "decision_trace, reason_code, summary, supersedes_assessment_id, evaluated_at) "
            "VALUES (:vulnerability, :snapshot, 'unknown', 'policy-v1', 'engine-v1', NULL, "
            ":fingerprint, :scheme, '{}', 'insufficient_evidence', "
            "'Assessment requires review.', :supersedes, :evaluated_at) RETURNING id"
        ),
        {
            "vulnerability": vulnerability_id,
            "snapshot": snapshot_id,
            "fingerprint": fingerprint,
            "scheme": ASSESSMENT_HASH_SCHEME,
            "supersedes": supersedes,
            "evaluated_at": evaluated_at,
        },
    ).scalar_one()


def _insert_receipt(
    connection,
    *,
    assessment_id,
    vulnerability_id,
    snapshot_id,
    semantics_digest,
    manifest_json,
    manifest_digest,
    schema_version="assessment-state-v1",
):
    return connection.execute(
        text(
            "INSERT INTO assessment_state_receipt "
            "(assessment_id, vulnerability_id, inventory_snapshot_id, schema_version, "
            "semantics_digest, manifest_json, manifest_digest, created_at) "
            "VALUES (:assessment, :vulnerability, :snapshot, :schema, :semantics, "
            ":manifest, :digest, :now) RETURNING id"
        ),
        {
            "assessment": assessment_id,
            "vulnerability": vulnerability_id,
            "snapshot": snapshot_id,
            "schema": schema_version,
            "semantics": semantics_digest,
            "manifest": manifest_json,
            "digest": manifest_digest,
            "now": NOW,
        },
    ).scalar_one()


def _current_manifest(connection, *, vulnerability_id, snapshot_id):
    manifest = AssessmentStateReceiptService().build_manifest(
        connection,
        vulnerability_id=vulnerability_id,
        inventory_snapshot_id=snapshot_id,
    )
    return manifest.canonical_json(), manifest.digest()


def _add_identifier(engine, vulnerability_id, value):
    with engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO vulnerability_identifier "
                "(vulnerability_id, namespace, value, created_at) "
                "VALUES (:vulnerability, 'cve', :value, :now)"
            ),
            {"vulnerability": vulnerability_id, "value": value, "now": NOW},
        )


def _add_claim(engine, *, vulnerability_id, record_id, revision_id, extraction_id, locator):
    with engine.begin() as connection:
        connection.execute(
            insert(AffectedProductClaim.__table__).values(
                vulnerability_id=vulnerability_id,
                source_record_id=record_id,
                source_record_revision_id=revision_id,
                extraction_id=extraction_id,
                vendor="Canonical",
                product="nginx",
                vulnerable=1,
                cpe_2_3=None,
                ecosystem="ubuntu:26.04",
                package_identifier=None,
                version_scheme="dpkg",
                version_expression=None,
                lower_version=None,
                lower_inclusive=None,
                upper_version="1.2.4",
                upper_inclusive=0,
                fixed_versions=None,
                parser_status="parsed",
                source_locator=locator,
                configuration_context={"source": "ubuntu_oval"},
                created_at=NOW,
            )
        )


# ---------------------------------------------------------------------------
# Chain differential tests: shadow traversal vs _resolve_assessment_chain_head
# ---------------------------------------------------------------------------


def _resolver_outcome(engine, vulnerability_id, snapshot_id):
    """Run the production resolver; return its head or ``"invalid"``."""
    with engine.connect() as connection:
        try:
            return application._resolve_assessment_chain_head(
                connection,
                vulnerability_id=vulnerability_id,
                inventory_snapshot_id=snapshot_id,
            )
        except application.UbuntuAssessmentError:
            return "invalid"


def _shadow_chain(engine, vulnerability_id, snapshot_id):
    with engine.connect() as connection:
        return shadow_module._resolve_chain_head_from_database(
            connection,
            vulnerability_id=vulnerability_id,
            inventory_snapshot_id=snapshot_id,
        )


def _assert_equivalent_and_never_skippable(engine, vulnerability_id, snapshot_id):
    resolved = _resolver_outcome(engine, vulnerability_id, snapshot_id)
    chain = _shadow_chain(engine, vulnerability_id, snapshot_id)
    if resolved == "invalid":
        assert chain.status == CHAIN_STATUS_INVALID
        assert chain.head_assessment_id is None
    elif resolved is None:
        assert chain.status == CHAIN_STATUS_EMPTY
        assert chain.head_assessment_id is None
    else:
        assert chain.status == CHAIN_STATUS_HEAD
        assert chain.head_assessment_id == resolved
    # The shadow never treats an invalid or ambiguous chain as skip-eligible.
    if resolved == "invalid":
        validator_result = _validate(engine, vulnerability_id=vulnerability_id, inventory_snapshot_id=snapshot_id)
        assert validator_result.decision == SHADOW_DECISION_ASSESS_CHAIN_INVALID
        assert validator_result.decision != SHADOW_DECISION_SKIP_UNCHANGED
        assert validator_result.decision in SHADOW_ASSESS_DECISIONS


def _validate(engine, *, vulnerability_id, inventory_snapshot_id):
    """Validate on a fresh, properly closed connection."""
    with engine.connect() as connection:
        return ShadowAssessmentValidator().validate(
            connection,
            vulnerability_id=vulnerability_id,
            inventory_snapshot_id=inventory_snapshot_id,
        )


def test_chain_equivalence_no_assessment_rows(tmp_path):
    database, engine = _engine_setup(tmp_path, "shadow-chain-empty.sqlite3")
    try:
        with engine.begin() as connection:
            vulnerability_id, _ = _seed_vulnerability(connection, cve_id="CVE-2026-93001")
        _set_inventory(engine, nginx_version="1.2.5")
        snapshot_id = _snapshot_id(engine)

        resolved = _resolver_outcome(engine, vulnerability_id, snapshot_id)
        chain = _shadow_chain(engine, vulnerability_id, snapshot_id)
        assert resolved is None
        assert chain.status == CHAIN_STATUS_EMPTY

        result = _validate(engine, vulnerability_id=vulnerability_id, inventory_snapshot_id=snapshot_id)
        assert result.decision == SHADOW_DECISION_ASSESS_NO_RECEIPT
        assert result.reasons == (REASON_NO_ASSESSMENT_FOR_SCOPE,)
    finally:
        engine.dispose()


def test_chain_equivalence_single_root(tmp_path):
    database, engine = _engine_setup(tmp_path, "shadow-chain-single.sqlite3")
    try:
        _set_inventory(engine, nginx_version="1.2.5")
        with engine.begin() as connection:
            vulnerability_id, _ = _seed_vulnerability(connection, cve_id="CVE-2026-93002")
            snapshot_id = _sealed_snapshot_id(connection)
            assessment_id = _insert_assessment(
                connection,
                vulnerability_id=vulnerability_id,
                snapshot_id=snapshot_id,
            )

        resolved = _resolver_outcome(engine, vulnerability_id, snapshot_id)
        chain = _shadow_chain(engine, vulnerability_id, snapshot_id)
        assert resolved == assessment_id
        assert chain.status == CHAIN_STATUS_HEAD
        assert chain.head_assessment_id == assessment_id

        # Head exists but carries no receipt (pre-0019 style): never a skip.
        result = _validate(engine, vulnerability_id=vulnerability_id, inventory_snapshot_id=snapshot_id)
        assert result.decision == SHADOW_DECISION_ASSESS_NO_RECEIPT
        assert result.reasons == (REASON_CHAIN_HEAD_HAS_NO_RECEIPT,)
        assert result.chain_head_assessment_id == assessment_id
    finally:
        engine.dispose()


def test_chain_equivalence_multiple_superseded_assessments(tmp_path):
    database, engine = _engine_setup(tmp_path, "shadow-chain-linear.sqlite3")
    try:
        _set_inventory(engine, nginx_version="1.2.5")
        with engine.begin() as connection:
            vulnerability_id, _ = _seed_vulnerability(connection, cve_id="CVE-2026-93003")
            snapshot_id = _sealed_snapshot_id(connection)
            first = _insert_assessment(
                connection,
                vulnerability_id=vulnerability_id,
                snapshot_id=snapshot_id,
                evaluated_at="2026-02-03T04:00:00.000000Z",
            )
            second = _insert_assessment(
                connection,
                vulnerability_id=vulnerability_id,
                snapshot_id=snapshot_id,
                supersedes=first,
                evaluated_at=NOW,
            )
            third = _insert_assessment(
                connection,
                vulnerability_id=vulnerability_id,
                snapshot_id=snapshot_id,
                supersedes=second,
                evaluated_at=NOW,
            )

        resolved = _resolver_outcome(engine, vulnerability_id, snapshot_id)
        chain = _shadow_chain(engine, vulnerability_id, snapshot_id)
        assert resolved == third
        assert chain.status == CHAIN_STATUS_HEAD
        assert chain.head_assessment_id == third
        assert chain.head_assessment_id != first
    finally:
        engine.dispose()


def test_chain_differential_rootless_cycle_is_invalid(tmp_path):
    database, engine = _engine_setup(tmp_path, "shadow-chain-cycle.sqlite3")
    try:
        _set_inventory(engine, nginx_version="1.2.5")
        with engine.begin() as connection:
            # A rootless cycle is unreachable behind assessment_no_update;
            # drop that single guard on this disposable database.
            connection.exec_driver_sql("DROP TRIGGER assessment_no_update")
            vulnerability_id, _ = _seed_vulnerability(connection, cve_id="CVE-2026-93004")
            snapshot_id = _sealed_snapshot_id(connection)
            first = _insert_assessment(
                connection,
                vulnerability_id=vulnerability_id,
                snapshot_id=snapshot_id,
                evaluated_at="2026-02-03T04:00:00.000000Z",
            )
            second = _insert_assessment(
                connection,
                vulnerability_id=vulnerability_id,
                snapshot_id=snapshot_id,
                supersedes=first,
                evaluated_at=NOW,
            )
            connection.execute(
                text("UPDATE assessment SET supersedes_assessment_id = :second WHERE id = :first"),
                {"second": second, "first": first},
            )

        _assert_equivalent_and_never_skippable(engine, vulnerability_id, snapshot_id)
        chain = _shadow_chain(engine, vulnerability_id, snapshot_id)
        assert chain.reason == REASON_CHAIN_ROOT_MISSING_OR_AMBIGUOUS
    finally:
        engine.dispose()


def test_chain_differential_multiple_roots_is_invalid(tmp_path):
    database, engine = _engine_setup(tmp_path, "shadow-chain-multiroot.sqlite3")
    try:
        _set_inventory(engine, nginx_version="1.2.5")
        with engine.begin() as connection:
            # Multiple roots are blocked by assessment_no_replace and the
            # partial-unique root index; drop both on this disposable DB.
            connection.exec_driver_sql("DROP TRIGGER assessment_no_replace")
            connection.exec_driver_sql(
                "DROP INDEX uq_assessment_root_vulnerability_snapshot"
            )
            vulnerability_id, _ = _seed_vulnerability(connection, cve_id="CVE-2026-93005")
            snapshot_id = _sealed_snapshot_id(connection)
            _insert_assessment(
                connection,
                vulnerability_id=vulnerability_id,
                snapshot_id=snapshot_id,
                evaluated_at="2026-02-03T04:00:00.000000Z",
            )
            _insert_assessment(
                connection,
                vulnerability_id=vulnerability_id,
                snapshot_id=snapshot_id,
                evaluated_at=NOW,
            )

        _assert_equivalent_and_never_skippable(engine, vulnerability_id, snapshot_id)
        chain = _shadow_chain(engine, vulnerability_id, snapshot_id)
        assert chain.reason == REASON_CHAIN_ROOT_MISSING_OR_AMBIGUOUS
    finally:
        engine.dispose()


def test_chain_differential_branching_chain_is_invalid(tmp_path):
    database, engine = _engine_setup(tmp_path, "shadow-chain-branch.sqlite3")
    try:
        # uq_assessment_successor is a UNIQUE constraint auto-index and cannot
        # be dropped by name; rebuild the (still empty) table from its own
        # schema DDL without that single constraint so a branching state can
        # be constructed. Primary keys, CHECK constraints and foreign keys of
        # the rebuilt table are preserved, foreign keys stay enabled, and
        # every inserted row remains referentially valid. legacy_alter_table
        # lets the RENAME proceed while triggers referencing "assessment"
        # exist (the name is absent between DROP and RENAME).
        _set_inventory(engine, nginx_version="1.2.5")
        with engine.begin() as connection:
            connection.exec_driver_sql("PRAGMA legacy_alter_table=ON")
            ddl = connection.exec_driver_sql(
                "SELECT sql FROM sqlite_master "
                "WHERE type = 'table' AND name = 'assessment'"
            ).scalar_one()
            ddl = ddl.replace(
                "CREATE TABLE assessment (",
                "CREATE TABLE assessment_noguard (",
                1,
            )
            ddl, removed = re.subn(
                r",\s*CONSTRAINT uq_assessment_successor "
                r"UNIQUE \(supersedes_assessment_id\)",
                "",
                ddl,
            )
            assert removed == 1
            connection.exec_driver_sql(ddl)
            connection.exec_driver_sql(
                "INSERT INTO assessment_noguard SELECT * FROM assessment"
            )
            connection.exec_driver_sql("DROP TABLE assessment")
            connection.exec_driver_sql(
                "ALTER TABLE assessment_noguard RENAME TO assessment"
            )
            connection.exec_driver_sql("PRAGMA legacy_alter_table=OFF")
            vulnerability_id, _ = _seed_vulnerability(connection, cve_id="CVE-2026-93006")
            snapshot_id = _sealed_snapshot_id(connection)
            root = _insert_assessment(
                connection,
                vulnerability_id=vulnerability_id,
                snapshot_id=snapshot_id,
                evaluated_at="2026-02-03T04:00:00.000000Z",
            )
            _insert_assessment(
                connection,
                vulnerability_id=vulnerability_id,
                snapshot_id=snapshot_id,
                supersedes=root,
                evaluated_at=NOW,
            )
            _insert_assessment(
                connection,
                vulnerability_id=vulnerability_id,
                snapshot_id=snapshot_id,
                supersedes=root,
                evaluated_at=NOW,
            )

        _assert_equivalent_and_never_skippable(engine, vulnerability_id, snapshot_id)
        chain = _shadow_chain(engine, vulnerability_id, snapshot_id)
        assert chain.reason == REASON_CHAIN_BRANCH
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# Valid unchanged state and changed dependencies
# ---------------------------------------------------------------------------


def test_valid_unchanged_state_predicts_skip_and_full_assessment_still_runs(tmp_path):
    database, engine = _engine_setup(tmp_path, "shadow-valid.sqlite3")
    try:
        with engine.begin() as connection:
            vulnerability_id = _seed_ubuntu_vulnerability(
                connection, cve_id="CVE-2026-93101", external_id="oval:1"
            )
        _set_inventory(engine, nginx_version="1.2.5")

        first = _run_phase(engine, [vulnerability_id])
        assert first.persisted_assessments == 1

        snapshot_id = _snapshot_id(engine)
        connection = engine.connect()
        try:
            result = ShadowAssessmentValidator().validate(
                connection,
                vulnerability_id=vulnerability_id,
                inventory_snapshot_id=snapshot_id,
            )
        finally:
            connection.close()
        assert result.decision == SHADOW_DECISION_SKIP_UNCHANGED
        assert result.reasons == ()
        assert result.chain_head_assessment_id is not None
        assert result.receipt_id is not None
        assert result.semantics_match is True
        assert result.changed_owners == ()
        # Proven equal: the skip path reports the receipt digest as current.
        assert result.current_manifest_digest == result.receipt_manifest_digest
        assert result.validation_duration_ms >= 0.0

        # The shadow prediction changed nothing: the full Assessment path
        # still runs and is a fingerprint no-op.
        second = _run_phase(engine, [vulnerability_id])
        assert second.persisted_assessments == 0
        assert second.unchanged_assessments == 1
        with engine.connect() as connection:
            receipt_count = connection.execute(
                text("SELECT COUNT(*) FROM assessment_state_receipt")
            ).scalar_one()
        assert receipt_count == 1
    finally:
        engine.dispose()


def test_changed_dependency_via_new_identifier_invalidates_receipt(tmp_path):
    database, engine = _engine_setup(tmp_path, "shadow-changed-identifier.sqlite3")
    try:
        with engine.begin() as connection:
            vulnerability_id = _seed_ubuntu_vulnerability(
                connection, cve_id="CVE-2026-93111", external_id="oval:1"
            )
        _set_inventory(engine, nginx_version="1.2.5")
        _run_phase(engine, [vulnerability_id])

        _add_identifier(engine, vulnerability_id, "CVE-2026-93112")

        snapshot_id = _snapshot_id(engine)
        connection = engine.connect()
        try:
            result = ShadowAssessmentValidator().validate(
                connection,
                vulnerability_id=vulnerability_id,
                inventory_snapshot_id=snapshot_id,
            )
        finally:
            connection.close()
        assert result.decision == SHADOW_DECISION_ASSESS_DEPENDENCIES_CHANGED
        assert result.reasons == (REASON_STATE_MANIFEST_CHANGED,)
        assert any(
            change.owner_type == "vulnerability"
            and change.recorded_version is not None
            and change.current_version == change.recorded_version + 1
            for change in result.changed_owners
        )
        # The rebuilt current digest differs from the recorded one.
        assert result.current_manifest_digest is not None
        assert result.current_manifest_digest != result.receipt_manifest_digest
    finally:
        engine.dispose()


def test_changed_dependency_via_new_claim_invalidates_receipt(tmp_path):
    database, engine = _engine_setup(tmp_path, "shadow-changed-claim.sqlite3")
    try:
        with engine.begin() as connection:
            vulnerability_id, identifier_id = _seed_vulnerability(
                connection, cve_id="CVE-2026-93121"
            )
            record_id, revision_id, *_ = _seed_record(
                connection,
                source_code=SOURCE_CODE,
                vulnerability_id=vulnerability_id,
                identifier_id=identifier_id,
                external_id="oval:1",
            )
            extraction_id = _seed_extraction(
                connection,
                record_id=record_id,
                revision_id=revision_id,
                extractor_code=UBUNTU_EXTRACTOR,
                claims_count=1,
            )
            _seed_ubuntu_claims(
                connection,
                vulnerability_id=vulnerability_id,
                record_id=record_id,
                revision_id=revision_id,
                extraction_id=extraction_id,
                products=["nginx"],
            )
        _set_inventory(engine, nginx_version="1.2.5")
        _run_phase(engine, [vulnerability_id])

        # A new in-scope claim on the existing extraction.
        _add_claim(
            engine,
            vulnerability_id=vulnerability_id,
            record_id=record_id,
            revision_id=revision_id,
            extraction_id=extraction_id,
            locator="/packages/99",
        )

        snapshot_id = _snapshot_id(engine)
        connection = engine.connect()
        try:
            result = ShadowAssessmentValidator().validate(
                connection,
                vulnerability_id=vulnerability_id,
                inventory_snapshot_id=snapshot_id,
            )
        finally:
            connection.close()
        assert result.decision == SHADOW_DECISION_ASSESS_DEPENDENCIES_CHANGED
        assert any(
            change.owner_type == "source_record" for change in result.changed_owners
        )
    finally:
        engine.dispose()


def test_new_inventory_snapshot_scope_has_no_receipt(tmp_path):
    database, engine = _engine_setup(tmp_path, "shadow-new-snapshot.sqlite3")
    try:
        with engine.begin() as connection:
            vulnerability_id = _seed_ubuntu_vulnerability(
                connection, cve_id="CVE-2026-93131", external_id="oval:1"
            )
        _set_inventory(engine, nginx_version="1.2.5")
        _run_phase(engine, [vulnerability_id])
        old_snapshot = _snapshot_id(engine)

        # A second sealing produces a new snapshot: the assessment scope
        # changed, so the old receipt cannot predict a skip for the new one.
        _set_inventory(engine, nginx_version="1.2.6")
        new_snapshot = _snapshot_id(engine)
        assert new_snapshot != old_snapshot

        result = _validate(
            engine,
            vulnerability_id=vulnerability_id,
            inventory_snapshot_id=new_snapshot,
        )
        assert result.decision == SHADOW_DECISION_ASSESS_NO_RECEIPT
        assert result.reasons == (REASON_NO_ASSESSMENT_FOR_SCOPE,)
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# Invalid receipt state
# ---------------------------------------------------------------------------


def _seeded_with_legacy_assessment(tmp_path, name, cve_id):
    database, engine = _engine_setup(tmp_path, name)
    with engine.begin() as connection:
        vulnerability_id, _ = _seed_vulnerability(connection, cve_id=cve_id)
    _set_inventory(engine, nginx_version="1.2.5")
    return database, engine, vulnerability_id, _snapshot_id(engine)


def test_missing_receipt_is_never_a_skip(tmp_path):
    database, engine, vulnerability_id, snapshot_id = _seeded_with_legacy_assessment(
        tmp_path, "shadow-missing-receipt.sqlite3", "CVE-2026-93201"
    )
    try:
        with engine.begin() as connection:
            _insert_assessment(
                connection,
                vulnerability_id=vulnerability_id,
                snapshot_id=snapshot_id,
            )
        result = _validate(engine, vulnerability_id=vulnerability_id, inventory_snapshot_id=snapshot_id)
        assert result.decision == SHADOW_DECISION_ASSESS_NO_RECEIPT
        assert result.reasons == (REASON_CHAIN_HEAD_HAS_NO_RECEIPT,)
        assert result.decision in SHADOW_ASSESS_DECISIONS
    finally:
        engine.dispose()


def test_unsupported_schema_version_is_invalid(tmp_path):
    database, engine, vulnerability_id, snapshot_id = _seeded_with_legacy_assessment(
        tmp_path, "shadow-schema.sqlite3", "CVE-2026-93211"
    )
    try:
        with engine.begin() as connection:
            assessment_id = _insert_assessment(
                connection,
                vulnerability_id=vulnerability_id,
                snapshot_id=snapshot_id,
            )
            manifest_json, manifest_digest = _current_manifest(
                connection, vulnerability_id=vulnerability_id, snapshot_id=snapshot_id
            )
            _insert_receipt(
                connection,
                assessment_id=assessment_id,
                vulnerability_id=vulnerability_id,
                snapshot_id=snapshot_id,
                semantics_digest=get_semantics_identity(),
                manifest_json=manifest_json,
                manifest_digest=manifest_digest,
                schema_version="assessment-state-v999",
            )
        result = _validate(engine, vulnerability_id=vulnerability_id, inventory_snapshot_id=snapshot_id)
        assert result.decision == SHADOW_DECISION_ASSESS_INVALID_RECEIPT
        assert REASON_UNSUPPORTED_SCHEMA_VERSION in result.reasons
    finally:
        engine.dispose()


def test_malformed_manifest_json_is_invalid(tmp_path):
    database, engine, vulnerability_id, snapshot_id = _seeded_with_legacy_assessment(
        tmp_path, "shadow-manifest-json.sqlite3", "CVE-2026-93221"
    )
    try:
        with engine.begin() as connection:
            assessment_id = _insert_assessment(
                connection,
                vulnerability_id=vulnerability_id,
                snapshot_id=snapshot_id,
            )
            _insert_receipt(
                connection,
                assessment_id=assessment_id,
                vulnerability_id=vulnerability_id,
                snapshot_id=snapshot_id,
                semantics_digest=get_semantics_identity(),
                manifest_json="not json at all",
                manifest_digest="b" * 64,
            )
        result = _validate(engine, vulnerability_id=vulnerability_id, inventory_snapshot_id=snapshot_id)
        assert result.decision == SHADOW_DECISION_ASSESS_INVALID_RECEIPT
        assert REASON_MANIFEST_NOT_JSON in result.reasons
    finally:
        engine.dispose()


def test_incorrect_manifest_digest_is_invalid(tmp_path):
    database, engine, vulnerability_id, snapshot_id = _seeded_with_legacy_assessment(
        tmp_path, "shadow-digest.sqlite3", "CVE-2026-93231"
    )
    try:
        with engine.begin() as connection:
            assessment_id = _insert_assessment(
                connection,
                vulnerability_id=vulnerability_id,
                snapshot_id=snapshot_id,
            )
            manifest_json, _ = _current_manifest(
                connection, vulnerability_id=vulnerability_id, snapshot_id=snapshot_id
            )
            # A well-formed but wrong digest: internally plausible, never trusted.
            _insert_receipt(
                connection,
                assessment_id=assessment_id,
                vulnerability_id=vulnerability_id,
                snapshot_id=snapshot_id,
                semantics_digest=get_semantics_identity(),
                manifest_json=manifest_json,
                manifest_digest="f" * 64,
            )
        result = _validate(engine, vulnerability_id=vulnerability_id, inventory_snapshot_id=snapshot_id)
        assert result.decision == SHADOW_DECISION_ASSESS_INVALID_RECEIPT
        assert REASON_MANIFEST_DIGEST_MISMATCH in result.reasons
    finally:
        engine.dispose()


def _receipt_with_payload(connection, *, assessment_id, vulnerability_id, snapshot_id, payload):
    manifest_digest = CanonicalJSON.digest(payload)
    return _insert_receipt(
        connection,
        assessment_id=assessment_id,
        vulnerability_id=vulnerability_id,
        snapshot_id=snapshot_id,
        semantics_digest=get_semantics_identity(),
        manifest_json=CanonicalJSON.dumps(payload),
        manifest_digest=manifest_digest,
    )


def test_unsupported_manifest_scheme_is_invalid(tmp_path):
    database, engine, vulnerability_id, snapshot_id = _seeded_with_legacy_assessment(
        tmp_path, "shadow-scheme.sqlite3", "CVE-2026-93241"
    )
    try:
        with engine.begin() as connection:
            assessment_id = _insert_assessment(
                connection,
                vulnerability_id=vulnerability_id,
                snapshot_id=snapshot_id,
            )
            _receipt_with_payload(
                connection,
                assessment_id=assessment_id,
                vulnerability_id=vulnerability_id,
                snapshot_id=snapshot_id,
                payload={
                    "scheme": "sa-assessment-state-manifest-v0",
                    "vulnerability_id": vulnerability_id,
                    "inventory_snapshot_id": snapshot_id,
                    "owners": [],
                },
            )
        result = _validate(engine, vulnerability_id=vulnerability_id, inventory_snapshot_id=snapshot_id)
        assert result.decision == SHADOW_DECISION_ASSESS_INVALID_RECEIPT
        assert REASON_UNSUPPORTED_MANIFEST_SCHEME in result.reasons
    finally:
        engine.dispose()


def test_manifest_payload_scope_mismatch_is_invalid(tmp_path):
    database, engine, vulnerability_id, snapshot_id = _seeded_with_legacy_assessment(
        tmp_path, "shadow-payload-scope.sqlite3", "CVE-2026-93251"
    )
    try:
        with engine.begin() as connection:
            other_vulnerability_id, _ = _seed_vulnerability(
                connection, cve_id="CVE-2026-93252"
            )
            assessment_id = _insert_assessment(
                connection,
                vulnerability_id=vulnerability_id,
                snapshot_id=snapshot_id,
            )
            # Self-consistent digest, wrong scope inside the payload: the
            # receipt columns match (trigger-enforced) but the manifest does
            # not describe this scope.
            _receipt_with_payload(
                connection,
                assessment_id=assessment_id,
                vulnerability_id=vulnerability_id,
                snapshot_id=snapshot_id,
                payload={
                    "scheme": ASSESSMENT_STATE_MANIFEST_SCHEME,
                    "vulnerability_id": other_vulnerability_id,
                    "inventory_snapshot_id": snapshot_id,
                    "owners": [],
                },
            )
        result = _validate(engine, vulnerability_id=vulnerability_id, inventory_snapshot_id=snapshot_id)
        assert result.decision == SHADOW_DECISION_ASSESS_INVALID_RECEIPT
        assert REASON_SCOPE_MISMATCH in result.reasons
    finally:
        engine.dispose()


def test_malformed_manifest_owners_are_invalid(tmp_path):
    database, engine, vulnerability_id, snapshot_id = _seeded_with_legacy_assessment(
        tmp_path, "shadow-owners.sqlite3", "CVE-2026-93261"
    )
    try:
        with engine.begin() as connection:
            assessment_id = _insert_assessment(
                connection,
                vulnerability_id=vulnerability_id,
                snapshot_id=snapshot_id,
            )
            _receipt_with_payload(
                connection,
                assessment_id=assessment_id,
                vulnerability_id=vulnerability_id,
                snapshot_id=snapshot_id,
                payload={
                    "scheme": ASSESSMENT_STATE_MANIFEST_SCHEME,
                    "vulnerability_id": vulnerability_id,
                    "inventory_snapshot_id": snapshot_id,
                    "owners": [{"owner_type": "vulnerability"}],
                },
            )
        result = _validate(engine, vulnerability_id=vulnerability_id, inventory_snapshot_id=snapshot_id)
        assert result.decision == SHADOW_DECISION_ASSESS_INVALID_RECEIPT
        assert REASON_MANIFEST_OWNERS_MALFORMED in result.reasons
    finally:
        engine.dispose()


def test_missing_state_version_row_is_incomplete_state(tmp_path):
    database, engine = _engine_setup(tmp_path, "shadow-incomplete.sqlite3")
    try:
        with engine.begin() as connection:
            vulnerability_id = _seed_ubuntu_vulnerability(
                connection, cve_id="CVE-2026-93271", external_id="oval:1"
            )
        _set_inventory(engine, nginx_version="1.2.5")
        _run_phase(engine, [vulnerability_id])

        with engine.begin() as connection:
            connection.execute(
                text(
                    "DELETE FROM assessment_state_version "
                    "WHERE owner_type = 'vulnerability' AND owner_id = :id"
                ),
                {"id": vulnerability_id},
            )

        snapshot_id = _snapshot_id(engine)
        result = _validate(engine, vulnerability_id=vulnerability_id, inventory_snapshot_id=snapshot_id)
        assert result.decision == SHADOW_DECISION_ASSESS_INCOMPLETE_STATE
        assert result.reasons == (REASON_SCOPE_UNAVAILABLE,)
        assert result.decision in SHADOW_ASSESS_DECISIONS
    finally:
        engine.dispose()


def test_multiple_receipt_defects_report_reasons_in_stable_order(tmp_path):
    database, engine = _engine_setup(tmp_path, "shadow-order.sqlite3")
    try:
        with engine.begin() as connection:
            vulnerability_id = _seed_ubuntu_vulnerability(
                connection, cve_id="CVE-2026-93281", external_id="oval:81"
            )
        _set_inventory(engine, nginx_version="1.2.5")
        _run_phase(engine, [vulnerability_id])
        snapshot_id = _snapshot_id(engine)

        with engine.begin() as connection:
            connection.exec_driver_sql(
                "DROP TRIGGER assessment_state_receipt_no_update"
            )
            connection.execute(
                text(
                    "UPDATE assessment_state_receipt SET "
                    "schema_version = 'other-schema', "
                    "semantics_digest = :semantics, "
                    "manifest_json = :manifest, "
                    "manifest_digest = :digest"
                ),
                {
                    "semantics": "0" * 64,
                    "manifest": (
                        '{"inventory_snapshot_id": %d, '
                        '"owners": [{"owner_type": "vulnerability"}], '
                        '"scheme": "other-scheme", "vulnerability_id": %d}'
                        % (snapshot_id, vulnerability_id + 100000)
                    ),
                    "digest": "f" * 64,
                },
            )

        result = _validate(
            engine,
            vulnerability_id=vulnerability_id,
            inventory_snapshot_id=snapshot_id,
        )
        assert result.decision == SHADOW_DECISION_ASSESS_INVALID_RECEIPT
        assert result.reasons == (
            REASON_UNSUPPORTED_SCHEMA_VERSION,
            REASON_UNSUPPORTED_MANIFEST_SCHEME,
            REASON_SCOPE_MISMATCH,
            REASON_MANIFEST_OWNERS_MALFORMED,
            REASON_MANIFEST_DIGEST_MISMATCH,
        )
    finally:
        engine.dispose()


def test_semantics_change_takes_precedence_over_dependency_drift(tmp_path):
    database, engine = _engine_setup(tmp_path, "shadow-precedence.sqlite3")
    try:
        with engine.begin() as connection:
            vulnerability_id = _seed_ubuntu_vulnerability(
                connection, cve_id="CVE-2026-93291", external_id="oval:91"
            )
        _set_inventory(engine, nginx_version="1.2.5")
        _run_phase(engine, [vulnerability_id])
        snapshot_id = _snapshot_id(engine)

        with engine.begin() as connection:
            connection.exec_driver_sql(
                "DROP TRIGGER assessment_state_receipt_no_update"
            )
            connection.execute(
                text(
                    "UPDATE assessment_state_receipt SET semantics_digest = :stale"
                ),
                {"stale": STALE_SEMANTICS_DIGEST},
            )
        with engine.begin() as connection:
            connection.execute(
                text(
                    "UPDATE vulnerability SET updated_at = :now WHERE id = :id"
                ),
                {"now": "2026-02-04T00:00:00.123456Z", "id": vulnerability_id},
            )

        result = _validate(
            engine,
            vulnerability_id=vulnerability_id,
            inventory_snapshot_id=snapshot_id,
        )
        assert result.decision == SHADOW_DECISION_ASSESS_SEMANTICS_CHANGED
        assert result.reasons == (REASON_SEMANTICS_IDENTITY_CHANGED,)
        assert result.semantics_match is False
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# Semantics identity: stale digest never skips; transition to current identity
# ---------------------------------------------------------------------------


def test_semantics_transition_from_stale_to_current_identity(tmp_path):
    """A stale semantics receipt forces an Assessment; the new receipt is current.

    Covers the full transition: stale identity -> SEMANTICS_CHANGED (even
    though dependencies have not changed, so a stale digest can never cause
    a skip) -> the full Assessment executes and persists -> the newly
    persisted receipt carries the current semantics identity -> the shadow
    then predicts a skip for the new head.
    """
    database, engine = _engine_setup(tmp_path, "shadow-semantics-transition.sqlite3")
    try:
        with engine.begin() as connection:
            vulnerability_id, identifier_id = _seed_vulnerability(
                connection, cve_id="CVE-2026-93301"
            )
            record_id, revision_id, *_ = _seed_record(
                connection,
                source_code=SOURCE_CODE,
                vulnerability_id=vulnerability_id,
                identifier_id=identifier_id,
                external_id="oval:1",
            )
            extraction_id = _seed_extraction(
                connection,
                record_id=record_id,
                revision_id=revision_id,
                extractor_code=UBUNTU_EXTRACTOR,
                claims_count=1,
            )
            _seed_ubuntu_claims(
                connection,
                vulnerability_id=vulnerability_id,
                record_id=record_id,
                revision_id=revision_id,
                extraction_id=extraction_id,
                products=["nginx"],
            )
        _set_inventory(engine, nginx_version="1.2.5")
        snapshot_id = _snapshot_id(engine)

        # Step 1-3: a legacy chain head (no receipt of its own) plus a receipt
        # with a stale semantics digest over a manifest that matches the
        # current state (dependencies unchanged).
        with engine.begin() as connection:
            legacy_id = _insert_assessment(
                connection,
                vulnerability_id=vulnerability_id,
                snapshot_id=snapshot_id,
                evaluated_at="2026-02-03T04:00:00.000000Z",
            )
            manifest_json, manifest_digest = _current_manifest(
                connection, vulnerability_id=vulnerability_id, snapshot_id=snapshot_id
            )
            _insert_receipt(
                connection,
                assessment_id=legacy_id,
                vulnerability_id=vulnerability_id,
                snapshot_id=snapshot_id,
                semantics_digest=STALE_SEMANTICS_DIGEST,
                manifest_json=manifest_json,
                manifest_digest=manifest_digest,
            )

        connection = engine.connect()
        try:
            stale = ShadowAssessmentValidator().validate(
                connection,
                vulnerability_id=vulnerability_id,
                inventory_snapshot_id=snapshot_id,
            )
        finally:
            connection.close()
        # Dependencies have not changed: the manifest matches exactly.
        assert stale.changed_owners == ()
        assert stale.semantics_match is False
        # ... and yet a stale semantics digest can never produce a skip.
        assert stale.decision == SHADOW_DECISION_ASSESS_SEMANTICS_CHANGED
        assert stale.reasons == (REASON_SEMANTICS_IDENTITY_CHANGED,)
        assert stale.decision != SHADOW_DECISION_SKIP_UNCHANGED

        # Steps 4-5: run the full Assessment. It executes and persists: the
        # computed input fingerprint differs from the synthetic legacy
        # assessment's fingerprint, so the fingerprint gate cannot skip.
        second = _run_phase(engine, [vulnerability_id])
        assert second.persisted_assessments == 1
        assert second.unchanged_assessments == 0

        # Step 6: the newly persisted receipt uses the current identity and
        # the shadow now predicts a skip for the new chain head.
        with engine.connect() as connection:
            receipts = connection.execute(
                text(
                    "SELECT assessment_id, semantics_digest FROM assessment_state_receipt "
                    "ORDER BY id"
                )
            ).all()
        assert len(receipts) == 2
        new_receipt = receipts[-1]
        assert new_receipt[1] == get_semantics_identity()

        connection = engine.connect()
        try:
            current = ShadowAssessmentValidator().validate(
                connection,
                vulnerability_id=vulnerability_id,
                inventory_snapshot_id=snapshot_id,
            )
        finally:
            connection.close()
        assert current.decision == SHADOW_DECISION_SKIP_UNCHANGED
        assert current.receipt_id is not None
    finally:
        engine.dispose()


def test_semantics_identity_computation_failure_fails_closed(tmp_path, monkeypatch):
    database, engine = _engine_setup(tmp_path, "shadow-semantics-error.sqlite3")
    try:
        with engine.begin() as connection:
            vulnerability_id = _seed_ubuntu_vulnerability(
                connection, cve_id="CVE-2026-93311", external_id="oval:1"
            )
        _set_inventory(engine, nginx_version="1.2.5")
        _run_phase(engine, [vulnerability_id])

        def _boom():
            raise AssessmentSemanticsError("source tree unavailable")

        monkeypatch.setattr(shadow_module, "get_semantics_identity", _boom)
        snapshot_id = _snapshot_id(engine)
        result = _validate(engine, vulnerability_id=vulnerability_id, inventory_snapshot_id=snapshot_id)
        assert result.decision == SHADOW_DECISION_ASSESS_VALIDATION_ERROR
        assert result.reasons == (REASON_SHADOW_VALIDATION_ERROR,)
        assert result.decision in SHADOW_ASSESS_DECISIONS
    finally:
        engine.dispose()


class _RaisingReceiptService:
    """Receipt service stub whose operations fail (fail-closed proof)."""

    def build_manifest(self, connection, *, vulnerability_id, inventory_snapshot_id):
        raise RuntimeError("manifest build failed")

    def validate_receipt(self, connection, receipt):
        raise RuntimeError("validation failed")


def test_receipt_service_failure_fails_closed(tmp_path):
    database, engine = _engine_setup(tmp_path, "shadow-service-error.sqlite3")
    try:
        with engine.begin() as connection:
            vulnerability_id = _seed_ubuntu_vulnerability(
                connection, cve_id="CVE-2026-93321", external_id="oval:1"
            )
        _set_inventory(engine, nginx_version="1.2.5")
        _run_phase(engine, [vulnerability_id])

        validator = ShadowAssessmentValidator(receipt_service=_RaisingReceiptService())
        snapshot_id = _snapshot_id(engine)
        with engine.connect() as connection:
            result = validator.validate(
                connection,
                vulnerability_id=vulnerability_id,
                inventory_snapshot_id=snapshot_id,
            )
        assert result.decision == SHADOW_DECISION_ASSESS_VALIDATION_ERROR
        assert result.decision != SHADOW_DECISION_SKIP_UNCHANGED
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# Supersede chains: the head's receipt is the one that counts
# ---------------------------------------------------------------------------


def test_supersede_chain_uses_the_head_receipt(tmp_path):
    database, engine = _engine_setup(tmp_path, "shadow-chain-receipts.sqlite3")
    try:
        _set_inventory(engine, nginx_version="1.2.5")
        with engine.begin() as connection:
            vulnerability_id, _ = _seed_vulnerability(connection, cve_id="CVE-2026-93331")
            snapshot_id = _sealed_snapshot_id(connection)
            first = _insert_assessment(
                connection,
                vulnerability_id=vulnerability_id,
                snapshot_id=snapshot_id,
                evaluated_at="2026-02-03T04:00:00.000000Z",
            )
            second = _insert_assessment(
                connection,
                vulnerability_id=vulnerability_id,
                snapshot_id=snapshot_id,
                supersedes=first,
                evaluated_at=NOW,
            )
            manifest_json, manifest_digest = _current_manifest(
                connection, vulnerability_id=vulnerability_id, snapshot_id=snapshot_id
            )
            # The predecessor's receipt is corrupt; the head's is valid and
            # current. The decision must follow the head.
            _insert_receipt(
                connection,
                assessment_id=first,
                vulnerability_id=vulnerability_id,
                snapshot_id=snapshot_id,
                semantics_digest=get_semantics_identity(),
                manifest_json=manifest_json,
                manifest_digest="f" * 64,
            )
            _insert_receipt(
                connection,
                assessment_id=second,
                vulnerability_id=vulnerability_id,
                snapshot_id=snapshot_id,
                semantics_digest=get_semantics_identity(),
                manifest_json=manifest_json,
                manifest_digest=manifest_digest,
            )

        result = _validate(engine, vulnerability_id=vulnerability_id, inventory_snapshot_id=snapshot_id)
        assert result.decision == SHADOW_DECISION_SKIP_UNCHANGED
        assert result.chain_head_assessment_id == second
        # The head's receipt id, not the corrupt predecessor's.
        with engine.connect() as connection:
            head_receipt_id = connection.execute(
                text(
                    "SELECT id FROM assessment_state_receipt WHERE assessment_id = :id"
                ),
                {"id": second},
            ).scalar_one()
        assert result.receipt_id == head_receipt_id
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# Transaction and concurrency behavior
# ---------------------------------------------------------------------------


def test_shadow_decision_is_stable_in_transaction_and_sees_committed_changes(
    tmp_path,
):
    database, engine = _engine_setup(tmp_path, "shadow-concurrency.sqlite3")
    try:
        with engine.begin() as connection:
            vulnerability_id = _seed_ubuntu_vulnerability(
                connection, cve_id="CVE-2026-93341", external_id="oval:1"
            )
        _set_inventory(engine, nginx_version="1.2.5")
        _run_phase(engine, [vulnerability_id])
        snapshot_id = _snapshot_id(engine)

        # A zero-timeout writer simulates the concurrent sync connection.
        writer_engine = create_engine(
            URL.create("sqlite", database=str(database)),
            connect_args={"timeout": 0},
        )
        try:
            locked = engine.connect()
            locked.exec_driver_sql("BEGIN IMMEDIATE")
            try:
                # Inside the transaction the decision sees the stable state.
                stable = ShadowAssessmentValidator().validate(
                    locked,
                    vulnerability_id=vulnerability_id,
                    inventory_snapshot_id=snapshot_id,
                )
                assert stable.decision == SHADOW_DECISION_SKIP_UNCHANGED

                # The concurrent writer cannot commit while the transaction
                # holds the write lock.
                with pytest.raises(OperationalError):
                    with writer_engine.begin() as writer:
                        writer.execute(
                            text(
                                "INSERT INTO vulnerability_identifier "
                                "(vulnerability_id, namespace, value, created_at) "
                                "VALUES (:vulnerability, 'cve', 'CVE-2026-93342', :now)"
                            ),
                            {"vulnerability": vulnerability_id, "now": NOW},
                        )
            finally:
                locked.rollback()
                locked.close()

            # After commit, the applied change is visible to a fresh
            # validation.
            with writer_engine.begin() as writer:
                writer.execute(
                    text(
                        "INSERT INTO vulnerability_identifier "
                        "(vulnerability_id, namespace, value, created_at) "
                        "VALUES (:vulnerability, 'cve', 'CVE-2026-93342', :now)"
                    ),
                    {"vulnerability": vulnerability_id, "now": NOW},
                )

            changed = _validate(engine, vulnerability_id=vulnerability_id, inventory_snapshot_id=snapshot_id)
            assert changed.decision == SHADOW_DECISION_ASSESS_DEPENDENCIES_CHANGED
        finally:
            writer_engine.dispose()
    finally:
        engine.dispose()