#!/usr/bin/env python3
"""Opt-in benchmark for the Stage 1 state-version/synchronization overhead.

This script is deliberately standalone and is not collected by pytest. It
builds a temporary, migrated SQLite database with the deterministic synthetic
Ubuntu dataset from ``benchmark_assessment.py``, then measures the cost of
the migration ``0019_assessment_state_receipts`` machinery by comparing
identical databases with the state-version triggers enabled versus dropped
(``DROP TRIGGER`` on every ``astate_*`` / ``assessment_state_receipt_*``
trigger; the version/receipt tables and their rows stay intact):

* ``sync``: an identical sync-style incremental write workload (new
  vulnerabilities with identifiers, source records, revisions, extractions,
  claims and correlations) against both variants. This isolates the trigger
  maintenance cost on synchronization writes.
* ``assess``: the real post-sync Ubuntu Assessment phase against both
  variants (empty Assessment tables, so every candidate evaluates and
  persists). Both variants write receipts, so the delta is the trigger
  overhead during the assessment phase; the absolute receipt cost is covered
  by the ``receipt`` scenario.
* ``receipt``: direct per-candidate measurement of state-manifest building
  and receipt insertion, which the A/B scenarios cannot isolate because both
  variants pay the same receipt cost.

The script only accepts databases inside a temporary directory it creates. It
never reads a production database path from the environment, never makes HTTP
or Telegram calls, and never invokes the Outbox dispatcher.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
SCRIPTS_DIR = Path(__file__).resolve().parent
for _path in (str(SRC_DIR), str(SCRIPTS_DIR)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

import benchmark_assessment as base  # noqa: E402

TEMP_PREFIX = base.TEMP_PREFIX

DEFAULT_CANDIDATES = 2000
DEFAULT_CLAIMS = 23000
DEFAULT_SYNC_WRITES = 2000
DEFAULT_SEED = base.DEFAULT_SEED
DEFAULT_AFFECTED_SHARE = base.DEFAULT_AFFECTED_SHARE
DEFAULT_NOT_AFFECTED_SHARE = base.DEFAULT_NOT_AFFECTED_SHARE

COUNTED_WORKLOAD_TABLES = (
    "vulnerability",
    "vulnerability_identifier",
    "source_record",
    "source_record_revision",
    "affected_product_extraction",
    "affected_product_claim",
    "vulnerability_source_record",
)


def _drop_state_triggers(database_path: Path) -> int:
    """Drop every Stage 1 state trigger, keeping tables and rows intact."""
    connection = sqlite3.connect(str(database_path))
    try:
        names = [
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'trigger' "
                "AND (name LIKE 'astate\\_%' ESCAPE '\\' "
                "OR name LIKE 'assessment_state_receipt\\_%' ESCAPE '\\')"
            )
        ]
        for name in names:
            connection.execute("DROP TRIGGER {}".format(name))
        connection.commit()
        return len(names)
    finally:
        connection.close()


def _sync_workload_main(args: argparse.Namespace) -> int:
    """Insert one sync-style incremental batch and time it (worker mode)."""
    temp_root = base._assert_temp_root(Path(args.temp_root))
    database_path = base._assert_db_inside_temp_root(temp_root, Path(args.worker_db))

    from sqlalchemy import func, select

    from security_agent.db import create_sqlite_engine
    from security_agent.sources.models import (
        Source,
        SourceRecord,
        SourceRecordRevision,
    )
    from security_agent.vulnerability.models import (
        AffectedProductClaim,
        AffectedProductExtraction,
        Vulnerability,
        VulnerabilityIdentifier,
        VulnerabilitySourceRecord,
    )

    UBUNTU_SOURCE_CODE = base.UBUNTU_SOURCE_CODE
    UBUNTU_EXTRACTOR_CODE = base.UBUNTU_EXTRACTOR_CODE
    UBUNTU_EXTRACTOR_VERSION = base.UBUNTU_EXTRACTOR_VERSION
    UBUNTU_ECOSYSTEM = base.UBUNTU_ECOSYSTEM
    NOW = base.NOW

    engine = create_sqlite_engine(database_path)
    try:
        with engine.connect() as connection:
            source_id = connection.execute(
                select(Source.id).where(Source.code == UBUNTU_SOURCE_CODE)
            ).scalar_one()
            start_index = int(
                connection.execute(
                    select(func.max(Vulnerability.__table__.c.id))
                ).scalar_one()
                or 0
            )

        writes = args.sync_writes
        claims_per_candidate = max(1, args.claims // max(1, args.candidates))
        started = time.perf_counter()
        with engine.begin() as connection:
            for offset in range(1, writes + 1):
                index = start_index + offset
                connection.execute(
                    Vulnerability.__table__.insert().values(
                        id=index, created_at=NOW, updated_at=NOW
                    )
                )
                connection.execute(
                    VulnerabilityIdentifier.__table__.insert().values(
                        id=index,
                        vulnerability_id=index,
                        namespace="cve",
                        value="CVE-2027-{:05d}".format(index),
                        created_at=NOW,
                    )
                )
                connection.execute(
                    SourceRecord.__table__.insert().values(
                        id=index,
                        source_id=source_id,
                        external_record_id="oval:com.ubuntu.resolute:def:workload-{}".format(
                            index
                        ),
                        created_at=NOW,
                    )
                )
                connection.execute(
                    SourceRecordRevision.__table__.insert().values(
                        id=index,
                        source_record_id=index,
                        source_run_id=1,
                        source_id=source_id,
                        revision_number=1,
                        content_hash="0" * 64,
                        hash_scheme="json-canonical-v1",
                        payload_json=json.dumps(
                            {"definition": index}, separators=(",", ":")
                        ),
                        observed_at=NOW,
                    )
                )
                connection.execute(
                    AffectedProductExtraction.__table__.insert().values(
                        id=index,
                        source_record_id=index,
                        source_record_revision_id=index,
                        extractor_code=UBUNTU_EXTRACTOR_CODE,
                        extractor_version=UBUNTU_EXTRACTOR_VERSION,
                        status="completed",
                        claims_count=claims_per_candidate,
                        completed_at=NOW,
                        created_at=NOW,
                    )
                )
                for claim_index in range(claims_per_candidate):
                    connection.execute(
                        AffectedProductClaim.__table__.insert().values(
                            vulnerability_id=index,
                            source_record_id=index,
                            source_record_revision_id=index,
                            extraction_id=index,
                            vendor="Canonical",
                            product="nginx" if claim_index == 0 else "nginx-common",
                            vulnerable=1,
                            cpe_2_3=None,
                            ecosystem=UBUNTU_ECOSYSTEM,
                            package_identifier=None,
                            version_scheme="dpkg",
                            version_expression=None,
                            lower_version=None,
                            lower_inclusive=None,
                            upper_version="1.0.0",
                            upper_inclusive=0,
                            fixed_versions=None,
                            parser_status="parsed",
                            source_locator="/packages/{}".format(claim_index),
                            configuration_context={"source": "ubuntu_oval"},
                            created_at=NOW,
                        )
                    )
                connection.execute(
                    VulnerabilitySourceRecord.__table__.insert().values(
                        id=index,
                        vulnerability_id=index,
                        source_record_id=index,
                        source_record_revision_id=index,
                        vulnerability_identifier_id=index,
                        created_at=NOW,
                    )
                )
        elapsed = time.perf_counter() - started

        result = {
            "elapsed_seconds": elapsed,
            "writes": writes,
            "claims_per_candidate": claims_per_candidate,
            "rows_inserted_per_candidate": 7 + claims_per_candidate,
            "avg_seconds_per_write": elapsed / writes if writes else None,
        }
        output_path = base._assert_db_inside_temp_root(
            temp_root, Path(args.worker_output)
        )
        output_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
        return 0
    finally:
        engine.dispose()


def _receipt_main(args: argparse.Namespace) -> int:
    """Measure manifest building and receipt insertion per candidate."""
    temp_root = base._assert_temp_root(Path(args.temp_root))
    database_path = base._assert_db_inside_temp_root(temp_root, Path(args.worker_db))

    from sqlalchemy import insert, select
    from sqlalchemy import text as sa_text

    from security_agent.assessment.hashing import ASSESSMENT_HASH_SCHEME
    from security_agent.assessment.semantics_identity import get_semantics_identity
    from security_agent.assessment.state_receipts import (
        AssessmentStateReceiptService,
    )
    from security_agent.db import create_sqlite_engine
    from security_agent.inventory.models import InventorySnapshot, InventorySnapshotSeal
    from security_agent.vulnerability.models import Assessment

    engine = create_sqlite_engine(database_path)
    try:
        with engine.connect() as connection:
            # The latest sealed snapshot: the same scope the assessment phase pins.
            snapshot_id = connection.execute(
                select(InventorySnapshot.__table__.c.id)
                .join(
                    InventorySnapshotSeal.__table__,
                    InventorySnapshotSeal.__table__.c.snapshot_id
                    == InventorySnapshot.__table__.c.id,
                )
                .order_by(InventorySnapshot.__table__.c.id.desc())
                .limit(1)
            ).scalar_one()
            vulnerability_ids = [
                row[0]
                for row in connection.execute(
                    sa_text("SELECT id FROM vulnerability ORDER BY id")
                )
            ]

        # Untimed setup: one Assessment root per vulnerability so the receipt
        # foreign keys are satisfied. Everything below is rolled back.
        with engine.begin() as connection:
            for vulnerability_id in vulnerability_ids:
                connection.execute(
                    insert(Assessment.__table__).values(
                        vulnerability_id=vulnerability_id,
                        inventory_snapshot_id=snapshot_id,
                        status="unknown",
                        policy_version="policy-v1",
                        engine_version="engine-v1",
                        engine_build_ref=None,
                        input_fingerprint="a" * 64,
                        fingerprint_scheme=ASSESSMENT_HASH_SCHEME,
                        decision_trace={},
                        reason_code="insufficient_evidence",
                        summary="Benchmark receipt measurement.",
                        supersedes_assessment_id=None,
                        evaluated_at=base.NOW,
                    )
                )
        with engine.connect() as connection:
            assessment_ids = [
                row[0]
                for row in connection.execute(
                    sa_text("SELECT id FROM assessment ORDER BY id")
                )
            ]

        service = AssessmentStateReceiptService()
        semantics_digest = get_semantics_identity()

        manifest_started = time.perf_counter()
        connection = engine.connect()
        connection.exec_driver_sql("BEGIN IMMEDIATE")
        try:
            for vulnerability_id in vulnerability_ids:
                service.build_manifest(
                    connection,
                    vulnerability_id=vulnerability_id,
                    inventory_snapshot_id=snapshot_id,
                )
        finally:
            connection.rollback()
            connection.close()
        manifest_elapsed = time.perf_counter() - manifest_started

        combined_started = time.perf_counter()
        connection = engine.connect()
        connection.exec_driver_sql("BEGIN IMMEDIATE")
        try:
            for assessment_id, vulnerability_id in zip(
                assessment_ids, vulnerability_ids
            ):
                service.insert_receipt(
                    connection,
                    assessment_id=assessment_id,
                    vulnerability_id=vulnerability_id,
                    inventory_snapshot_id=snapshot_id,
                    semantics_digest=semantics_digest,
                )
        finally:
            connection.rollback()
            connection.close()
        combined_elapsed = time.perf_counter() - combined_started

        count = len(vulnerability_ids)
        result = {
            "receipts": count,
            "manifest_build_total_seconds": manifest_elapsed,
            "manifest_build_avg_seconds": manifest_elapsed / count if count else None,
            "manifest_and_insert_total_seconds": combined_elapsed,
            "manifest_and_insert_avg_seconds": combined_elapsed / count if count else None,
            "insert_only_avg_seconds": (
                (combined_elapsed - manifest_elapsed) / count if count else None
            ),
        }
        output_path = base._assert_db_inside_temp_root(
            temp_root, Path(args.worker_output)
        )
        output_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
        return 0
    finally:
        engine.dispose()


def _run_sync_worker(
    *, temp_root: Path, database_path: Path, sync_writes: int, claims: int,
    candidates: int, label: str,
) -> dict[str, Any]:
    output_path = temp_root / "result-{}.json".format(label)
    command = [
        sys.executable,
        str(Path(__file__).resolve()),
        "--_sync-worker",
        "--_temp-root",
        str(temp_root),
        "--_worker-db",
        str(database_path),
        "--_worker-output",
        str(output_path),
        "--sync-writes",
        str(sync_writes),
        "--claims",
        str(claims),
        "--candidates",
        str(candidates),
    ]
    completed = subprocess.run(
        command, capture_output=True, text=True, check=False
    )
    if completed.returncode != 0:
        raise RuntimeError(
            "Sync workload worker {} failed with exit code {}.\nstdout:\n{}\nstderr:\n{}".format(
                label, completed.returncode, completed.stdout, completed.stderr
            )
        )
    result = json.loads(output_path.read_text(encoding="utf-8"))
    output_path.unlink(missing_ok=True)
    return result


def _run_receipt_worker(
    *, temp_root: Path, database_path: Path, label: str
) -> dict[str, Any]:
    output_path = temp_root / "result-{}.json".format(label)
    command = [
        sys.executable,
        str(Path(__file__).resolve()),
        "--_receipt-worker",
        "--_temp-root",
        str(temp_root),
        "--_worker-db",
        str(database_path),
        "--_worker-output",
        str(output_path),
    ]
    completed = subprocess.run(
        command, capture_output=True, text=True, check=False
    )
    if completed.returncode != 0:
        raise RuntimeError(
            "Receipt worker {} failed with exit code {}.\nstdout:\n{}\nstderr:\n{}".format(
                label, completed.returncode, completed.stdout, completed.stderr
            )
        )
    result = json.loads(output_path.read_text(encoding="utf-8"))
    output_path.unlink(missing_ok=True)
    return result


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Opt-in benchmark of the Stage 1 state-version overhead on "
            "temporary SQLite databases: synchronization-write A/B, "
            "assessment-phase A/B and direct receipt-cost measurement."
        )
    )
    parser.add_argument(
        "--scenario",
        choices=("sync", "assess", "receipt", "all"),
        default="all",
        help="Scenario to run (default: all).",
    )
    parser.add_argument(
        "--candidates",
        type=int,
        default=DEFAULT_CANDIDATES,
        help="Number of seeded Ubuntu vulnerability candidates (default: 2000).",
    )
    parser.add_argument(
        "--claims",
        type=int,
        default=DEFAULT_CLAIMS,
        help="Total affected-product claims to seed (default: 23000).",
    )
    parser.add_argument(
        "--sync-writes",
        dest="sync_writes",
        type=int,
        default=DEFAULT_SYNC_WRITES,
        help="Incremental sync-style rows written per A/B variant (default: 2000).",
    )
    parser.add_argument(
        "--seed", type=int, default=DEFAULT_SEED, help="Deterministic dataset seed."
    )
    parser.add_argument(
        "--affected-share",
        type=float,
        default=DEFAULT_AFFECTED_SHARE,
    )
    parser.add_argument(
        "--not-affected-share",
        type=float,
        default=DEFAULT_NOT_AFFECTED_SHARE,
    )
    parser.add_argument(
        "--keep-db",
        action="store_true",
        help="Keep the temporary benchmark directory and databases after the run.",
    )
    parser.add_argument(
        "--json-output", type=Path, default=None, help="Optional JSON report path."
    )

    # Internal child-process arguments. Not part of the public interface.
    parser.add_argument("--_sync-worker", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--_receipt-worker", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--_temp-root", dest="temp_root", help=argparse.SUPPRESS)
    parser.add_argument("--_worker-db", dest="worker_db", help=argparse.SUPPRESS)
    parser.add_argument(
        "--_worker-output", dest="worker_output", help=argparse.SUPPRESS
    )
    return parser.parse_args(argv)


def _main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)

    if args._sync_worker:
        return _sync_workload_main(args)
    if args._receipt_worker:
        return _receipt_main(args)

    if args.candidates <= 0:
        raise SystemExit("--candidates must be positive.")
    if args.claims < args.candidates:
        raise SystemExit("--claims must be at least --candidates.")
    if args.sync_writes < 0:
        raise SystemExit("--sync-writes must not be negative.")
    if not 0.0 <= args.affected_share <= 1.0:
        raise SystemExit("--affected-share must be between 0 and 1.")
    if not 0.0 <= args.not_affected_share <= 1.0:
        raise SystemExit("--not-affected-share must be between 0 and 1.")
    if args.affected_share + args.not_affected_share > 1.0:
        raise SystemExit(
            "--affected-share plus --not-affected-share must not exceed 1.0."
        )

    scenarios = (
        ("sync", "assess", "receipt") if args.scenario == "all" else (args.scenario,)
    )

    temp_root = base._assert_temp_root(Path(tempfile.mkdtemp(prefix=TEMP_PREFIX)))
    try:
        base_db = temp_root / "base.sqlite3"
        print(
            "Building temporary seeded database ({} candidates, {} claims)...".format(
                args.candidates, args.claims
            )
        )
        seed_started = time.perf_counter()
        dataset = base._seed_base_database(
            base_db,
            candidates=args.candidates,
            claims=args.claims,
            seed=args.seed,
            affected_share=args.affected_share,
            not_affected_share=args.not_affected_share,
        )
        seed_elapsed = time.perf_counter() - seed_started
        dataset["seed_elapsed_seconds"] = seed_elapsed
        dataset["database_size_mib"] = base._mib(dataset["database_size_bytes"])

        report: dict[str, Any] = {
            "environment": base._environment_info(),
            "dataset": dataset,
            "temp_root": str(temp_root) if args.keep_db else None,
            "scenarios": {},
        }

        if "sync" in scenarios:
            print("\nScenario sync: incremental write workload, triggers on vs dropped...")
            sync_result: dict[str, Any] = {}
            for variant, drop in (("state_on", False), ("state_off", True)):
                variant_db = temp_root / "sync-{}.sqlite3".format(variant)
                shutil.copy2(base_db, variant_db)
                dropped = _drop_state_triggers(variant_db) if drop else 0
                sync_result[variant] = _run_sync_worker(
                    temp_root=temp_root,
                    database_path=variant_db,
                    sync_writes=args.sync_writes,
                    claims=args.claims,
                    candidates=args.candidates,
                    label="sync-{}".format(variant),
                )
                sync_result[variant]["triggers_dropped"] = dropped
            sync_result["delta_seconds"] = (
                sync_result["state_on"]["elapsed_seconds"]
                - sync_result["state_off"]["elapsed_seconds"]
            )
            sync_result["delta_percent"] = (
                100.0
                * sync_result["delta_seconds"]
                / sync_result["state_off"]["elapsed_seconds"]
                if sync_result["state_off"]["elapsed_seconds"]
                else None
            )
            report["scenarios"]["sync"] = sync_result

        if "assess" in scenarios:
            print("\nScenario assess: post-sync Assessment phase, triggers on vs dropped...")
            assess_result: dict[str, Any] = {}
            for variant, drop in (("state_on", False), ("state_off", True)):
                variant_db = temp_root / "assess-{}.sqlite3".format(variant)
                shutil.copy2(base_db, variant_db)
                dropped = _drop_state_triggers(variant_db) if drop else 0
                result = base._run_worker(
                    temp_root=temp_root,
                    database_path=variant_db,
                    candidates=args.candidates,
                    label="assess-{}".format(variant),
                )
                result["triggers_dropped"] = dropped
                assess_result[variant] = result
            assess_result["delta_seconds"] = (
                assess_result["state_on"]["elapsed_seconds"]
                - assess_result["state_off"]["elapsed_seconds"]
            )
            report["scenarios"]["assess"] = assess_result

        if "receipt" in scenarios:
            print("\nScenario receipt: direct manifest/receipt insertion cost...")
            receipt_db = temp_root / "receipt.sqlite3"
            shutil.copy2(base_db, receipt_db)
            report["scenarios"]["receipt"] = _run_receipt_worker(
                temp_root=temp_root,
                database_path=receipt_db,
                label="receipt",
            )

        print("\n=== State-version overhead results ===")
        print("Environment: {}".format(json.dumps(report["environment"])))
        print(
            "Dataset: candidates={candidates}, claims={claims}, db_size={size:.2f} MiB, "
            "seed={seed}".format(
                candidates=dataset["candidates"],
                claims=dataset["claims"],
                size=dataset["database_size_mib"],
                seed=dataset["seed"],
            )
        )
        print("Seed time (excluded): {:.3f} s".format(seed_elapsed))

        if "sync" in report["scenarios"]:
            sync = report["scenarios"]["sync"]
            print("\nSync write workload ({} incremental writes):".format(args.sync_writes))
            print(
                "  triggers on:  {:.3f} s ({:.6f} s/write)".format(
                    sync["state_on"]["elapsed_seconds"],
                    sync["state_on"]["avg_seconds_per_write"],
                )
            )
            print(
                "  triggers off: {:.3f} s ({:.6f} s/write)".format(
                    sync["state_off"]["elapsed_seconds"],
                    sync["state_off"]["avg_seconds_per_write"],
                )
            )
            print(
                "  delta: {delta:+.3f} s ({pct:+.1f}%)".format(
                    delta=sync["delta_seconds"], pct=sync["delta_percent"]
                )
            )

        if "assess" in report["scenarios"]:
            assess = report["scenarios"]["assess"]
            print(
                "\nAssessment phase ({} candidates, receipts written in both variants):".format(
                    args.candidates
                )
            )
            for variant in ("state_on", "state_off"):
                result = assess[variant]
                print(
                    "  {}: {:.3f} s (persisted={})".format(
                        variant,
                        result["elapsed_seconds"],
                        result["summary"]["persisted_assessments"],
                    )
                )
            print("  delta: {delta:+.3f} s".format(delta=assess["delta_seconds"]))

        if "receipt" in report["scenarios"]:
            receipt = report["scenarios"]["receipt"]
            print(
                "\nReceipt cost ({} receipts, rolled back):".format(receipt["receipts"])
            )
            print(
                "  manifest build avg: {:.6f} s".format(
                    receipt["manifest_build_avg_seconds"]
                )
            )
            print(
                "  manifest+insert avg: {:.6f} s (insert-only avg {:.6f} s)".format(
                    receipt["manifest_and_insert_avg_seconds"],
                    receipt["insert_only_avg_seconds"],
                )
            )

        if args.json_output is not None:
            args.json_output.write_text(
                json.dumps(report, indent=2), encoding="utf-8"
            )
            print("\nJSON report written to {}".format(args.json_output))

        if args.keep_db:
            print("\nTemporary databases kept at {}".format(temp_root))
        return 0
    finally:
        if not args.keep_db:
            shutil.rmtree(temp_root, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(_main())