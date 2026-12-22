#!/usr/bin/env python3
"""Opt-in benchmark for the real post-sync Ubuntu Assessment phase.

This script is deliberately standalone and is not collected by pytest. It
builds a temporary, migrated SQLite database, seeds a deterministic synthetic
Ubuntu dataset, and measures ``application._run_post_sync_ubuntu_assessment``
against copies of that database:

* ``persisted``: an empty Assessment table, so every candidate evaluates and
  persists an Assessment (plus Outbox rows for affected verdicts).
* ``noop``: the real phase is run once untimed to populate unchanged
  Assessments, then the second measured pass should skip every candidate via
  the fingerprint gate. The initial population phase is reported separately
  and is excluded from the measured no-op execution time.

The script only accepts databases inside a temporary directory it creates. It
never reads a production database path from the environment, never makes HTTP
or Telegram calls, and never invokes the Outbox dispatcher: Assessment
persistence only appends Outbox rows inside the same SQLite transaction.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import random
import resource
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

UBUNTU_SOURCE_CODE = "ubuntu_oval_cve_resolute"
UBUNTU_EXTRACTOR_CODE = "ubuntu-oval-affected-products"
UBUNTU_EXTRACTOR_VERSION = "1"
UBUNTU_ECOSYSTEM = "ubuntu:26.04"

# Matches the timestamp shape used by the existing Ubuntu assessment tests.
NOW = "2026-02-03T04:05:06.123456Z"
SESSION_CREATED = datetime(2026, 2, 3, 3, 5, 6, tzinfo=timezone.utc)

TEMP_PREFIX = "security-agent-benchmark-"

DEFAULT_CANDIDATES = 14956
DEFAULT_CLAIMS = 172960
DEFAULT_SEED = 20261220
DEFAULT_AFFECTED_SHARE = 0.05
DEFAULT_NOT_AFFECTED_SHARE = 0.10

SIBLING_PRODUCTS = (
    "nginx-common",
    "nginx-core",
    "openssl",
    "curl",
    "libc6",
    "bash",
    "libssl3t64",
    "systemd",
    "zlib1g",
    "openssh-server",
    "python3",
)

COUNTED_TABLES = (
    "assessment",
    "assessment_input",
    "assessment_evidence",
    "outbox_message",
)


def _peak_rss_bytes() -> int:
    value = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    # macOS reports bytes; Linux reports KiB.
    return int(value if sys.platform == "darwin" else value * 1024)


def _mib(value_bytes: int | None) -> float | None:
    if value_bytes is None:
        return None
    return round(value_bytes / (1024 * 1024), 3)


def _assert_temp_root(temp_root: Path) -> Path:
    resolved = temp_root.expanduser().resolve()
    system_temp = Path(tempfile.gettempdir()).expanduser().resolve()
    if resolved.parent != system_temp or not resolved.name.startswith(TEMP_PREFIX):
        raise SystemExit(
            "Refusing to use a database outside the benchmark temporary directory: "
            f"{resolved}"
        )
    return resolved


def _assert_db_inside_temp_root(temp_root: Path, database_path: Path) -> Path:
    resolved = database_path.expanduser().resolve()
    if resolved.parent != temp_root:
        raise SystemExit(
            "Refusing to use a database outside the benchmark temporary directory: "
            f"{resolved}"
        )
    return resolved


def _build_session():
    from security_agent.sync.session_state import (
        SESSION_FORMAT_VERSION,
        ActiveSyncSession,
    )

    window_start = SESSION_CREATED - timedelta(hours=2)
    target_watermark = SESSION_CREATED + timedelta(hours=1)
    return ActiveSyncSession(
        version=SESSION_FORMAT_VERSION,
        session_id="benchmark-post-sync-session",
        mode="incremental",
        phase="incremental",
        window_index=0,
        window_start=window_start,
        window_end=target_watermark,
        created_at=SESSION_CREATED,
        incremental_start=window_start,
        target_watermark=target_watermark,
        incremental_overlap_days=1,
    )


def _insert_batches(connection, table, rows: list[dict[str, Any]], batch_size: int = 20000) -> None:
    for start in range(0, len(rows), batch_size):
        connection.execute(table.insert(), rows[start : start + batch_size])


def _seed_base_database(
    database_path: Path,
    *,
    candidates: int,
    claims: int,
    seed: int,
    affected_share: float,
    not_affected_share: float,
) -> dict[str, Any]:
    from sqlalchemy import select

    from security_agent.db import create_sqlite_engine
    from security_agent.inventory import store as inventory_store
    from security_agent.migration_runner import upgrade_database
    from security_agent.sources.models import (
        Source,
        SourceRecord,
        SourceRecordRevision,
        SourceRun,
    )
    from security_agent.vulnerability.models import (
        AffectedProductClaim,
        AffectedProductExtraction,
        Vulnerability,
        VulnerabilityIdentifier,
        VulnerabilitySourceRecord,
    )

    upgrade_database(database_path)

    engine = create_sqlite_engine(database_path)
    try:
        inventory_store.set_os(
            engine,
            "present",
            "Ubuntu",
            "26.04",
            "benchmark://inventory",
        )
        inventory_store.set_nginx(
            engine,
            "present",
            package_name="nginx",
            package_version="1.2.3",
            installation_source="apt",
            source_reference="benchmark://inventory",
        )

        rng = random.Random(seed)

        n_affected = int(round(candidates * affected_share))
        n_not_affected = int(round(candidates * not_affected_share))
        if n_affected + n_not_affected > candidates:
            raise SystemExit(
                "affected-share plus not-affected-share must not exceed 1.0."
            )
        n_unknown = candidates - n_affected - n_not_affected

        statuses = (
            ["affected"] * n_affected
            + ["not_affected"] * n_not_affected
            + ["unknown"] * n_unknown
        )
        rng.shuffle(statuses)

        base_claims = claims // candidates
        extra_claims = claims % candidates
        claim_counts = [base_claims + 1] * extra_claims + [base_claims] * (
            candidates - extra_claims
        )
        rng.shuffle(claim_counts)

        with engine.begin() as connection:
            source_id = connection.execute(
                select(Source.id).where(Source.code == UBUNTU_SOURCE_CODE)
            ).scalar_one()

            vulnerabilities = []
            identifiers = []
            records = []
            revisions = []
            extractions = []
            correlations = []
            claim_rows: list[dict[str, Any]] = []

            for index in range(1, candidates + 1):
                status = statuses[index - 1]
                claim_count = claim_counts[index - 1]
                vulnerabilities.append(
                    {"id": index, "created_at": NOW, "updated_at": NOW}
                )
                identifiers.append(
                    {
                        "id": index,
                        "vulnerability_id": index,
                        "namespace": "cve",
                        "value": "CVE-2026-{:05d}".format(index),
                        "created_at": NOW,
                    }
                )
                records.append(
                    {
                        "id": index,
                        "source_id": source_id,
                        "external_record_id": "oval:com.ubuntu.resolute:def:{}".format(
                            index
                        ),
                        "created_at": NOW,
                    }
                )
                payload_json = json.dumps(
                    {"definition": index}, separators=(",", ":")
                )
                revisions.append(
                    {
                        "id": index,
                        "source_record_id": index,
                        "source_run_id": 1,
                        "source_id": source_id,
                        "revision_number": 1,
                        "content_hash": hashlib.sha256(
                            payload_json.encode("utf-8")
                        ).hexdigest(),
                        "hash_scheme": "json-canonical-v1",
                        "payload_json": payload_json,
                        "observed_at": NOW,
                    }
                )
                extractions.append(
                    {
                        "id": index,
                        "source_record_id": index,
                        "source_record_revision_id": index,
                        "extractor_code": UBUNTU_EXTRACTOR_CODE,
                        "extractor_version": UBUNTU_EXTRACTOR_VERSION,
                        "status": "completed",
                        "claims_count": claim_count,
                        "completed_at": NOW,
                        "created_at": NOW,
                    }
                )
                correlations.append(
                    {
                        "id": index,
                        "vulnerability_id": index,
                        "source_record_id": index,
                        "source_record_revision_id": index,
                        "vulnerability_identifier_id": index,
                        "created_at": NOW,
                    }
                )

                for claim_index in range(claim_count):
                    if status == "affected":
                        product = (
                            "nginx"
                            if claim_index == 0
                            else SIBLING_PRODUCTS[
                                (index + claim_index) % len(SIBLING_PRODUCTS)
                            ]
                        )
                        upper_version = "1.2.4" if claim_index == 0 else "1.0.0"
                    elif status == "not_affected":
                        product = "nginx"
                        upper_version = "1.0.0"
                    else:
                        if claim_index == 0:
                            product = "nginx"
                            # Half the unknown candidates exercise the
                            # unfixed-claim path; the rest use an out-of-range
                            # nginx claim plus excluded siblings (negative guard).
                            upper_version = "1.0.0" if index % 2 == 0 else None
                        else:
                            product = SIBLING_PRODUCTS[
                                (index + claim_index) % len(SIBLING_PRODUCTS)
                            ]
                            upper_version = "1.0.0"

                    claim_rows.append(
                        {
                            "vulnerability_id": index,
                            "source_record_id": index,
                            "source_record_revision_id": index,
                            "extraction_id": index,
                            "vendor": "Canonical",
                            "product": product,
                            "vulnerable": 1,
                            "cpe_2_3": None,
                            "ecosystem": UBUNTU_ECOSYSTEM,
                            "package_identifier": None,
                            "version_scheme": "dpkg",
                            "version_expression": None,
                            "lower_version": None,
                            "lower_inclusive": None,
                            "upper_version": upper_version,
                            "upper_inclusive": 0 if upper_version is not None else None,
                            "fixed_versions": None,
                            "parser_status": "parsed",
                            "source_locator": "/packages/{}".format(claim_index),
                            "configuration_context": {"source": "ubuntu_oval"},
                            "created_at": NOW,
                        }
                    )

            _insert_batches(connection, Vulnerability.__table__, vulnerabilities)
            _insert_batches(connection, VulnerabilityIdentifier.__table__, identifiers)
            connection.execute(
                SourceRun.__table__.insert().values(
                    id=1,
                    source_id=source_id,
                    started_at=NOW,
                    finished_at=NOW,
                    status="succeeded",
                    records_received=candidates,
                    records_processed=candidates,
                    records_created=candidates,
                    records_updated=0,
                )
            )
            _insert_batches(connection, SourceRecord.__table__, records)
            _insert_batches(connection, SourceRecordRevision.__table__, revisions)
            _insert_batches(connection, AffectedProductExtraction.__table__, extractions)
            _insert_batches(connection, AffectedProductClaim.__table__, claim_rows)
            _insert_batches(connection, VulnerabilitySourceRecord.__table__, correlations)
    finally:
        engine.dispose()

    return {
        "candidates": candidates,
        "claims": claims,
        "seed": seed,
        "affected_share": affected_share,
        "not_affected_share": not_affected_share,
        "expected_status_counts": {
            "affected": n_affected,
            "not_affected": n_not_affected,
            "unknown": n_unknown,
        },
        "claims_per_candidate": {
            "min": min(claim_counts),
            "max": max(claim_counts),
            "avg": round(claims / candidates, 4),
        },
        "inventory": {
            "os": "Ubuntu 26.04",
            "nginx_package_version": "1.2.3",
        },
        "database_size_bytes": database_path.stat().st_size,
    }


def _db_counts(engine) -> dict[str, int]:
    from sqlalchemy import text

    with engine.connect() as connection:
        return {
            table: int(
                connection.execute(text("SELECT COUNT(*) FROM {}".format(table))).scalar_one()
            )
            for table in COUNTED_TABLES
        }


def _assessment_status_counts(engine) -> dict[str, int]:
    from sqlalchemy import text

    with engine.connect() as connection:
        rows = connection.execute(
            text("SELECT status, COUNT(*) AS total FROM assessment GROUP BY status ORDER BY status")
        ).all()
        return {str(status): int(total) for status, total in rows}


def _assessment_reason_counts(engine) -> dict[str, int]:
    from sqlalchemy import text

    with engine.connect() as connection:
        rows = connection.execute(
            text(
                "SELECT reason_code, COUNT(*) AS total FROM assessment "
                "GROUP BY reason_code ORDER BY reason_code"
            )
        ).all()
        return {str(reason): int(total) for reason, total in rows}


def _worker_main(args: argparse.Namespace) -> int:
    temp_root = _assert_temp_root(Path(args.temp_root))
    database_path = _assert_db_inside_temp_root(temp_root, Path(args.worker_db))

    from security_agent import application
    from security_agent.db import create_sqlite_engine

    baseline_rss = _peak_rss_bytes()
    db_size_before = database_path.stat().st_size
    engine = create_sqlite_engine(database_path)
    try:
        counts_before = _db_counts(engine)
        session = _build_session()
        vulnerability_ids = tuple(range(1, args.candidates + 1))

        profiler = None
        if args.profile:
            import cProfile

            profiler = cProfile.Profile()

        started = time.perf_counter()
        if profiler is not None:
            profiler.enable()
        summary = application._run_post_sync_ubuntu_assessment(
            engine,
            source_code=UBUNTU_SOURCE_CODE,
            session=session,
            terminal_vulnerability_ids=vulnerability_ids,
            prefilter_enabled=False,
        )
        if profiler is not None:
            profiler.disable()
        elapsed = time.perf_counter() - started

        peak_rss = _peak_rss_bytes()
        db_size_after = database_path.stat().st_size
        counts_after = _db_counts(engine)
        status_counts = _assessment_status_counts(engine)
        reason_counts = _assessment_reason_counts(engine)

        result: dict[str, Any] = {
            "elapsed_seconds": elapsed,
            "avg_seconds_per_candidate": elapsed / args.candidates,
            "avg_seconds_per_considered": (
                elapsed / summary.considered_vulnerabilities
                if summary.considered_vulnerabilities
                else None
            ),
            "summary": {
                "status": summary.status,
                "inventory_snapshot_id": summary.inventory_snapshot_id,
                "considered_vulnerabilities": summary.considered_vulnerabilities,
                "persisted_assessments": summary.persisted_assessments,
                "unchanged_assessments": summary.unchanged_assessments,
                "skipped_assessments": summary.skipped_assessments,
                "failed_assessments": summary.failed_assessments,
                "reason_code": summary.reason_code,
            },
            "counts_before": counts_before,
            "counts_after": counts_after,
            "counts_delta": {
                table: counts_after[table] - counts_before[table]
                for table in COUNTED_TABLES
            },
            "assessment_status_counts": status_counts,
            "assessment_reason_counts": reason_counts,
            "db_size_bytes_before": db_size_before,
            "db_size_bytes_after": db_size_after,
            "baseline_rss_bytes": baseline_rss,
            "peak_rss_bytes": peak_rss,
            "baseline_rss_mib": _mib(baseline_rss),
            "peak_rss_mib": _mib(peak_rss),
            "rss_delta_mib": _mib(max(0, peak_rss - baseline_rss)),
        }

        if profiler is not None:
            import io
            import pstats

            stream = io.StringIO()
            stats = pstats.Stats(profiler, stream=stream).sort_stats("cumulative")
            stats.print_stats(25)
            result["profile_top_cumulative"] = stream.getvalue()

        output_path = _assert_db_inside_temp_root(
            temp_root, Path(args.worker_output)
        )
        output_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
        return 0
    finally:
        engine.dispose()


def _run_worker(
    *,
    temp_root: Path,
    database_path: Path,
    candidates: int,
    label: str,
    profile: bool = False,
) -> dict[str, Any]:
    output_path = temp_root / "result-{}.json".format(label)
    command = [
        sys.executable,
        str(Path(__file__).resolve()),
        "--_worker",
        "--_temp-root",
        str(temp_root),
        "--_worker-db",
        str(database_path),
        "--_worker-output",
        str(output_path),
        "--candidates",
        str(candidates),
    ]
    if profile:
        command.append("--profile")

    completed = subprocess.run(
        command,
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        raise RuntimeError(
            "Benchmark worker {} failed with exit code {}.\nstdout:\n{}\nstderr:\n{}".format(
                label,
                completed.returncode,
                completed.stdout,
                completed.stderr,
            )
        )
    result = json.loads(output_path.read_text(encoding="utf-8"))
    output_path.unlink(missing_ok=True)
    return result


def _environment_info() -> dict[str, Any]:
    import sqlalchemy

    return {
        "platform": platform.platform(),
        "python_version": platform.python_version(),
        "python_executable": sys.executable,
        "cpu_count": os.cpu_count(),
        "sqlite_version": sqlite3.sqlite_version,
        "sqlalchemy_version": sqlalchemy.__version__,
        "source_tree": str(SRC_DIR),
    }


def _print_result(label: str, result: dict[str, Any]) -> None:
    summary = result["summary"]
    print("  {}:".format(label))
    print("    elapsed: {:.3f} s".format(result["elapsed_seconds"]))
    print(
        "    avg/candidate: {:.6f} s".format(result["avg_seconds_per_candidate"])
    )
    print(
        "    summary: status={status} considered={considered} persisted={persisted} "
        "unchanged={unchanged} skipped={skipped} failed={failed}".format(
            status=summary["status"],
            considered=summary["considered_vulnerabilities"],
            persisted=summary["persisted_assessments"],
            unchanged=summary["unchanged_assessments"],
            skipped=summary["skipped_assessments"],
            failed=summary["failed_assessments"],
        )
    )
    print(
        "    assessments: {a} (+{ad}), inputs: {i} (+{id}), evidence: {e} (+{ed})".format(
            a=result["counts_after"]["assessment"],
            ad=result["counts_delta"]["assessment"],
            i=result["counts_after"]["assessment_input"],
            id=result["counts_delta"]["assessment_input"],
            e=result["counts_after"]["assessment_evidence"],
            ed=result["counts_delta"]["assessment_evidence"],
        )
    )
    print(
        "    outbox: {o} (+{od}) [tracked separately; no dispatch performed]".format(
            o=result["counts_after"]["outbox_message"],
            od=result["counts_delta"]["outbox_message"],
        )
    )
    print(
        "    statuses: {} | reasons: {}".format(
            result["assessment_status_counts"],
            result["assessment_reason_counts"],
        )
    )
    print(
        "    rss: baseline {:.1f} MiB, peak {:.1f} MiB, delta {:.1f} MiB".format(
            result["baseline_rss_mib"],
            result["peak_rss_mib"],
            result["rss_delta_mib"],
        )
    )


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Opt-in benchmark of the real post-sync Ubuntu Assessment phase on "
            "temporary SQLite databases."
        )
    )
    parser.add_argument(
        "--scenario",
        choices=("noop", "persisted", "both"),
        default="both",
        help="Scenario to run (default: both).",
    )
    parser.add_argument(
        "--candidates",
        type=int,
        default=DEFAULT_CANDIDATES,
        help="Number of Ubuntu vulnerability candidates (default: 14956).",
    )
    parser.add_argument(
        "--claims",
        type=int,
        default=DEFAULT_CLAIMS,
        help="Total affected-product claims to seed (default: 172960).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=DEFAULT_SEED,
        help="Deterministic dataset seed (default: 20261220).",
    )
    parser.add_argument(
        "--affected-share",
        type=float,
        default=DEFAULT_AFFECTED_SHARE,
        help="Share of candidates expected to be affected (default: 0.05).",
    )
    parser.add_argument(
        "--not-affected-share",
        type=float,
        default=DEFAULT_NOT_AFFECTED_SHARE,
        help="Share of candidates expected to be not_affected (default: 0.10).",
    )
    parser.add_argument(
        "--keep-db",
        action="store_true",
        help="Keep the temporary benchmark directory and databases after the run.",
    )
    parser.add_argument(
        "--json-output",
        type=Path,
        default=None,
        help="Optional path to write the full JSON report.",
    )
    parser.add_argument(
        "--profile",
        action="store_true",
        help=(
            "Also run one separate profiled pass per scenario (cProfile); "
            "profiled timings are reported separately and are not used for the "
            "primary benchmark numbers."
        ),
    )

    # Internal child-process arguments. Not part of the public interface.
    parser.add_argument("--_worker", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--_temp-root", dest="temp_root", help=argparse.SUPPRESS)
    parser.add_argument("--_worker-db", dest="worker_db", help=argparse.SUPPRESS)
    parser.add_argument(
        "--_worker-output", dest="worker_output", help=argparse.SUPPRESS
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)

    if args._worker:
        return _worker_main(args)

    if args.candidates <= 0:
        raise SystemExit("--candidates must be positive.")
    if args.claims < args.candidates:
        raise SystemExit("--claims must be at least --candidates.")
    if not 0.0 <= args.affected_share <= 1.0:
        raise SystemExit("--affected-share must be between 0 and 1.")
    if not 0.0 <= args.not_affected_share <= 1.0:
        raise SystemExit("--not-affected-share must be between 0 and 1.")
    if args.affected_share + args.not_affected_share > 1.0:
        raise SystemExit(
            "--affected-share plus --not-affected-share must not exceed 1.0."
        )

    temp_root = _assert_temp_root(Path(tempfile.mkdtemp(prefix=TEMP_PREFIX)))
    try:
        base_db = temp_root / "base.sqlite3"
        print(
            "Building temporary seeded database ({} candidates, {} claims)...".format(
                args.candidates, args.claims
            )
        )
        seed_started = time.perf_counter()
        dataset = _seed_base_database(
            base_db,
            candidates=args.candidates,
            claims=args.claims,
            seed=args.seed,
            affected_share=args.affected_share,
            not_affected_share=args.not_affected_share,
        )
        seed_elapsed = time.perf_counter() - seed_started
        dataset["seed_elapsed_seconds"] = seed_elapsed
        dataset["database_size_mib"] = _mib(dataset["database_size_bytes"])

        scenarios = (
            ("noop", "persisted") if args.scenario == "both" else (args.scenario,)
        )
        report: dict[str, Any] = {
            "environment": _environment_info(),
            "dataset": dataset,
            "temp_root": str(temp_root) if args.keep_db else None,
            "scenarios": {},
        }

        for scenario in scenarios:
            scenario_db = temp_root / "{}.sqlite3".format(scenario)
            shutil.copy2(base_db, scenario_db)

            if scenario == "noop":
                print("Running no-op initial population phase (untimed setup pass)...")
                initial = _run_worker(
                    temp_root=temp_root,
                    database_path=scenario_db,
                    candidates=args.candidates,
                    label="noop-initial",
                )
                print("Running no-op measured second pass (unchanged Assessments)...")
                measured = _run_worker(
                    temp_root=temp_root,
                    database_path=scenario_db,
                    candidates=args.candidates,
                    label="noop-measured",
                )
                scenario_result: dict[str, Any] = {
                    "initial_population_phase": initial,
                    "measured_pass": measured,
                }
                if args.profile:
                    print("Running separate profiled no-op pass...")
                    scenario_result["profile_run"] = _run_worker(
                        temp_root=temp_root,
                        database_path=scenario_db,
                        candidates=args.candidates,
                        label="noop-profile",
                        profile=True,
                    )
            else:
                print("Running persisted measured pass (empty Assessment table)...")
                measured = _run_worker(
                    temp_root=temp_root,
                    database_path=scenario_db,
                    candidates=args.candidates,
                    label="persisted-measured",
                )
                scenario_result = {"measured_pass": measured}
                if args.profile:
                    profile_db = temp_root / "persisted-profile.sqlite3"
                    shutil.copy2(base_db, profile_db)
                    print("Running separate profiled persisted pass...")
                    scenario_result["profile_run"] = _run_worker(
                        temp_root=temp_root,
                        database_path=profile_db,
                        candidates=args.candidates,
                        label="persisted-profile",
                        profile=True,
                    )

            report["scenarios"][scenario] = scenario_result

        report["timing"] = {
            "seed_elapsed_seconds": seed_elapsed,
            "noop_initial_population_seconds": (
                report["scenarios"].get("noop", {})
                .get("initial_population_phase", {})
                .get("elapsed_seconds")
            ),
            "noop_measured_seconds": (
                report["scenarios"].get("noop", {})
                .get("measured_pass", {})
                .get("elapsed_seconds")
            ),
            "persisted_measured_seconds": (
                report["scenarios"].get("persisted", {})
                .get("measured_pass", {})
                .get("elapsed_seconds")
            ),
        }

        print("\n=== Benchmark results ===")
        print("Environment: {}".format(json.dumps(report["environment"])))
        print(
            "Dataset: candidates={candidates}, claims={claims}, status_mix={mix}, "
            "claims/candidate={cpc}, db_size={size:.2f} MiB, seed={seed}".format(
                candidates=dataset["candidates"],
                claims=dataset["claims"],
                mix=dataset["expected_status_counts"],
                cpc=dataset["claims_per_candidate"],
                size=dataset["database_size_mib"],
                seed=dataset["seed"],
            )
        )
        print("Seed time (excluded): {:.3f} s".format(seed_elapsed))

        if "noop" in report["scenarios"]:
            noop = report["scenarios"]["noop"]
            print("\nNo-op scenario:")
            _print_result(
                "initial population phase (setup, excluded from measured time)",
                noop["initial_population_phase"],
            )
            _print_result(
                "measured second pass (used for no-op execution time)",
                noop["measured_pass"],
            )
            if "profile_run" in noop:
                print("  profiled pass (separate, not used for timing):")
                _print_result("noop profile run", noop["profile_run"])
                print(noop["profile_run"].get("profile_top_cumulative", ""))

        if "persisted" in report["scenarios"]:
            persisted = report["scenarios"]["persisted"]
            print("\nPersisted scenario:")
            _print_result(
                "measured pass (used for persisted execution time)",
                persisted["measured_pass"],
            )
            if "profile_run" in persisted:
                print("  profiled pass (separate, not used for timing):")
                _print_result("persisted profile run", persisted["profile_run"])
                print(persisted["profile_run"].get("profile_top_cumulative", ""))

        print("\nTiming summary (measured execution only):")
        print("  noop initial population (setup, excluded): {}".format(
            "n/a"
            if report["timing"]["noop_initial_population_seconds"] is None
            else "{:.3f} s".format(
                report["timing"]["noop_initial_population_seconds"]
            )
        ))
        print("  no-op measured pass: {}".format(
            "n/a"
            if report["timing"]["noop_measured_seconds"] is None
            else "{:.3f} s".format(report["timing"]["noop_measured_seconds"])
        ))
        print("  persisted measured pass: {}".format(
            "n/a"
            if report["timing"]["persisted_measured_seconds"] is None
            else "{:.3f} s".format(report["timing"]["persisted_measured_seconds"])
        ))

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
    raise SystemExit(main())
