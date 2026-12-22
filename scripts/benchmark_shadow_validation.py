#!/usr/bin/env python3
"""Opt-in benchmark for the Stage 2 shadow receipt validation overhead.

This script is deliberately standalone and is not collected by pytest. It
builds a temporary, migrated SQLite database with the deterministic synthetic
Ubuntu dataset from ``benchmark_assessment.py``, then measures the cost of
running the real post-sync Ubuntu Assessment phase with and without the Stage
2 shadow validation, as identical-state A/B pairs:

* ``fresh``:     no Assessments exist; both runs persist every candidate and
                 the shadow predicts ``WOULD_ASSESS_NO_RECEIPT``.
* ``unchanged``: both copies are populated by one untimed phase run first;
                 the measured runs are fingerprint no-ops and the shadow
                 predicts ``WOULD_SKIP_UNCHANGED``.
* ``changed``:   like ``unchanged``, but both copies receive the same
                 vulnerability ``updated_at`` mutation for a deterministic
                 subset, so the shadow predicts
                 ``WOULD_ASSESS_DEPENDENCIES_CHANGED`` while the full
                 Assessment stays a no-op (conservative misses).

Each pair starts from byte-equivalent database copies and runs the identical
candidate set. The baseline run injects an instant fixed-decision validator
(no shadow queries); the shadow run injects a counting wrapper around the
production validator that attributes SQL statements (via an engine-level
``cursor_execute`` counter) to each ``validate()`` call.

After both runs the benchmark verifies that the Assessment, receipt and
Outbox persistence results are equivalent between the baseline and the
shadow run, and fails on any false skip or any seeded receipt whose
semantics digest differs from the current in-process identity (so an
artificial identity mismatch can never distort the decision distribution).

The script only accepts databases inside a temporary directory it creates. It
never reads a production database path from the environment, never makes HTTP
or Telegram calls, and never invokes the Outbox dispatcher.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import resource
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
DEFAULT_SEED = base.DEFAULT_SEED
DEFAULT_AFFECTED_SHARE = base.DEFAULT_AFFECTED_SHARE
DEFAULT_NOT_AFFECTED_SHARE = base.DEFAULT_NOT_AFFECTED_SHARE
DEFAULT_CHANGED_SHARE = 0.25

# The "changed" mutation: a later updated_at on a deterministic subset. The
# fingerprint does not cover updated_at, so the full Assessment stays a
# no-op while the state-version trigger invalidates the receipt.
MUTATED_UPDATED_AT = "2026-02-03T05:00:00.000000Z"

COUNTED_TABLES = base.COUNTED_TABLES + ("assessment_state_receipt",)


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


# ---------------------------------------------------------------------------
# Validators used by the benchmark
# ---------------------------------------------------------------------------


class _NullShadowValidator:
    """Baseline control: an instant fixed Assessment-class decision."""

    def validate(self, connection, *, vulnerability_id, inventory_snapshot_id):
        from security_agent.assessment.shadow_validation import (
            SHADOW_DECISION_ASSESS_NO_RECEIPT,
            ShadowValidationResult,
        )

        return ShadowValidationResult(
            decision=SHADOW_DECISION_ASSESS_NO_RECEIPT,
            reasons=(),
            chain_head_assessment_id=None,
            receipt_id=None,
            receipt_manifest_digest=None,
            current_manifest_digest=None,
            semantics_match=None,
            changed_owners=(),
            validation_duration_ms=0.0,
        )


class _QueryCounter:
    """SQLite DBAPI statement counter installed as a trace callback."""

    def __init__(self) -> None:
        self.count = 0

    def __call__(self, _statement: str) -> None:
        self.count += 1


def _install_query_counter(engine: Any, counter: _QueryCounter) -> None:
    """Trace every statement on every pooled DBAPI connection."""
    from sqlalchemy import event

    @event.listens_for(engine, "connect")
    def _set_trace_callback(dbapi_connection, _connection_record):
        dbapi_connection.set_trace_callback(counter)


class CountingShadowValidator:
    """Wraps the production validator and attributes cost per call."""

    def __init__(self, inner: Any, counter: _QueryCounter) -> None:
        self._inner = inner
        self._counter = counter
        self.calls = 0
        self.total_seconds = 0.0
        self.total_queries = 0
        self.decisions: dict[str, int] = {}

    def validate(self, connection, *, vulnerability_id, inventory_snapshot_id):
        queries_before = self._counter.count
        started = time.perf_counter()
        try:
            result = self._inner.validate(
                connection,
                vulnerability_id=vulnerability_id,
                inventory_snapshot_id=inventory_snapshot_id,
            )
        except BaseException:
            # The production validator never raises; record and re-raise so
            # a broken benchmark fails loudly instead of silently skewing.
            self._record(
                "validator_error", time.perf_counter() - started, queries_before
            )
            raise
        self._record(result.decision, time.perf_counter() - started, queries_before)
        return result

    def _record(self, decision: str, seconds: float, queries_before: int) -> None:
        self.calls += 1
        self.total_seconds += seconds
        self.total_queries += self._counter.count - queries_before
        self.decisions[decision] = self.decisions.get(decision, 0) + 1

    def stats(self) -> dict[str, Any]:
        return {
            "calls": self.calls,
            "total_seconds": self.total_seconds,
            "avg_seconds_per_call": (
                self.total_seconds / self.calls if self.calls else None
            ),
            "total_queries": self.total_queries,
            "avg_queries_per_call": (
                self.total_queries / self.calls if self.calls else None
            ),
            "decisions": dict(sorted(self.decisions.items())),
        }


# ---------------------------------------------------------------------------
# Database helpers
# ---------------------------------------------------------------------------


def _semantics_mismatch_count(database_path: Path) -> int:
    """Receipts whose semantics digest differs from the current identity."""
    from security_agent.assessment.semantics_identity import get_semantics_identity

    current = get_semantics_identity()
    connection = sqlite3.connect(str(database_path))
    try:
        return int(
            connection.execute(
                "SELECT COUNT(*) FROM assessment_state_receipt "
                "WHERE semantics_digest != ?",
                (current,),
            ).fetchone()[0]
        )
    finally:
        connection.close()


def _apply_changed_mutations(database_path: Path, changed_count: int) -> None:
    """Bump updated_at on a deterministic subset (identical on every copy)."""
    connection = sqlite3.connect(str(database_path))
    try:
        connection.execute(
            "UPDATE vulnerability SET updated_at = ? WHERE id <= ?",
            (MUTATED_UPDATED_AT, changed_count),
        )
        connection.commit()
    finally:
        connection.close()


def _persistence_fingerprint(database_path: Path) -> dict[str, Any]:
    """The Assessment, receipt and Outbox rows a run must not change."""
    from sqlalchemy import text

    from security_agent.db import create_sqlite_engine

    engine = create_sqlite_engine(database_path)
    try:
        with engine.connect() as connection:
            assessments = [
                tuple(row)
                for row in connection.execute(
                    text(
                        "SELECT vulnerability_id, status, input_fingerprint "
                        "FROM assessment ORDER BY vulnerability_id, status"
                    )
                ).all()
            ]
            receipts = [
                tuple(row)
                for row in connection.execute(
                    text(
                        "SELECT assessment_id, vulnerability_id, "
                        "inventory_snapshot_id, manifest_digest "
                        "FROM assessment_state_receipt ORDER BY assessment_id"
                    )
                ).all()
            ]
            outbox = [
                tuple(row)
                for row in connection.execute(
                    text(
                        "SELECT event_key, channel, status FROM outbox_message "
                        "ORDER BY event_key"
                    )
                ).all()
            ]
        return {
            "assessments": assessments,
            "receipt_count": len(receipts),
            "receipts": receipts,
            "outbox_count": len(outbox),
            "outbox_keys": [row[0] for row in outbox],
        }
    finally:
        engine.dispose()


def _populate(database_path: Path, candidates: int) -> None:
    """One untimed phase run so receipts exist for the unchanged/changed
    configurations. Receipts are written with the current in-process
    semantics identity by construction."""
    from security_agent import application
    from security_agent.db import create_sqlite_engine

    engine = create_sqlite_engine(database_path)
    try:
        summary = application._run_post_sync_ubuntu_assessment(
            engine,
            source_code=base.UBUNTU_SOURCE_CODE,
            session=base._build_session(),
            terminal_vulnerability_ids=tuple(range(1, candidates + 1)),
            shadow_validator=_NullShadowValidator(),
            prefilter_enabled=False,
        )
        if summary.status != "completed" or summary.persisted_assessments != candidates:
            raise SystemExit(
                "Benchmark population failed: {}".format(
                    {"status": summary.status, "persisted": summary.persisted_assessments}
                )
            )
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# Worker (one measured phase run in its own process)
# ---------------------------------------------------------------------------


def _worker_main(args: argparse.Namespace) -> int:
    temp_root = _assert_temp_root(Path(args.temp_root))
    database_path = _assert_db_inside_temp_root(temp_root, Path(args.worker_db))

    from sqlalchemy import text

    from security_agent import application
    from security_agent.assessment.shadow_validation import ShadowAssessmentValidator
    from security_agent.db import create_sqlite_engine

    mode = args.mode
    counter = _QueryCounter()
    engine = create_sqlite_engine(database_path)
    if mode == "shadow":
        _install_query_counter(engine, counter)

    baseline_rss = _peak_rss_bytes()
    try:
        # Semantics sanity gate: seeded receipts must carry the current
        # in-process identity, otherwise an artificial mismatch would
        # distort the decision distribution.
        semantics_mismatches = _semantics_mismatch_count(database_path)
        if mode == "shadow" and semantics_mismatches:
            raise SystemExit(
                "Refusing to measure: {} seeded receipts carry a semantics "
                "digest different from the current in-process identity.".format(
                    semantics_mismatches
                )
            )

        if mode == "baseline":
            validator: Any = _NullShadowValidator()
        else:
            validator = CountingShadowValidator(ShadowAssessmentValidator(), counter)

        started = time.perf_counter()
        summary = application._run_post_sync_ubuntu_assessment(
            engine,
            source_code=base.UBUNTU_SOURCE_CODE,
            session=base._build_session(),
            terminal_vulnerability_ids=tuple(range(1, args.candidates + 1)),
            shadow_validator=validator,
            prefilter_enabled=False,
        )
        elapsed = time.perf_counter() - started

        peak_rss = _peak_rss_bytes()
        with engine.connect() as connection:
            counts = {
                table: int(
                    connection.execute(
                        text("SELECT COUNT(*) FROM {}".format(table))
                    ).scalar_one()
                )
                for table in COUNTED_TABLES
            }

        result: dict[str, Any] = {
            "mode": mode,
            "elapsed_seconds": elapsed,
            "avg_seconds_per_candidate": elapsed / args.candidates,
            "summary": {
                "status": summary.status,
                "considered_vulnerabilities": summary.considered_vulnerabilities,
                "persisted_assessments": summary.persisted_assessments,
                "unchanged_assessments": summary.unchanged_assessments,
                "skipped_assessments": summary.skipped_assessments,
                "failed_assessments": summary.failed_assessments,
                "shadow_correct_skips": summary.shadow_correct_skips,
                "shadow_correct_assessments": summary.shadow_correct_assessments,
                "shadow_conservative_misses": summary.shadow_conservative_misses,
                "shadow_false_skips": summary.shadow_false_skips,
                "shadow_false_skip_inconsistencies": (
                    summary.shadow_false_skip_inconsistencies
                ),
                "shadow_assessment_errors_after_would_skip": (
                    summary.shadow_assessment_errors_after_would_skip
                ),
                "shadow_guard_skips": summary.shadow_guard_skips,
                "shadow_assessment_failures": summary.shadow_assessment_failures,
            },
            "counts_after": counts,
            "semantics_mismatch_receipts": semantics_mismatches,
            "baseline_rss_bytes": baseline_rss,
            "peak_rss_bytes": peak_rss,
            "peak_rss_mib": _mib(peak_rss),
        }
        if mode == "shadow":
            result["validator"] = validator.stats()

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
    mode: str,
    label: str,
) -> dict[str, Any]:
    output_path = temp_root / "result-{}.json".format(label)
    command = [
        sys.executable,
        str(Path(__file__).resolve()),
        "--_worker",
        "--_mode",
        mode,
        "--_temp-root",
        str(temp_root),
        "--_worker-db",
        str(database_path),
        "--_worker-output",
        str(output_path),
        "--candidates",
        str(candidates),
    ]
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


# ---------------------------------------------------------------------------
# Configuration orchestration
# ---------------------------------------------------------------------------


def _run_configuration(config: str, args: argparse.Namespace, temp_root: Path) -> dict[str, Any]:
    changed_count = max(1, int(args.candidates * args.changed_share))

    # One seeded database per configuration; the A/B copies are byte-equal
    # (plus identical mutations for "changed").
    source_path = temp_root / "source-{}.sqlite3".format(config)
    base._seed_base_database(
        source_path,
        candidates=args.candidates,
        claims=args.claims,
        seed=args.seed,
        affected_share=args.affected_share,
        not_affected_share=args.not_affected_share,
    )
    if config in ("unchanged", "changed"):
        _populate(source_path, args.candidates)

    baseline_path = temp_root / "baseline-{}.sqlite3".format(config)
    shadow_path = temp_root / "shadow-{}.sqlite3".format(config)
    shutil.copyfile(source_path, baseline_path)
    shutil.copyfile(source_path, shadow_path)
    if config == "changed":
        # The same mutation on both copies keeps the pair identical.
        _apply_changed_mutations(baseline_path, changed_count)
        _apply_changed_mutations(shadow_path, changed_count)

    baseline = _run_worker(
        temp_root=temp_root,
        database_path=baseline_path,
        candidates=args.candidates,
        mode="baseline",
        label="{}-baseline".format(config),
    )
    shadow = _run_worker(
        temp_root=temp_root,
        database_path=shadow_path,
        candidates=args.candidates,
        mode="shadow",
        label="{}-shadow".format(config),
    )

    # Persistence equivalence: the shadow run must not change any persisted
    # Assessment, receipt or Outbox result versus the baseline run.
    baseline_rows = _persistence_fingerprint(baseline_path)
    shadow_rows = _persistence_fingerprint(shadow_path)
    equivalent = baseline_rows == shadow_rows

    false_skips = shadow["summary"]["shadow_false_skips"]
    if false_skips:
        raise SystemExit(
            "Benchmark failed: {} false skip(s) detected in the {} configuration.".format(
                false_skips, config
            )
        )
    if not equivalent:
        raise SystemExit(
            "Benchmark failed: persistence results differ between the baseline "
            "and shadow runs of the {} configuration.".format(config)
        )

    validator = shadow["validator"]
    considered = shadow["summary"]["considered_vulnerabilities"] or 1
    return {
        "config": config,
        "candidates": args.candidates,
        "claims": args.claims,
        "changed_count": changed_count if config == "changed" else 0,
        "baseline": {
            "elapsed_seconds": baseline["elapsed_seconds"],
            "avg_seconds_per_candidate": baseline["avg_seconds_per_candidate"],
            "summary": baseline["summary"],
            "peak_rss_mib": baseline["peak_rss_mib"],
        },
        "shadow": {
            "elapsed_seconds": shadow["elapsed_seconds"],
            "avg_seconds_per_candidate": shadow["avg_seconds_per_candidate"],
            "summary": shadow["summary"],
            "validator": validator,
            "peak_rss_mib": shadow["peak_rss_mib"],
        },
        "overhead_seconds": shadow["elapsed_seconds"] - baseline["elapsed_seconds"],
        "overhead_percent": (
            100.0
            * (shadow["elapsed_seconds"] - baseline["elapsed_seconds"])
            / baseline["elapsed_seconds"]
        ),
        "overhead_ms_per_candidate": (
            1000.0
            * (shadow["elapsed_seconds"] - baseline["elapsed_seconds"])
            / considered
        ),
        "shadow_validation_total_seconds": validator["total_seconds"],
        "shadow_validation_avg_ms_per_candidate": (
            1000.0 * validator["total_seconds"] / considered
        ),
        "shadow_sql_queries_total": validator["total_queries"],
        "shadow_sql_queries_avg_per_candidate": validator["total_queries"] / considered,
        "decision_distribution": validator["decisions"],
        "false_skips": false_skips,
        "false_skip_inconsistencies": shadow["summary"][
            "shadow_false_skip_inconsistencies"
        ],
        "assessment_errors_after_would_skip": shadow["summary"][
            "shadow_assessment_errors_after_would_skip"
        ],
        "conservative_misses": shadow["summary"]["shadow_conservative_misses"],
        "persistence_equivalent": equivalent,
    }


def _print_configuration(result: dict[str, Any]) -> None:
    print("Configuration {}:".format(result["config"]))
    print(
        "  baseline: {:.3f} s ({:.6f} s/candidate), peak RSS {:.1f} MiB".format(
            result["baseline"]["elapsed_seconds"],
            result["baseline"]["avg_seconds_per_candidate"],
            result["baseline"]["peak_rss_mib"] or 0.0,
        )
    )
    print(
        "  shadow:   {:.3f} s ({:.6f} s/candidate), peak RSS {:.1f} MiB".format(
            result["shadow"]["elapsed_seconds"],
            result["shadow"]["avg_seconds_per_candidate"],
            result["shadow"]["peak_rss_mib"] or 0.0,
        )
    )
    print(
        "  overhead: {:.3f} s ({:.2f}%), {:.4f} ms/candidate".format(
            result["overhead_seconds"],
            result["overhead_percent"],
            result["overhead_ms_per_candidate"],
        )
    )
    validator = result["shadow"]["validator"]
    print(
        "  shadow validation: {:.3f} s total, {:.4f} ms/candidate, "
        "{} SQL queries (avg {:.2f}/candidate)".format(
            result["shadow_validation_total_seconds"],
            result["shadow_validation_avg_ms_per_candidate"],
            result["shadow_sql_queries_total"],
            result["shadow_sql_queries_avg_per_candidate"],
        )
    )
    print("  decisions: {}".format(result["decision_distribution"]))
    print(
        "  false_skips={false_skips} false_skip_inconsistencies={inconsistent} "
        "errors_after_would_skip={errors} conservative_misses={misses}".format(
            false_skips=result["false_skips"],
            inconsistent=result["false_skip_inconsistencies"],
            errors=result["assessment_errors_after_would_skip"],
            misses=result["conservative_misses"],
        )
    )
    print("  persistence equivalent: {}".format(result["persistence_equivalent"]))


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


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Opt-in benchmark of the Stage 2 shadow receipt validation on "
            "temporary SQLite databases."
        )
    )
    parser.add_argument(
        "--scenario",
        choices=("fresh", "unchanged", "changed", "all"),
        default="all",
        help="Configuration to run (default: all).",
    )
    parser.add_argument(
        "--candidates",
        type=int,
        default=DEFAULT_CANDIDATES,
        help="Number of Ubuntu vulnerability candidates (default: 2000).",
    )
    parser.add_argument(
        "--claims",
        type=int,
        default=DEFAULT_CLAIMS,
        help="Total affected-product claims to seed (default: 23000).",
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
        "--changed-share",
        dest="changed_share",
        type=float,
        default=DEFAULT_CHANGED_SHARE,
        help=(
            "Share of candidates receiving the identical dependency mutation "
            "in the 'changed' configuration (default: 0.25)."
        ),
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

    # Internal child-process arguments. Not part of the public interface.
    parser.add_argument("--_worker", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument(
        "--_mode", dest="mode", choices=("baseline", "shadow"), help=argparse.SUPPRESS
    )
    parser.add_argument("--_temp-root", dest="temp_root", help=argparse.SUPPRESS)
    parser.add_argument("--_worker-db", dest="worker_db", help=argparse.SUPPRESS)
    parser.add_argument(
        "--_worker-output", dest="worker_output", help=argparse.SUPPRESS
    )
    return parser


def _validate_args(args: argparse.Namespace) -> None:
    if args.candidates <= 0:
        raise SystemExit("--candidates must be positive.")
    if args.claims < args.candidates:
        raise SystemExit("--claims must be at least --candidates.")
    if not 0 < args.affected_share <= 1:
        raise SystemExit("--affected-share must be between 0 and 1.")
    if not 0 < args.not_affected_share <= 1:
        raise SystemExit("--not-affected-share must be between 0 and 1.")
    if args.affected_share + args.not_affected_share > 1.0:
        raise SystemExit(
            "--affected-share plus --not-affected-share must not exceed 1.0."
        )
    if not 0 <= args.changed_share <= 1:
        raise SystemExit("--changed-share must be between 0 and 1.")


def _main(argv: list[str] | None = None) -> int:
    parser = _parse_args()
    args = parser.parse_args(argv)

    if args._worker:
        if args.mode is None or args.temp_root is None or args.worker_db is None:
            raise SystemExit("Worker mode requires --_mode, --_temp-root and --_worker-db.")
        return _worker_main(args)

    _validate_args(args)

    configs = (
        ("fresh", "unchanged", "changed")
        if args.scenario == "all"
        else (args.scenario,)
    )

    temp_root = Path(
        tempfile.mkdtemp(prefix=TEMP_PREFIX)
    )
    temp_root = _assert_temp_root(temp_root)
    results: list[dict[str, Any]] = []
    try:
        for config in configs:
            result = _run_configuration(config, args, temp_root)
            results.append(result)
            _print_configuration(result)
    finally:
        if not args.keep_db:
            shutil.rmtree(temp_root, ignore_errors=True)

    report = {
        "environment": _environment_info(),
        "arguments": {
            "scenario": args.scenario,
            "candidates": args.candidates,
            "claims": args.claims,
            "seed": args.seed,
            "affected_share": args.affected_share,
            "not_affected_share": args.not_affected_share,
            "changed_share": args.changed_share,
        },
        "configurations": results,
    }
    if args.json_output is not None:
        args.json_output.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print("JSON report written to {}".format(args.json_output))
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())