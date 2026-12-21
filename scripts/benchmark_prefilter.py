#!/usr/bin/env python3
"""Opt-in benchmark for the Stage 3 conservative Assessment prefilter.

This script is deliberately standalone and is not collected by pytest. It
measures the whole post-sync Assessment phase with the prefilter flag enabled
against the authoritative disabled path (Stage 2 shadow + full Assessment for
every candidate), from the same Stage 3 build, on temporary migrated SQLite
databases seeded with the deterministic synthetic dataset from
``benchmark_assessment.py``. No network, no Telegram, no production database
path is ever read.

Methodology (approved):
* two warm-up runs and seven measured runs per scenario/arm; the gate metric
  is the median whole-post-sync-phase wall time;
* scenarios that change state during a run are reset from the scenario's
  source database before every run (run databases are deleted after each run
  except the last, which feeds the persistence-equivalence projection);
* correctness gates: zero false skips (logical persistence equivalence with
  the authoritative disabled path plus per-scenario counter expectations),
  zero SQL writes for skipped candidates (DBAPI write counter), and the
  stale-semantics proof (new successor head, new current receipt, old receipt
  unchanged, no duplicate notification for the equivalent refresh);
* performance gates per scenario (enabled vs disabled median ratio).

If the production-shaped corpus cannot be completed, the script reports the
corpus as incomplete and never claims its performance gate passed.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sqlite3
import statistics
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


CORPORA = {
    "small": {"candidates": 2000, "claims": 23000},
    "production": {"candidates": 14956, "claims": 172960},
}

WARMUP_RUNS = 2
MEASURED_RUNS = 7

# Performance gates: enabled median / disabled median must stay within.
PERFORMANCE_GATES = {
    "unchanged": 0.50,
    "fresh": 1.05,
    "changed": 1.10,
    "missing_receipt": 1.10,
    "malformed_receipt": 1.10,
    "stale_semantics": 1.10,
    "guard_unsupported": 1.10,
    "post_refresh": 0.50,
}

STALE_DIGEST = "f" * 64


# ---------------------------------------------------------------------------
# Environment guards
# ---------------------------------------------------------------------------


def _assert_temp_root(temp_root: Path) -> Path:
    resolved = temp_root.resolve()
    if not resolved.is_dir():
        raise SystemExit("Refusing to run: temp root does not exist.")
    return resolved


def _assert_db_inside_temp_root(temp_root: Path, database_path: Path) -> Path:
    resolved_root = temp_root.resolve()
    resolved = database_path.resolve()
    if resolved.parent != resolved_root:
        raise SystemExit(
            "Refusing to touch a database outside the benchmark temp root: {}".format(
                database_path
            )
        )
    return resolved


# ---------------------------------------------------------------------------
# Instrumentation
# ---------------------------------------------------------------------------


class _WriteCounter:
    """Count INSERT/UPDATE/DELETE statements on an engine's connections."""

    def __init__(self) -> None:
        self.writes = 0

    def attach(self, engine: Any) -> None:
        from sqlalchemy import event

        counter = self

        def _trace(statement: str) -> None:
            normalized = statement.strip().upper()
            if normalized.startswith(("INSERT", "UPDATE", "DELETE", "REPLACE")):
                counter.writes += 1

        @event.listens_for(engine, "connect")
        def _set_trace_callback(dbapi_connection, _connection_record):
            dbapi_connection.set_trace_callback(_trace)


def _summary_dict(summary: Any) -> dict[str, Any]:
    return {
        "considered_vulnerabilities": summary.considered_vulnerabilities,
        "persisted_assessments": summary.persisted_assessments,
        "unchanged_assessments": summary.unchanged_assessments,
        "skipped_assessments": summary.skipped_assessments,
        "prefilter_skipped_assessments": summary.prefilter_skipped_assessments,
        "failed_assessments": summary.failed_assessments,
    }


def _phase_run(
    database_path: Path,
    *,
    candidates: int,
    prefilter_enabled: bool,
    counter: _WriteCounter | None = None,
    engine: Any = None,
) -> tuple[float, dict[str, Any]]:
    """One whole-post-sync-phase run; returns wall time and summary.

    When ``engine`` is provided it is reused (and the caller owns disposal);
    otherwise a fresh engine is created and disposed here.
    """
    from security_agent import application
    from security_agent.db import create_sqlite_engine

    owns_engine = engine is None
    if engine is None:
        engine = create_sqlite_engine(database_path)
    if counter is not None:
        counter.attach(engine)
    started = time.perf_counter()
    try:
        summary = application._run_post_sync_ubuntu_assessment(
            engine,
            source_code=base.UBUNTU_SOURCE_CODE,
            session=base._build_session(),
            terminal_vulnerability_ids=tuple(range(1, candidates + 1)),
            prefilter_enabled=prefilter_enabled,
        )
    finally:
        elapsed = time.perf_counter() - started
        if owns_engine:
            engine.dispose()
    if summary.status != "completed":
        raise SystemExit(
            "Phase run did not complete on {}: {}".format(
                database_path, summary.status
            )
        )
    return elapsed, _summary_dict(summary)


# ---------------------------------------------------------------------------
# Scenario setup and mutations
# ---------------------------------------------------------------------------


def _setup_phase(database_path: Path, candidates: int) -> None:
    """Persist every candidate once (untimed) with the disabled path."""
    _, summary = _phase_run(
        database_path, candidates=candidates, prefilter_enabled=False
    )
    if summary["persisted_assessments"] != candidates:
        raise SystemExit(
            "Setup phase failed to persist all candidates: {}".format(summary)
        )


def _mutate_changed(database_path: Path, changed_count: int) -> None:
    connection = sqlite3.connect(database_path)
    try:
        connection.executemany(
            "UPDATE vulnerability SET updated_at = '2026-02-04T00:00:00.123456Z' "
            "WHERE id = ?",
            [(index,) for index in range(1, changed_count + 1)],
        )
        connection.commit()
    finally:
        connection.close()


def _mutate_missing_receipts(database_path: Path) -> None:
    connection = sqlite3.connect(database_path)
    try:
        connection.executescript(
            "DROP TRIGGER IF EXISTS assessment_state_receipt_no_delete; "
            "DELETE FROM assessment_state_receipt;"
        )
        connection.commit()
    finally:
        connection.close()


def _mutate_malformed_receipts(database_path: Path) -> None:
    connection = sqlite3.connect(database_path)
    try:
        connection.executescript(
            "DROP TRIGGER IF EXISTS assessment_state_receipt_no_update; "
            "UPDATE assessment_state_receipt SET manifest_json = '{not json';"
        )
        connection.commit()
    finally:
        connection.close()


def _mutate_stale_semantics(database_path: Path) -> None:
    connection = sqlite3.connect(database_path)
    try:
        connection.executescript(
            "DROP TRIGGER IF EXISTS assessment_state_receipt_no_update;"
        )
        connection.execute(
            "UPDATE assessment_state_receipt SET semantics_digest = ?",
            (STALE_DIGEST,),
        )
        connection.commit()
    finally:
        connection.close()


def _mutate_guard_unsupported(database_path: Path) -> None:
    from security_agent.db import create_sqlite_engine
    from security_agent.inventory import store as inventory_store

    engine = create_sqlite_engine(database_path)
    try:
        inventory_store.set_os(
            engine, "present", "Debian", "12", "benchmark://inventory"
        )
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# Persistence projection (logical equivalence at scale)
# ---------------------------------------------------------------------------


def _persistence_projection(database_path: Path) -> dict[str, Any]:
    import hashlib

    connection = sqlite3.connect(database_path)
    try:
        assessments = connection.execute(
            "SELECT status, reason_code, COUNT(*), SUM(LENGTH(summary)) "
            "FROM assessment GROUP BY status, reason_code "
            "ORDER BY status, reason_code"
        ).fetchall()
        summaries = connection.execute(
            "SELECT summary FROM assessment ORDER BY summary"
        ).fetchall()
        fingerprints = connection.execute(
            "SELECT input_fingerprint FROM assessment ORDER BY input_fingerprint"
        ).fetchall()
        chain = connection.execute(
            "SELECT COUNT(*), SUM(supersedes_assessment_id IS NULL), "
            "SUM(supersedes_assessment_id IS NOT NULL) FROM assessment"
        ).fetchone()
        inputs = connection.execute(
            "SELECT input_type, COUNT(*), COUNT(DISTINCT content_hash) "
            "FROM assessment_input GROUP BY input_type ORDER BY input_type"
        ).fetchall()
        input_hashes = connection.execute(
            "SELECT content_hash FROM assessment_input ORDER BY content_hash"
        ).fetchall()
        evidence = connection.execute(
            "SELECT evidence_type, polarity, COUNT(*) FROM assessment_evidence "
            "GROUP BY evidence_type, polarity ORDER BY evidence_type, polarity"
        ).fetchall()
        receipts = connection.execute(
            "SELECT schema_version, COUNT(*) FROM assessment_state_receipt "
            "GROUP BY schema_version ORDER BY schema_version"
        ).fetchall()
        receipt_digests = connection.execute(
            "SELECT manifest_digest FROM assessment_state_receipt "
            "ORDER BY manifest_digest"
        ).fetchall()
        semantics = connection.execute(
            "SELECT semantics_digest, COUNT(*) FROM assessment_state_receipt "
            "GROUP BY semantics_digest ORDER BY semantics_digest"
        ).fetchall()
        outbox = connection.execute(
            "SELECT event_type, status, COUNT(*) FROM outbox_message "
            "GROUP BY event_type, status ORDER BY event_type, status"
        ).fetchall()
        outbox_keys = connection.execute(
            "SELECT event_key FROM outbox_message ORDER BY event_key"
        ).fetchall()
    finally:
        connection.close()

    def _digest(rows: list[tuple]) -> str:
        joined = "\n".join(repr(row) for row in rows)
        return hashlib.sha256(joined.encode("utf-8")).hexdigest()

    return {
        "assessments": assessments,
        "summary_digest": _digest(list(summaries)),
        "fingerprint_digest": _digest(list(fingerprints)),
        "chain": chain,
        "inputs": inputs,
        "input_hash_digest": _digest(list(input_hashes)),
        "evidence": evidence,
        "receipts": receipts,
        "receipt_digest": _digest(list(receipt_digests)),
        "semantics": semantics,
        "outbox": outbox,
        "outbox_key_digest": _digest(list(outbox_keys)),
    }


def _old_receipt_rows(database_path: Path, old_count: int) -> list[tuple]:
    connection = sqlite3.connect(database_path)
    try:
        return connection.execute(
            "SELECT id, assessment_id, vulnerability_id, inventory_snapshot_id, "
            "schema_version, semantics_digest, manifest_json, manifest_digest, "
            "created_at FROM assessment_state_receipt "
            "WHERE assessment_id <= ? ORDER BY id",
            (old_count,),
        ).fetchall()
    finally:
        connection.close()


def _semantics_mismatch_count(database_path: Path) -> int:
    from security_agent.assessment.semantics_identity import get_semantics_identity

    current = get_semantics_identity()
    connection = sqlite3.connect(database_path)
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


def _current_semantics() -> str:
    from security_agent.assessment.semantics_identity import get_semantics_identity

    return get_semantics_identity()


# ---------------------------------------------------------------------------
# Scenario definitions
# ---------------------------------------------------------------------------


def _scenario_definitions(changed_share: float) -> dict[str, dict[str, Any]]:
    def _counter_checks_fresh(off, on, args):
        return (
            off["persisted_assessments"] == args.candidates
            and on["persisted_assessments"] == args.candidates
            and off["prefilter_skipped_assessments"] == 0
            and on["prefilter_skipped_assessments"] == 0
            and off["failed_assessments"] == 0
            and on["failed_assessments"] == 0
        )

    def _counter_checks_unchanged(off, on, args):
        return (
            off["unchanged_assessments"] == args.candidates
            and on["prefilter_skipped_assessments"] == args.candidates
            and off["persisted_assessments"] == 0
            and on["persisted_assessments"] == 0
            and off["failed_assessments"] == 0
            and on["failed_assessments"] == 0
        )

    def _counter_checks_changed(off, on, args):
        changed = max(1, int(args.candidates * changed_share))
        unchanged = args.candidates - changed
        return (
            off["persisted_assessments"] == changed
            and on["persisted_assessments"] == changed
            and off["unchanged_assessments"] == unchanged
            and on["prefilter_skipped_assessments"] == unchanged
            and off["failed_assessments"] == 0
            and on["failed_assessments"] == 0
        )

    def _counter_checks_refresh_all(off, on, args):
        return (
            off["persisted_assessments"] == args.candidates
            and on["persisted_assessments"] == args.candidates
            and off["prefilter_skipped_assessments"] == 0
            and on["prefilter_skipped_assessments"] == 0
            and off["failed_assessments"] == 0
            and on["failed_assessments"] == 0
        )

    def _counter_checks_guard(off, on, args):
        return (
            off["skipped_assessments"] == args.candidates
            and on["skipped_assessments"] == args.candidates
            and off["persisted_assessments"] == 0
            and on["persisted_assessments"] == 0
            and off["prefilter_skipped_assessments"] == 0
            and on["prefilter_skipped_assessments"] == 0
            and off["failed_assessments"] == 0
            and on["failed_assessments"] == 0
        )

    return {
        "fresh": {
            "setup_phase": False,
            "mutate": None,
            "reset_per_run": True,
            "counter_checks": _counter_checks_fresh,
        },
        "unchanged": {
            "setup_phase": True,
            "mutate": None,
            "reset_per_run": False,
            "counter_checks": _counter_checks_unchanged,
        },
        "changed": {
            "setup_phase": True,
            "mutate": "changed",
            "reset_per_run": True,
            "counter_checks": _counter_checks_changed,
        },
        "missing_receipt": {
            "setup_phase": True,
            "mutate": "missing_receipt",
            "reset_per_run": True,
            "counter_checks": _counter_checks_refresh_all,
        },
        "malformed_receipt": {
            "setup_phase": True,
            "mutate": "malformed_receipt",
            "reset_per_run": True,
            "counter_checks": _counter_checks_refresh_all,
        },
        "stale_semantics": {
            "setup_phase": True,
            "mutate": "stale_semantics",
            "reset_per_run": True,
            "counter_checks": _counter_checks_refresh_all,
        },
        "guard_unsupported": {
            "setup_phase": True,
            "mutate": "guard_unsupported",
            "reset_per_run": False,
            "counter_checks": _counter_checks_guard,
        },
        "post_refresh": {
            "setup_phase": True,
            # Setup, stale mutation, then one untimed refresh run: the stale
            # receipts are replaced before measurement, so measured runs are
            # no-ops (reuse vs prefilter skip).
            "mutate": "stale_then_refresh",
            "reset_per_run": False,
            "counter_checks": _counter_checks_unchanged,
        },
    }


_MUTATIONS = {
    "changed": _mutate_changed,
    "missing_receipt": _mutate_missing_receipts,
    "malformed_receipt": _mutate_malformed_receipts,
    "stale_semantics": _mutate_stale_semantics,
    "guard_unsupported": _mutate_guard_unsupported,
}


# ---------------------------------------------------------------------------
# Scenario orchestration
# ---------------------------------------------------------------------------


def _run_scenario(
    name: str, scenario: dict[str, Any], args: argparse.Namespace, temp_root: Path
) -> dict[str, Any]:
    source_path = _assert_db_inside_temp_root(
        temp_root, temp_root / "source-{}.sqlite3".format(name)
    )
    base._seed_base_database(
        source_path,
        candidates=args.candidates,
        claims=args.claims,
        seed=args.seed,
        affected_share=args.affected_share,
        not_affected_share=args.not_affected_share,
    )
    if scenario["setup_phase"]:
        _setup_phase(source_path, args.candidates)
    mutation = scenario["mutate"]
    if mutation == "stale_then_refresh":
        _mutate_stale_semantics(source_path)
        _setup_phase(source_path, args.candidates)  # untimed refresh
    elif mutation is not None:
        if mutation == "changed":
            _mutate_changed(source_path, max(1, int(args.candidates * args.changed_share)))
        else:
            _MUTATIONS[mutation](source_path)

    # Semantics sanity gate for every scenario that must not start stale.
    if name not in ("stale_semantics", "post_refresh"):
        mismatches = _semantics_mismatch_count(source_path)
        if mismatches:
            raise SystemExit(
                "Refusing to measure {}: {} seeded receipts carry a semantics "
                "digest different from the current in-process identity.".format(
                    name, mismatches
                )
            )

    old_receipt_reference = (
        _old_receipt_rows(source_path, args.candidates)
        if name == "stale_semantics"
        else None
    )
    source_outbox_count = _outbox_count(source_path)

    result: dict[str, Any] = {"scenario": name}
    last_paths: dict[str, Path] = {}
    medians: dict[str, float] = {}
    total_writes: dict[str, int] = {}
    final_summaries: dict[str, dict[str, Any]] = {}

    for arm, enabled in (("disabled", False), ("enabled", True)):
        counter = _WriteCounter()
        elapsed_samples: list[float] = []
        if scenario["reset_per_run"]:
            total_runs = WARMUP_RUNS + MEASURED_RUNS
            last_path: Path | None = None
            last_summary: dict[str, Any] | None = None
            for index in range(total_runs):
                run_path = _assert_db_inside_temp_root(
                    temp_root,
                    temp_root / "run-{}-{}-{}.sqlite3".format(name, arm, index),
                )
                shutil.copyfile(source_path, run_path)
                elapsed, summary = _phase_run(
                    run_path,
                    candidates=args.candidates,
                    prefilter_enabled=enabled,
                    counter=counter,
                )
                if index >= WARMUP_RUNS:
                    elapsed_samples.append(elapsed)
                last_path = run_path
                last_summary = summary
                if index < total_runs - 1:
                    os.remove(run_path)
            assert last_path is not None and last_summary is not None
            last_paths[arm] = last_path
            final_summaries[arm] = last_summary
        else:
            from security_agent.db import create_sqlite_engine

            run_path = _assert_db_inside_temp_root(
                temp_root, temp_root / "run-{}-{}.sqlite3".format(name, arm)
            )
            shutil.copyfile(source_path, run_path)
            engine = create_sqlite_engine(run_path)
            counter.attach(engine)
            last_summary = None
            try:
                for index in range(WARMUP_RUNS + MEASURED_RUNS):
                    elapsed, summary = _phase_run(
                        run_path,
                        candidates=args.candidates,
                        prefilter_enabled=enabled,
                        engine=engine,
                    )
                    if index >= WARMUP_RUNS:
                        elapsed_samples.append(elapsed)
                    last_summary = summary
            finally:
                engine.dispose()
            last_paths[arm] = run_path
            final_summaries[arm] = last_summary

        medians[arm] = statistics.median(elapsed_samples)
        total_writes[arm] = counter.writes
        result[arm + "_median_seconds"] = medians[arm]
        result[arm + "_writes"] = counter.writes
        result[arm + "_final_summary"] = final_summaries[arm]

    # Correctness gate 1: logical persistence equivalence with the
    # authoritative disabled path.
    off_projection = _persistence_projection(last_paths["disabled"])
    on_projection = _persistence_projection(last_paths["enabled"])
    result["persistence_equivalent"] = off_projection == on_projection

    # Correctness gate 2: per-scenario counter expectations.
    result["counter_expectations_met"] = bool(
        scenario["counter_checks"](
            final_summaries["disabled"], final_summaries["enabled"], args
        )
    )

    # Correctness gate 3: zero SQL writes for skipped candidates.
    if name in ("unchanged", "post_refresh"):
        result["zero_writes_for_skips"] = (
            total_writes["enabled"] == 0 and total_writes["disabled"] == 0
        )
    else:
        result["zero_writes_for_skips"] = None

    # Stale-semantics proof (approved scenario).
    if name == "stale_semantics":
        on_last = last_paths["enabled"]
        connection = sqlite3.connect(on_last)
        try:
            successor_receipts = connection.execute(
                "SELECT COUNT(*) FROM assessment_state_receipt "
                "WHERE assessment_id > ?",
                (args.candidates,),
            ).fetchone()[0]
            current_receipts = connection.execute(
                "SELECT COUNT(*) FROM assessment_state_receipt "
                "WHERE assessment_id > ? AND semantics_digest = ?",
                (args.candidates, _current_semantics()),
            ).fetchone()[0]
            outbox_count = connection.execute(
                "SELECT COUNT(*) FROM outbox_message"
            ).fetchone()[0]
        finally:
            connection.close()
        result["stale_semantics_proof"] = {
            "new_successor_heads": successor_receipts == args.candidates,
            "new_receipts_current_semantics": (
                current_receipts == args.candidates
            ),
            "old_receipts_unchanged": (
                _old_receipt_rows(on_last, args.candidates)
                == old_receipt_reference
            ),
            "no_duplicate_notifications": (
                outbox_count == source_outbox_count
            ),
        }

    ratio = (
        medians["enabled"] / medians["disabled"]
        if medians["disabled"]
        else None
    )
    result["ratio_enabled_over_disabled"] = ratio
    gate = PERFORMANCE_GATES[name]
    result["performance_gate"] = gate
    result["performance_gate_passed"] = ratio is not None and ratio <= gate
    return result


def _outbox_count(database_path: Path) -> int:
    connection = sqlite3.connect(database_path)
    try:
        return int(
            connection.execute(
                "SELECT COUNT(*) FROM outbox_message"
            ).fetchone()[0]
        )
    finally:
        connection.close()


# ---------------------------------------------------------------------------
# Corpus orchestration and reporting
# ---------------------------------------------------------------------------


def _run_corpus(corpus: str, args: argparse.Namespace) -> dict[str, Any]:
    corpus_config = CORPORA[corpus]
    candidates = args.candidates or corpus_config["candidates"]
    claims = args.claims or corpus_config["claims"]
    corpus_args = argparse.Namespace(
        candidates=candidates,
        claims=claims,
        seed=args.seed,
        affected_share=args.affected_share,
        not_affected_share=args.not_affected_share,
        changed_share=args.changed_share,
    )
    temp_root = Path(
        tempfile.mkdtemp(prefix="benchmark-prefilter-{}-".format(corpus))
    )
    _assert_temp_root(temp_root)
    scenarios = args.scenarios or list(PERFORMANCE_GATES)
    report: dict[str, Any] = {
        "corpus": corpus,
        "candidates": candidates,
        "claims": claims,
        "warmup_runs": WARMUP_RUNS,
        "measured_runs": MEASURED_RUNS,
        "scenarios": {},
        "status": "complete",
    }
    try:
        definitions = _scenario_definitions(args.changed_share)
        for name in scenarios:
            if name not in definitions:
                report["scenarios"][name] = {
                    "status": "incomplete",
                    "error": "unknown scenario",
                }
                report["status"] = "incomplete"
                continue
            try:
                report["scenarios"][name] = _run_scenario(
                    name, definitions[name], corpus_args, temp_root
                )
            except SystemExit as error:
                report["scenarios"][name] = {
                    "status": "incomplete",
                    "error": str(error),
                }
                report["status"] = "incomplete"
            except Exception as error:  # pragma: no cover - defensive
                report["scenarios"][name] = {
                    "status": "incomplete",
                    "error": "{}: {}".format(type(error).__name__, error),
                }
                report["status"] = "incomplete"
    finally:
        shutil.rmtree(temp_root, ignore_errors=True)
    return report


def _print_report(report: dict[str, Any]) -> None:
    print(
        "Benchmark corpus {}: candidates={}, claims={}".format(
            report["corpus"], report["candidates"], report["claims"]
        )
    )
    print(
        "Methodology: {} warm-up + {} measured runs; median whole-phase "
        "wall time; same Stage 3 build for both arms.".format(
            report["warmup_runs"], report["measured_runs"]
        )
    )
    for name, scenario in report["scenarios"].items():
        if scenario.get("status") == "incomplete":
            print("  {}: INCOMPLETE ({})".format(name, scenario.get("error")))
            continue
        ratio = scenario.get("ratio_enabled_over_disabled")
        gate = scenario.get("performance_gate")
        passed = scenario.get("performance_gate_passed")
        ratio_text = "{:.3f}x".format(ratio) if ratio is not None else "n/a"
        print(
            "  {}: disabled={:.4f}s enabled={:.4f}s ratio={} (gate <={}) "
            "equivalence={} counters={} enabled_writes={}".format(
                name,
                scenario["disabled_median_seconds"],
                scenario["enabled_median_seconds"],
                ratio_text,
                gate,
                "" if passed else " FAILED",
                scenario.get("persistence_equivalent"),
                scenario.get("counter_expectations_met"),
                scenario.get("enabled_writes"),
            )
        )
        if "stale_semantics_proof" in scenario:
            print("    stale-semantics proof: {}".format(
                scenario["stale_semantics_proof"]
            ))
    print("Corpus status: {}".format(report["status"]))


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--corpus",
        choices=("small", "production", "both"),
        default="small",
        help="Corpus to benchmark (default: small).",
    )
    parser.add_argument(
        "--scenarios",
        default=None,
        help="Comma-separated scenario subset (default: all).",
    )
    parser.add_argument(
        "--candidates", type=int, default=None, help="Override the corpus size."
    )
    parser.add_argument(
        "--claims", type=int, default=None, help="Override the claim count."
    )
    parser.add_argument("--seed", type=int, default=base.DEFAULT_SEED)
    parser.add_argument(
        "--affected-share", type=float, default=base.DEFAULT_AFFECTED_SHARE
    )
    parser.add_argument(
        "--not-affected-share",
        type=float,
        default=base.DEFAULT_NOT_AFFECTED_SHARE,
    )
    parser.add_argument(
        "--changed-share",
        type=float,
        default=0.10,
        help="Share of candidates mutated in the 'changed' scenario.",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Write the JSON report to this path.",
    )
    args = parser.parse_args(argv)
    _validate_args(args)
    return args


def _validate_args(args: argparse.Namespace) -> None:
    """Fail closed on invalid inputs before touching any database."""
    if args.candidates is not None and args.candidates <= 0:
        raise SystemExit("--candidates must be a positive integer.")
    if args.claims is not None and args.claims <= 0:
        raise SystemExit("--claims must be a positive integer.")
    if args.candidates is not None and args.claims is not None:
        if args.claims < args.candidates:
            raise SystemExit("--claims must be at least --candidates.")
    for name in ("affected_share", "not_affected_share"):
        value = getattr(args, name)
        if not 0.0 < value < 1.0:
            raise SystemExit(
                "--{} must be between 0 and 1.".format(name.replace("_", "-"))
            )
    if args.affected_share + args.not_affected_share >= 1.0:
        raise SystemExit(
            "--affected-share and --not-affected-share must sum below 1."
        )
    if not 0.0 < args.changed_share <= 1.0:
        raise SystemExit("--changed-share must be between 0 and 1.")
    if args.scenarios:
        unknown = [
            name
            for name in args.scenarios
            if name not in PERFORMANCE_GATES
        ]
        if unknown:
            raise SystemExit(
                "Unknown scenarios: {}.".format(", ".join(sorted(unknown)))
            )


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    if args.scenarios:
        args.scenarios = [
            name.strip() for name in args.scenarios.split(",") if name.strip()
        ]
    corpora = ("small", "production") if args.corpus == "both" else (args.corpus,)
    reports = {}
    for corpus in corpora:
        reports[corpus] = _run_corpus(corpus, args)
        _print_report(reports[corpus])
        print()

    if args.output:
        output_path = Path(args.output)
        output_path.write_text(
            json.dumps(reports, indent=2, sort_keys=True), encoding="utf-8"
        )
        print("Report written to {}".format(output_path))

    # Gates: every completed scenario must pass its performance gate and all
    # correctness gates; an incomplete corpus is never claimed as passing.
    failures: list[str] = []
    for corpus, report in reports.items():
        if report["status"] != "complete":
            failures.append("{}: corpus incomplete".format(corpus))
        for name, scenario in report["scenarios"].items():
            if scenario.get("status") == "incomplete":
                continue
            if not scenario.get("performance_gate_passed"):
                failures.append("{}: performance gate failed".format(name))
            if not scenario.get("persistence_equivalent"):
                failures.append(
                    "{}: persistence equivalence failed".format(name)
                )
            if not scenario.get("counter_expectations_met"):
                failures.append("{}: counter expectations failed".format(name))
            if scenario.get("zero_writes_for_skips") is False:
                failures.append("{}: writes detected for skips".format(name))
            proof = scenario.get("stale_semantics_proof")
            if proof and not all(proof.values()):
                failures.append(
                    "{}: stale-semantics proof failed".format(name)
                )
    if failures:
        print("BENCHMARK FAILED:", file=sys.stderr)
        for failure in failures:
            print("  - {}".format(failure), file=sys.stderr)
        return 1
    print("All completed benchmarks passed their gates.")
    return 0


_main = main


if __name__ == "__main__":
    raise SystemExit(main())