"""Smoke coverage for the opt-in Stage 3 prefilter benchmark script.

The benchmark itself is never run by the default suite (it seeds temporary
databases and measures wall-clock time). These tests only verify that the
script is importable, that its approved methodology constants match the
approved contract, that its argument validation fails closed before touching
any database, and that its temporary-directory guard refuses production
paths.
"""

import importlib.util
from pathlib import Path

import pytest


ROOT = Path(__file__).parents[2]
SCRIPT_PATH = ROOT / "scripts" / "benchmark_prefilter.py"


def _load_module():
    spec = importlib.util.spec_from_file_location(
        "benchmark_prefilter", SCRIPT_PATH
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_script_is_importable_and_not_collected():
    module = _load_module()
    assert callable(module.main)
    assert callable(module._main)
    # The script lives outside the package and uses its own entry point.
    assert SCRIPT_PATH.parent.name == "scripts"


def test_approved_corpora_and_methodology():
    module = _load_module()
    assert module.CORPORA["small"] == {"candidates": 2000, "claims": 23000}
    assert module.CORPORA["production"] == {
        "candidates": 14956,
        "claims": 172960,
    }
    assert module.WARMUP_RUNS == 2
    assert module.MEASURED_RUNS == 7


def test_approved_performance_gates():
    module = _load_module()
    assert module.PERFORMANCE_GATES == {
        "unchanged": 0.50,
        "fresh": 1.05,
        "changed": 1.10,
        "missing_receipt": 1.10,
        "malformed_receipt": 1.10,
        "stale_semantics": 1.10,
        "guard_unsupported": 1.10,
        "post_refresh": 0.50,
    }


@pytest.mark.parametrize(
    "argv",
    [
        ["--candidates", "0"],
        ["--candidates", "-1"],
        ["--claims", "0"],
        ["--candidates", "10", "--claims", "9"],
        ["--affected-share", "0"],
        ["--affected-share", "1.0"],
        ["--not-affected-share", "-0.1"],
        ["--affected-share", "0.8", "--not-affected-share", "0.8"],
        ["--changed-share", "0"],
        ["--changed-share", "1.5"],
        ["--scenarios", "no_such_scenario"],
    ],
)
def test_invalid_arguments_fail_closed_without_touching_databases(argv):
    module = _load_module()
    with pytest.raises(SystemExit):
        module._parse_args(argv)


def test_temp_root_guard_refuses_foreign_paths():
    module = _load_module()
    import tempfile

    temp_root = Path(tempfile.mkdtemp(prefix="benchmark-prefilter-guard-"))
    try:
        # A database outside the temp root is refused.
        with pytest.raises(SystemExit):
            module._assert_db_inside_temp_root(
                temp_root, Path("/tmp/some-production.sqlite3")
            )
        # Paths inside the temp root are accepted.
        accepted = module._assert_db_inside_temp_root(
            temp_root, temp_root / "run.sqlite3"
        )
        assert accepted.parent == temp_root.resolve()
    finally:
        temp_root.joinpath("run.sqlite3").unlink(missing_ok=True)
        temp_root.rmdir()


__all__ = []