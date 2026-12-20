"""Smoke coverage for the opt-in state-version overhead benchmark script.

The benchmark itself is never run by the default suite (it seeds large
temporary databases and measures wall-clock time). These tests only verify
that the script is importable, that its argument validation fails closed
before touching any database, and that its temporary-directory guard refuses
production paths.
"""

import importlib.util
from pathlib import Path

import pytest


ROOT = Path(__file__).parents[2]
SCRIPT_PATH = ROOT / "scripts" / "benchmark_state_version_overhead.py"


def _load_module():
    spec = importlib.util.spec_from_file_location(
        "benchmark_state_version_overhead", SCRIPT_PATH
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_script_is_importable_and_not_collected():
    module = _load_module()
    assert callable(module._main)
    assert module.DEFAULT_CANDIDATES > 0
    assert module.DEFAULT_SYNC_WRITES > 0
    # The script lives outside the package and uses its own entry point.
    assert SCRIPT_PATH.parent.name == "scripts"


@pytest.mark.parametrize(
    "argv",
    [
        ["--candidates", "0"],
        ["--candidates", "-1"],
        ["--candidates", "10", "--claims", "9"],
        ["--candidates", "10", "--affected-share", "1.5"],
        ["--candidates", "10", "--not-affected-share", "-0.1"],
        ["--candidates", "10", "--affected-share", "0.8", "--not-affected-share", "0.8"],
        ["--candidates", "10", "--sync-writes", "-1"],
    ],
)
def test_invalid_arguments_fail_closed_without_touching_databases(argv):
    module = _load_module()
    with pytest.raises(SystemExit):
        module._main(argv)


def test_temp_root_guard_refuses_production_paths():
    module = _load_module()
    # The shared guard comes from the base benchmark module; verify both the
    # production database path and an arbitrary directory are refused.
    for refused in (
        Path("/var/lib/security-agent/security-agent.sqlite3"),
        Path.cwd() / "benchmark.sqlite3",
    ):
        with pytest.raises(SystemExit):
            module.base._assert_temp_root(refused)