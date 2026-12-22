"""Regression test for eager annotation evaluation during application import.

Python 3.13 evaluates function annotations while the module body executes, so a
forward reference to a class defined later aborted the import of
``security_agent.application``. The test imports the module in a fresh
interpreter, the same path the installed CLI uses.
"""

import os
import subprocess
import sys
from pathlib import Path


_REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
_SOURCE_ROOT = _REPOSITORY_ROOT / "src"


def test_application_module_imports_in_a_fresh_interpreter() -> None:
    environment = dict(os.environ)
    python_path = environment.get("PYTHONPATH")
    environment["PYTHONPATH"] = (
        str(_SOURCE_ROOT)
        if not python_path
        else os.pathsep.join((str(_SOURCE_ROOT), python_path))
    )

    result = subprocess.run(
        [sys.executable, "-c", "import security_agent.application"],
        cwd=_REPOSITORY_ROOT,
        env=environment,
        capture_output=True,
        text=True,
        timeout=60,
    )

    assert result.returncode == 0, result.stderr
