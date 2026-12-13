#!/usr/bin/env python3
"""Regenerate the dpkg version ordering fixture.

Requires a working ``dpkg`` that supports ``--compare-versions``. By default
the host ``dpkg`` is used; set ``DPKG_COMMAND`` to run dpkg elsewhere, for
example inside a Debian container::

    DPKG_COMMAND="docker run --rm debian:bookworm-slim dpkg" \
        python3 tests/fixtures/generate_dpkg_version_ordering.py

The output fixture is committed, so the test suite and CI never need dpkg.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
from pathlib import Path

_FIXTURE_PATH = Path(__file__).with_name("dpkg_version_ordering.json")
_DPKG = shlex.split(os.environ.get("DPKG_COMMAND", "dpkg"))

_CASES: dict[str, list[tuple[str, str]]] = {
    "epoch": [
        ("1.0", "1:0.1"),
        ("1:1.0", "2:0.1"),
        ("0:1.0", "1.0"),
        ("007:1.1", "7:1.1"),
        ("1:1.1", "1:1.1"),
        ("2147483647:0.1", "1.0"),
    ],
    "upstream-numeric": [
        ("1.9", "1.10"),
        ("1.01", "1.1"),
        ("1.0", "1.0.0"),
        ("1.0.0", "1.0"),
        ("2.4.57", "2.4.6"),
        ("1.2.3.4.5", "1.2.3.4.6"),
        ("1.0", "1.0+"),
    ],
    "tilde": [
        ("1.0~rc1", "1.0"),
        ("1.0~rc1", "1.0~rc2"),
        ("1.0~~", "1.0~"),
        ("1.0~rc1", "1.0+git1"),
        ("1.0~~a", "1.0~"),
    ],
    "upstream-letters-and-punctuation": [
        ("1.0a", "1.0"),
        ("1.0a", "1.0b"),
        ("1.0A", "1.0a"),
        ("1.0+", "1.0."),
        ("1.0~~", "1.0~~a"),
    ],
    "revision": [
        ("1.0-1", "1.0-2"),
        ("1.0-9", "1.0-10"),
        ("1.0", "1.0-0"),
        ("1.0", "1.0-1"),
        ("1.0-0", "1.0-00"),
        ("1.0-1", "1.0-1.0"),
        ("1.0-1~", "1.0-1"),
        ("1.0-1+deb11u1", "1.0-1"),
        ("1.0-007", "1.0-7"),
    ],
    "ubuntu": [
        ("1.0-0ubuntu1", "1.0-0ubuntu2"),
        ("1.0-0ubuntu1", "1.0-0ubuntu1.1"),
        ("1.0-0ubuntu1~esm1", "1.0-0ubuntu1"),
        ("1.0-0ubuntu1~esm1", "1.0-0ubuntu1~esm2"),
        ("1.28.3-2ubuntu1.2", "1.28.3-2ubuntu1.10"),
        ("1.28.3-2ubuntu1", "1.28.3-2"),
    ],
    "backport": [
        ("1.0-1~bpo11+1", "1.0-1"),
        ("1.0-1~bpo10+1", "1.0-1~bpo11+1"),
        ("1.0-1~bpo11+1", "1.0-1~bpo11+2"),
    ],
    "real-world": [
        ("2.4.57-2", "2.4.57-2ubuntu0.1"),
        ("1:1.2.3-1", "1:1.2.3-1ubuntu0.1"),
        ("1:2.36.1-8+deb11u1", "1:2.36.1-8+deb12u1"),
        ("5.10.1-1", "5.10.1-1~deb11u1"),
    ],
}

# Versions that dpkg itself rejects with a syntax error. The comparator is
# stricter than dpkg in other respects, but every fixture entry here must be
# verifiably invalid for dpkg so the provenance stays honest.
_INVALID_VERSIONS = [
    ":1.0",
    "x:1.0",
    "1.0:",
    "1.0-",
    "1.0 1",
    "2147483648:1.0",
]


def _run_dpkg(*arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [*_DPKG, *arguments],
        capture_output=True,
        text=True,
        check=False,
    )


def _dpkg_version() -> str:
    completed = _run_dpkg("--version")
    if completed.returncode != 0:
        raise SystemExit("dpkg --version failed: {}".format(completed.stderr.strip()))
    match = re.search(r"version\s+(\S+)", completed.stdout)
    if match is None:
        raise SystemExit("Could not parse the dpkg version from its output.")
    return match.group(1)


def _ordering(left: str, right: str) -> str:
    for operator, expected in (("lt", "LESS"), ("eq", "EQUAL"), ("gt", "GREATER")):
        completed = _run_dpkg("--compare-versions", left, operator, right)
        if completed.returncode == 0:
            return expected
        if completed.returncode != 1:
            raise SystemExit(
                "dpkg could not compare {!r} and {!r}: {}".format(
                    left, right, completed.stderr.strip()
                )
            )
    raise SystemExit("dpkg reported no ordering for {!r} and {!r}.".format(left, right))


def _is_invalid(version: str) -> bool:
    completed = _run_dpkg("--compare-versions", version, "eq", version)
    if completed.returncode == 0:
        return False
    if completed.returncode == 2:
        return True
    raise SystemExit(
        "Unexpected dpkg result for {!r}: {}".format(version, completed.stderr.strip())
    )


def main() -> None:
    cases = [
        {"left": left, "right": right, "expected": _ordering(left, right), "category": category}
        for category, pairs in _CASES.items()
        for left, right in pairs
    ]
    invalid_versions = []
    for version in _INVALID_VERSIONS:
        if not _is_invalid(version):
            raise SystemExit(
                "dpkg accepted {!r}, so it cannot be listed as invalid.".format(version)
            )
        invalid_versions.append(version)

    payload = {
        "description": (
            "Expected Debian version orderings generated with "
            "dpkg --compare-versions."
        ),
        "generator": "tests/fixtures/generate_dpkg_version_ordering.py",
        "dpkg_version": _dpkg_version(),
        "cases": cases,
        "invalid_versions": invalid_versions,
    }
    _FIXTURE_PATH.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print("Wrote {} cases to {}".format(len(cases), _FIXTURE_PATH))


if __name__ == "__main__":
    main()
