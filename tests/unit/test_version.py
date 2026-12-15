"""Focused checks that the application version has a single source of truth."""

import re
import tomllib
from pathlib import Path

import security_agent


_REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
_PYPROJECT = _REPOSITORY_ROOT / "pyproject.toml"
_PRODUCTION_COMPOSE = _REPOSITORY_ROOT / "compose.production.yaml"


def _project_metadata() -> dict:
    with _PYPROJECT.open("rb") as handle:
        return tomllib.load(handle)


def test_runtime_version_is_a_release_version():
    assert re.fullmatch(r"\d+\.\d+\.\d+", security_agent.__version__)


def test_pyproject_takes_its_version_from_the_package():
    metadata = _project_metadata()

    assert "version" not in metadata["project"]
    assert "version" in metadata["project"]["dynamic"]
    assert metadata["tool"]["setuptools"]["dynamic"]["version"] == {
        "attr": "security_agent.__version__"
    }


def test_production_image_tag_matches_the_package_version():
    compose_text = _PRODUCTION_COMPOSE.read_text(encoding="utf-8")
    match = re.search(
        r"^\s*image:\s*security-agent:(\S+)\s*$", compose_text, re.MULTILINE
    )

    assert match is not None, "compose.production.yaml must pin a security-agent image tag"
    assert match.group(1) == security_agent.__version__
