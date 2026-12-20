"""Semantics/build identity digest for the Assessment evaluation code."""

from pathlib import Path

import pytest

from security_agent.assessment import semantics_identity
from security_agent.assessment.exceptions import AssessmentSemanticsError
from security_agent.assessment.semantics_identity import (
    ASSESSMENT_SEMANTICS_SCHEME,
    compute_semantics_identity,
    get_semantics_identity,
    reset_semantics_identity_cache,
)


def _is_sha256_hex(value):
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in "0123456789abcdef" for character in value)
    )


def test_scheme_constant():
    assert ASSESSMENT_SEMANTICS_SCHEME == "sa-semantics-v1-sha256"


def test_computed_identity_is_deterministic_sha256_hex():
    first = compute_semantics_identity()
    second = compute_semantics_identity()
    assert first == second
    assert _is_sha256_hex(first)


def test_cached_identity_matches_computation_and_cache_can_be_reset(monkeypatch):
    reset_semantics_identity_cache()
    try:
        cached = get_semantics_identity()
        assert cached == compute_semantics_identity()
        # The cached accessor returns the same value without recomputing.
        calls = []
        original = semantics_identity.compute_semantics_identity
        monkeypatch.setattr(
            semantics_identity,
            "compute_semantics_identity",
            lambda: calls.append(True) or original(),
        )
        assert get_semantics_identity() == cached
        assert calls == []

        reset_semantics_identity_cache()
        get_semantics_identity()
        assert calls == [True]
    finally:
        reset_semantics_identity_cache()


def test_identity_covers_required_sources(monkeypatch, tmp_path):
    reset_semantics_identity_cache()
    try:
        sources = semantics_identity._collect_source_files()
        assert "application.py" in sources
        assert "vulnerability/ubuntu_oval_affected_products.py" in sources
        assessment_files = [
            key for key in sources if key.startswith("assessment/")
        ]
        assert assessment_files
        assert all(_is_sha256_hex(digest) for digest in sources.values())

        # A change to any hashed source changes the identity: simulate it by
        # hashing against a copied tree with one modified file.
        package_root = semantics_identity._PACKAGE_ROOT
        mirror = tmp_path / "mirror"
        for relative in sources:
            target = mirror / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((package_root / relative).read_bytes())
        monkeypatch.setattr(semantics_identity, "_PACKAGE_ROOT", mirror)
        baseline = compute_semantics_identity()
        (mirror / "assessment" / sorted(assessment_files)[0].split("/", 1)[1]).write_text(
            "# modified\n"
        )
        assert compute_semantics_identity() != baseline
    finally:
        reset_semantics_identity_cache()


def test_missing_source_fails_closed(monkeypatch, tmp_path):
    reset_semantics_identity_cache()
    try:
        # A complete minimal tree computes an identity.
        complete = tmp_path / "complete"
        (complete / "assessment").mkdir(parents=True)
        (complete / "assessment" / "module.py").write_text("VALUE = 1\n")
        (complete / "application.py").write_text("APP = 1\n")
        (complete / "vulnerability").mkdir()
        (complete / "vulnerability" / "ubuntu_oval_affected_products.py").write_text(
            "DERIVE = 1\n"
        )
        monkeypatch.setattr(semantics_identity, "_PACKAGE_ROOT", complete)
        assert _is_sha256_hex(compute_semantics_identity())

        # A missing directory fails closed.
        monkeypatch.setattr(semantics_identity, "_PACKAGE_ROOT", tmp_path / "absent")
        with pytest.raises(AssessmentSemanticsError, match="missing"):
            compute_semantics_identity()

        # An empty assessment directory fails closed.
        empty = tmp_path / "empty"
        (empty / "assessment").mkdir(parents=True)
        (empty / "application.py").write_text("APP = 1\n")
        (empty / "vulnerability").mkdir()
        (empty / "vulnerability" / "ubuntu_oval_affected_products.py").write_text(
            "DERIVE = 1\n"
        )
        monkeypatch.setattr(semantics_identity, "_PACKAGE_ROOT", empty)
        with pytest.raises(AssessmentSemanticsError, match="no Python source"):
            compute_semantics_identity()

        # A missing individual module fails closed.
        partial = tmp_path / "partial"
        (partial / "assessment").mkdir(parents=True)
        (partial / "assessment" / "module.py").write_text("VALUE = 1\n")
        (partial / "application.py").write_text("APP = 1\n")
        (partial / "vulnerability").mkdir()
        monkeypatch.setattr(semantics_identity, "_PACKAGE_ROOT", partial)
        with pytest.raises(AssessmentSemanticsError, match="missing"):
            compute_semantics_identity()
    finally:
        reset_semantics_identity_cache()


def test_config_constants_are_baked_into_the_identity(monkeypatch):
    original = compute_semantics_identity()

    monkeypatch.setattr(semantics_identity, "PRODUCTION_POLICY_VERSION", "policy-x")
    assert compute_semantics_identity() != original

    monkeypatch.setattr(semantics_identity, "__version__", "99.99.99")
    assert compute_semantics_identity() != original

    monkeypatch.setattr(
        semantics_identity, "ASSESSMENT_HASH_SCHEME", "some-other-scheme"
    )
    assert compute_semantics_identity() != original

    monkeypatch.setattr(
        semantics_identity, "ASSESSMENT_SEMANTICS_SCHEME", "sa-semantics-v2-sha256"
    )
    assert compute_semantics_identity() != original