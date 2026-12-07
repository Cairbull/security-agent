import ast
from datetime import datetime, timezone
from enum import StrEnum
from pathlib import Path

import pytest

from security_agent import assessment
from security_agent.assessment.dto import ASSESSMENT_STATUSES, AssessmentData
from security_agent.assessment.exceptions import AssessmentInputValidationError
from security_agent.assessment.status import AssessmentStatus


def _assessment(status):
    return AssessmentData(
        vulnerability_id=1,
        inventory_snapshot_id=2,
        status=status,
        policy_version="policy-1",
        engine_version="engine-1",
        engine_build_ref=None,
        decision_trace={},
        reason_code="test",
        summary="test assessment",
        supersedes_assessment_id=None,
        evaluated_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
    )


def test_assessment_status_has_exact_persisted_values_and_is_str_enum():
    assert issubclass(AssessmentStatus, StrEnum)
    assert frozenset(status.value for status in AssessmentStatus) == {
        "affected",
        "not_affected",
        "unknown",
        "needs_review",
    }
    assert {str(status) for status in AssessmentStatus} == {
        "affected",
        "not_affected",
        "unknown",
        "needs_review",
    }


def test_persistence_status_set_is_derived_and_existing_values_are_accepted():
    assert ASSESSMENT_STATUSES == frozenset(status.value for status in AssessmentStatus)
    assert len(ASSESSMENT_STATUSES) == 4

    for status in AssessmentStatus:
        data = _assessment(status.value)
        assert data.status == status.value

    with pytest.raises(AssessmentInputValidationError, match="Unsupported Assessment status"):
        _assessment("not-a-status")


def test_status_is_exported_from_the_assessment_package():
    assert assessment.AssessmentStatus is AssessmentStatus


def test_status_module_and_product_evaluator_do_not_import_persistence_dto():
    modules = (
        AssessmentStatus.__module__,
        "security_agent.assessment.product_evaluation",
    )
    for module_name in modules:
        module = __import__(module_name, fromlist=["__file__"])
        tree = ast.parse(Path(module.__file__).read_text(encoding="utf-8"))
        imports = {
            node.module
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom)
        }
        assert "security_agent.assessment.dto" not in imports
