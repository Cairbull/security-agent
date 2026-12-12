from dataclasses import replace
from datetime import datetime, timezone

import pytest

from security_agent.assessment.dto import AssessmentData
from security_agent.assessment.status import AssessmentStatus
from security_agent.events.notification import generate_notification_event
from security_agent.notifications.exceptions import (
    NotificationFormattingError,
    NotificationMessageTooLongError,
)
from security_agent.notifications.formatting import (
    MAX_MESSAGE_LENGTH,
    UNKNOWN_VALUE,
    format_notification,
)


FINGERPRINT = "a" * 64


def _event(**changes):
    values = {
        "vulnerability_id": 10,
        "inventory_snapshot_id": 20,
        "status": AssessmentStatus.AFFECTED.value,
        "summary": "At least one component is affected.",
    }
    values.update(changes)
    assessment = AssessmentData(
        vulnerability_id=values["vulnerability_id"],
        inventory_snapshot_id=values["inventory_snapshot_id"],
        status=values["status"],
        policy_version="policy-v1",
        engine_version="engine-v1",
        engine_build_ref=None,
        decision_trace={},
        reason_code="component_affected",
        summary=values["summary"],
        supersedes_assessment_id=None,
        evaluated_at=datetime(2026, 2, 3, 4, 5, 6, 123456, tzinfo=timezone.utc),
    )
    event = generate_notification_event(
        assessment,
        input_fingerprint=FINGERPRINT,
        cve_id=values.get("cve_id", "CVE-2026-1234"),
        source=values.get("source", "nvd"),
        inventory_snapshot_at=values.get(
            "inventory_snapshot_at", "2026-01-02T03:04:05.000000Z"
        ),
    )
    assert event is not None
    return event


def test_formats_all_required_plain_text_content():
    text = format_notification(_event())
    assert "CVE: CVE-2026-1234" in text
    assert "Assessment status: AFFECTED" in text
    assert "Reason: component_affected" in text
    assert "Summary: At least one component is affected." in text
    assert "Source: nvd" in text
    assert "Inventory snapshot: 20" in text
    assert "Inventory snapshot time: 2026-01-02T03:04:05.000000Z" in text
    assert "Vulnerability ID: 10" in text
    assert "Assessment evaluated at: 2026-02-03T04:05:06.123456Z" in text


def test_missing_optional_values_are_explicit():
    text = format_notification(
        _event(cve_id=None, source=None, inventory_snapshot_at=None)
    )
    assert "CVE: {}".format(UNKNOWN_VALUE) in text
    assert "Source: {}".format(UNKNOWN_VALUE) in text
    assert "Inventory snapshot time: {}".format(UNKNOWN_VALUE) in text


def test_output_has_no_html_or_markdown_markup():
    text = format_notification(_event(cve_id="CVE-2026-<b>1</b>", source="nvd"))
    assert "<b>" in text
    assert "</b>" in text
    assert "&lt;" not in text
    assert "<b>1</b>" in text


def test_special_characters_are_preserved_verbatim():
    summary = "A & B <tag> *bold* _italic_ [link](url) 'quote' \"double\""
    text = format_notification(_event(summary=summary))
    assert "Summary: {}".format(summary) in text
    assert "&amp;" not in text
    assert "&lt;" not in text


def test_exactly_maximum_length_is_accepted():
    baseline = format_notification(_event(summary="x"))
    padding = MAX_MESSAGE_LENGTH - len(baseline)
    event = _event(summary="x" + "y" * padding)
    text = format_notification(event)
    assert len(text) == MAX_MESSAGE_LENGTH


def test_oversized_message_is_rejected_without_truncation():
    baseline = format_notification(_event(summary="x"))
    padding = MAX_MESSAGE_LENGTH - len(baseline) + 1
    event = _event(summary="x" + "y" * padding)
    with pytest.raises(NotificationMessageTooLongError, match="4096"):
        format_notification(event)


def test_formatter_rejects_non_event_values():
    with pytest.raises(NotificationFormattingError, match="NotificationEvent"):
        format_notification("not an event")


def test_formatting_is_deterministic():
    event = _event()
    assert format_notification(event) == format_notification(event)
    assert format_notification(replace(event)) == format_notification(event)
