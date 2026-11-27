"""NVD CVE API 2.0 collector."""

import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx

from security_agent.collectors.context import SyncContext
from security_agent.collectors.contracts import CollectorPage, RawSourceRecord
from security_agent.collectors.errors import (
    CollectorCursorError,
    CollectorNetworkError,
    CollectorParsingError,
    CollectorRateLimitError,
    CollectorResponseError,
    CollectorTimeoutError,
)
from security_agent.sync.policy import NetworkPolicy


NVD_CVE_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
MAX_RESULTS_PER_PAGE = 2000
DEFAULT_RESULTS_PER_PAGE = MAX_RESULTS_PER_PAGE
_CURSOR_VERSION = 1
_CVE_ID_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}\Z")
_MAX_HTTP_ERROR_DETAIL_LENGTH = 500
_HTTP_URL_PATTERN = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
_QUERY_PATTERN = re.compile(r"\?[^\s\"'<>]*")
_SENSITIVE_HEADER_PATTERN = re.compile(
    r"(?i)([\"']?\b(?:apiKey|authorization)\b[\"']?\s*[:=]\s*)"
    r"(?:\"[^\"]*\"|'[^']*'|(?:Bearer\s+)?[^\s,;}]+)"
)


def _http_error_detail(response: httpx.Response) -> str | None:
    """Extract a short response diagnostic without exposing request secrets."""
    try:
        payload = response.json()
    except (ValueError, UnicodeDecodeError):
        payload = None

    detail = None
    if isinstance(payload, dict) and isinstance(payload.get("message"), str):
        detail = payload["message"].strip() or None
    if detail is None:
        try:
            detail = response.text.strip() or None
        except (RuntimeError, UnicodeDecodeError):
            detail = None
    if detail is None:
        return None

    try:
        api_key = response.request.headers.get("apiKey")
    except RuntimeError:
        api_key = None
    if api_key:
        detail = detail.replace(api_key, "[REDACTED]")

    detail = _HTTP_URL_PATTERN.sub("[URL REDACTED]", detail)
    detail = _QUERY_PATTERN.sub("?[QUERY REDACTED]", detail)
    detail = _SENSITIVE_HEADER_PATTERN.sub(r"\1[REDACTED]", detail)
    detail = " ".join(detail.split())
    return detail[:_MAX_HTTP_ERROR_DETAIL_LENGTH] or None


def _format_api_datetime(value: datetime, *, round_up: bool) -> str:
    """Format an aware timestamp without narrowing its window at millisecond precision."""
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise CollectorResponseError("NVD requests require timezone-aware window bounds.")
    normalized = value.astimezone(timezone.utc)
    remainder = normalized.microsecond % 1000
    rounded = normalized.replace(microsecond=(normalized.microsecond // 1000) * 1000)
    if round_up and remainder:
        try:
            rounded += timedelta(milliseconds=1)
        except OverflowError as error:
            raise CollectorResponseError(
                "NVD window bound is outside the supported timestamp range."
            ) from error
    return rounded.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _decode_cursor(cursor: str | None) -> int:
    if cursor is None:
        return 0
    if not isinstance(cursor, str) or not cursor.strip():
        raise CollectorCursorError("NVD cursor must be a non-empty versioned JSON string.")

    def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate cursor key")
            result[key] = value
        return result

    try:
        decoded = json.loads(cursor, object_pairs_hook=reject_duplicate_keys)
    except (json.JSONDecodeError, ValueError, RecursionError) as error:
        raise CollectorCursorError("NVD cursor is not valid JSON.") from error
    if (
        not isinstance(decoded, dict)
        or set(decoded) != {"version", "startIndex"}
        or type(decoded["version"]) is not int
        or decoded["version"] != _CURSOR_VERSION
        or type(decoded["startIndex"]) is not int
        or decoded["startIndex"] < 0
    ):
        raise CollectorCursorError("NVD cursor has an unsupported format or position.")
    return decoded["startIndex"]


def _encode_cursor(start_index: int) -> str:
    return json.dumps(
        {"version": _CURSOR_VERSION, "startIndex": start_index},
        separators=(",", ":"),
        sort_keys=True,
    )


def _parse_response(payload: Any, start_index: int) -> tuple[tuple[RawSourceRecord, ...], int]:
    if not isinstance(payload, dict):
        raise CollectorParsingError("NVD response must be a JSON object.")
    total_results = payload.get("totalResults")
    vulnerabilities = payload.get("vulnerabilities")
    response_start_index = payload.get("startIndex")
    response_page_size = payload.get("resultsPerPage")
    if type(total_results) is not int or total_results < 0:
        raise CollectorParsingError("NVD response has an invalid totalResults value.")
    if type(response_start_index) is not int or response_start_index != start_index:
        raise CollectorParsingError("NVD response has an unexpected startIndex value.")
    if (
        type(response_page_size) is not int
        or response_page_size < 1
        or response_page_size > MAX_RESULTS_PER_PAGE
    ):
        raise CollectorParsingError("NVD response has an invalid resultsPerPage value.")
    if not isinstance(vulnerabilities, list):
        raise CollectorParsingError("NVD response has no vulnerabilities array.")
    if not vulnerabilities and start_index < total_results:
        raise CollectorParsingError(
            "NVD returned an empty page before the reported result range ended."
        )

    records: list[RawSourceRecord] = []
    for item in vulnerabilities:
        if not isinstance(item, dict) or not isinstance(item.get("cve"), dict):
            raise CollectorParsingError("NVD response contains an invalid CVE entry.")
        cve = item["cve"]
        cve_id = cve.get("id")
        if not isinstance(cve_id, str) or not _CVE_ID_PATTERN.fullmatch(cve_id):
            raise CollectorParsingError("NVD response contains a CVE without a valid ID.")

        published = cve.get("published")
        updated = cve.get("lastModified")
        if published is not None and (not isinstance(published, str) or not published.strip()):
            raise CollectorParsingError("NVD CVE has an invalid published timestamp.")
        if updated is not None and (not isinstance(updated, str) or not updated.strip()):
            raise CollectorParsingError("NVD CVE has an invalid lastModified timestamp.")

        references = cve.get("references", [])
        if not isinstance(references, list):
            raise CollectorParsingError("NVD CVE has an invalid references array.")
        source_url = None
        for reference in references:
            if not isinstance(reference, dict):
                raise CollectorParsingError("NVD CVE contains an invalid reference.")
            url = reference.get("url")
            if isinstance(url, str) and url.strip():
                source_url = url
                break

        try:
            records.append(
                RawSourceRecord(
                    external_record_id=cve_id,
                    payload=cve,
                    source_published_at=published,
                    source_updated_at=updated,
                    source_url=source_url,
                )
            )
        except (TypeError, ValueError) as error:
            raise CollectorParsingError("NVD response contains an invalid CVE record.") from error

    if len(vulnerabilities) > MAX_RESULTS_PER_PAGE:
        raise CollectorParsingError("NVD response exceeds the configured page size.")
    next_index = start_index + len(vulnerabilities)
    return tuple(records), next_index if vulnerabilities and next_index < total_results else -1


class NvdCollector:
    """Fetch raw CVE records from NVD using the existing Collector contract."""

    source_code = "nvd"

    def __init__(
        self,
        network_policy: NetworkPolicy | None = None,
        *,
        client: httpx.Client | None = None,
        results_per_page: int = DEFAULT_RESULTS_PER_PAGE,
    ) -> None:
        if network_policy is not None and not isinstance(network_policy, NetworkPolicy):
            raise TypeError("network_policy must be a NetworkPolicy or None.")
        if type(results_per_page) is not int or not 1 <= results_per_page <= MAX_RESULTS_PER_PAGE:
            raise ValueError("results_per_page must be between 1 and 2000.")
        if client is not None and not isinstance(client, httpx.Client):
            raise TypeError("client must be an httpx.Client or None.")
        self._network_policy = network_policy or NetworkPolicy()
        self._client = client
        self._results_per_page = results_per_page

    def fetch_page(
        self,
        cursor: str | None = None,
        context: SyncContext | None = None,
    ) -> CollectorPage:
        if not isinstance(context, SyncContext):
            raise CollectorResponseError("NVD collection requires a SyncContext.")
        start_index = _decode_cursor(cursor)
        if context.phase == "initial_history":
            start_param, end_param = "pubStartDate", "pubEndDate"
        else:
            start_param, end_param = "lastModStartDate", "lastModEndDate"

        # NVD includes both bounds; outward rounding leaves the saved window intact.
        params = {
            start_param: _format_api_datetime(context.window_start, round_up=False),
            end_param: _format_api_datetime(context.window_end, round_up=True),
            "resultsPerPage": self._results_per_page,
            "startIndex": start_index,
        }
        request_url = httpx.URL(NVD_CVE_API_URL).copy_merge_params(params)
        request_url = request_url.copy_with(query=request_url.query + b"&noRejected")

        try:
            if self._client is not None:
                response = self._client.get(
                    request_url,
                    timeout=self._network_policy.request_timeout_seconds,
                )
            else:
                with httpx.Client(
                    timeout=self._network_policy.request_timeout_seconds
                ) as client:
                    response = client.get(request_url)
        except httpx.TimeoutException as error:
            raise CollectorTimeoutError("NVD request timed out.") from error
        except httpx.NetworkError as error:
            raise CollectorNetworkError("NVD network request failed.") from error
        except httpx.RequestError as error:
            raise CollectorNetworkError("NVD request could not be completed.") from error

        if response.status_code == 429:
            raise CollectorRateLimitError("NVD rate limit was reached.")
        if response.status_code in {500, 502, 503, 504}:
            raise CollectorNetworkError(
                "NVD temporarily failed with HTTP {}.".format(response.status_code)
            )
        if not 200 <= response.status_code < 300:
            detail = _http_error_detail(response)
            diagnostic = (
                "NVD returned HTTP {}: {}.".format(response.status_code, detail)
                if detail is not None
                else "NVD returned HTTP {}.".format(response.status_code)
            )
            raise CollectorResponseError(
                diagnostic
            )
        try:
            payload = response.json()
        except (ValueError, UnicodeDecodeError) as error:
            raise CollectorParsingError("NVD response is not valid JSON.") from error

        records, next_index = _parse_response(payload, start_index)
        if next_index < 0:
            return CollectorPage(records, None, False)
        return CollectorPage(records, _encode_cursor(next_index), True)


__all__ = ["NVD_CVE_API_URL", "NvdCollector"]
