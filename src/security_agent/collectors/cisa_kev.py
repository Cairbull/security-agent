"""Collector for the official CISA Known Exploited Vulnerabilities JSON catalog."""

from datetime import date, datetime
import re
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


CISA_KEV_JSON_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)
CISA_KEV_CATALOG_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
_CVE_ID_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}\Z")
_REQUIRED_VULNERABILITY_FIELDS = (
    "cveID",
    "vendorProject",
    "product",
    "vulnerabilityName",
    "dateAdded",
    "shortDescription",
    "requiredAction",
    "dueDate",
)


def _is_iso_date(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        return date.fromisoformat(value).isoformat() == value
    except ValueError:
        return False


def _parse_catalog(payload: Any) -> tuple[RawSourceRecord, ...]:
    if not isinstance(payload, dict):
        raise CollectorParsingError("CISA KEV response must be a JSON object.")
    catalog_version = payload.get("catalogVersion")
    date_released = payload.get("dateReleased")
    count = payload.get("count")
    vulnerabilities = payload.get("vulnerabilities")
    if not isinstance(catalog_version, str) or not catalog_version.strip():
        raise CollectorParsingError("CISA KEV catalogVersion is invalid.")
    if not isinstance(date_released, str):
        raise CollectorParsingError("CISA KEV dateReleased is invalid.")
    try:
        parsed_release = datetime.fromisoformat(
            date_released[:-1] + "+00:00" if date_released.endswith("Z") else date_released
        )
    except ValueError as error:
        raise CollectorParsingError("CISA KEV dateReleased is invalid.") from error
    if parsed_release.tzinfo is None or parsed_release.utcoffset() is None:
        raise CollectorParsingError("CISA KEV dateReleased must include a timezone.")
    if type(count) is not int or count < 0:
        raise CollectorParsingError("CISA KEV count is invalid.")
    if not isinstance(vulnerabilities, list) or len(vulnerabilities) != count:
        raise CollectorParsingError(
            "CISA KEV vulnerabilities does not match the catalog count."
        )

    records = []
    seen_ids: set[str] = set()
    for entry in vulnerabilities:
        if not isinstance(entry, dict):
            raise CollectorParsingError(
                "CISA KEV catalog contains an invalid vulnerability entry."
            )
        for field in _REQUIRED_VULNERABILITY_FIELDS:
            value = entry.get(field)
            if not isinstance(value, str) or not value.strip():
                raise CollectorParsingError(
                    "CISA KEV vulnerability has an invalid required field."
                )
        cve_id = entry["cveID"]
        if not _CVE_ID_PATTERN.fullmatch(cve_id):
            raise CollectorParsingError("CISA KEV vulnerability has an invalid CVE ID.")
        if cve_id in seen_ids:
            raise CollectorParsingError("CISA KEV catalog contains a duplicate CVE ID.")
        if not _is_iso_date(entry["dateAdded"]) or not _is_iso_date(entry["dueDate"]):
            raise CollectorParsingError("CISA KEV vulnerability has an invalid date.")
        seen_ids.add(cve_id)
        records.append(
            RawSourceRecord(
                external_record_id=cve_id,
                payload=entry,
                source_url=CISA_KEV_CATALOG_URL,
            )
        )
    return tuple(records)


class CisaKevCollector:
    """Fetch and validate one complete CISA KEV catalog snapshot."""

    source_code = "cisa_kev"

    def __init__(
        self,
        network_policy: NetworkPolicy | None = None,
        *,
        client: httpx.Client | None = None,
    ) -> None:
        if network_policy is not None and not isinstance(network_policy, NetworkPolicy):
            raise TypeError("network_policy must be a NetworkPolicy or None.")
        if client is not None and not isinstance(client, httpx.Client):
            raise TypeError("client must be an httpx.Client or None.")
        self._network_policy = network_policy or NetworkPolicy()
        self._client = client

    def fetch_page(
        self,
        cursor: str | None = None,
        context: SyncContext | None = None,
    ) -> CollectorPage:
        if cursor is not None:
            raise CollectorCursorError("CISA KEV full snapshots do not accept a cursor.")
        if not isinstance(context, SyncContext) or context.mode != "full_snapshot":
            raise CollectorResponseError(
                "CISA KEV collection requires a full_snapshot SyncContext."
            )

        try:
            if self._client is not None:
                response = self._client.get(
                    CISA_KEV_JSON_URL,
                    timeout=self._network_policy.request_timeout_seconds,
                )
            else:
                with httpx.Client() as client:
                    response = client.get(
                        CISA_KEV_JSON_URL,
                        timeout=self._network_policy.request_timeout_seconds,
                    )
        except httpx.TimeoutException as error:
            raise CollectorTimeoutError("CISA KEV request timed out.") from error
        except httpx.NetworkError as error:
            raise CollectorNetworkError("CISA KEV network request failed.") from error
        except httpx.RequestError as error:
            raise CollectorNetworkError("CISA KEV request could not be completed.") from error

        if response.status_code == 429:
            raise CollectorRateLimitError("CISA KEV rate limit was reached.")
        if response.status_code in {500, 502, 503, 504}:
            raise CollectorNetworkError(
                "CISA KEV temporarily failed with HTTP {}.".format(response.status_code)
            )
        if not 200 <= response.status_code < 300:
            raise CollectorResponseError(
                "CISA KEV returned HTTP {}.".format(response.status_code)
            )
        try:
            payload = response.json()
        except (ValueError, UnicodeDecodeError) as error:
            raise CollectorParsingError("CISA KEV response is not valid JSON.") from error

        return CollectorPage(_parse_catalog(payload), None, False)


__all__ = ["CISA_KEV_CATALOG_URL", "CISA_KEV_JSON_URL", "CisaKevCollector"]
