"""Collector for the official NGINX Security Advisories XML source."""

from hashlib import sha256
import re
from typing import Any
from xml.etree import ElementTree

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


NGINX_SECURITY_XML_URL = (
    "https://raw.githubusercontent.com/nginx/nginx.org/main/"
    "xml/en/security_advisories.xml"
)
NGINX_SECURITY_PAGE_URL = "https://nginx.org/en/security_advisories.html"
MAX_NGINX_SECURITY_XML_BYTES = 1024 * 1024
_CVE_PATTERN = re.compile(r"(?:CVE-)?([0-9]{4}-[0-9]{4,})\Z", re.IGNORECASE)
_IDENTIFIER_URL_ATTRIBUTES = ("href", "advisory")


def _required_attribute(element: ElementTree.Element, name: str) -> str:
    value = element.get(name)
    if not isinstance(value, str) or not value.strip():
        raise CollectorParsingError(
            "NGINX Security XML contains an item without a valid {} attribute.".format(
                name
            )
        )
    return value.strip()


def _external_record_id(attributes: dict[str, str]) -> str:
    cve_value = attributes.get("cve")
    if cve_value is not None:
        match = _CVE_PATTERN.fullmatch(cve_value.strip())
        if match is None:
            raise CollectorParsingError(
                "NGINX Security XML contains an invalid CVE identifier."
            )
        return "CVE-{}".format(match.group(1))

    core_id = attributes.get("core")
    if isinstance(core_id, str) and core_id.strip():
        return "CORE:{}".format(core_id.strip())

    for attribute_name in _IDENTIFIER_URL_ATTRIBUTES:
        source_identifier = attributes.get(attribute_name)
        if isinstance(source_identifier, str) and source_identifier.strip():
            digest = sha256(source_identifier.strip().encode("utf-8")).hexdigest()
            return "URL-SHA256:{}".format(digest)

    raise CollectorParsingError(
        "NGINX Security XML item has no stable CVE, CORE, or advisory URL identifier."
    )


def _record_payload(item: ElementTree.Element) -> dict[str, Any]:
    if item.text and item.text.strip():
        raise CollectorParsingError(
            "NGINX Security XML item contains unsupported text content."
        )
    patches: list[dict[str, str]] = []
    for child in item:
        if child.tag != "patch":
            raise CollectorParsingError(
                "NGINX Security XML item contains an unsupported child element."
            )
        patch_name = child.get("name")
        if not isinstance(patch_name, str) or not patch_name.strip():
            raise CollectorParsingError(
                "NGINX Security XML patch has no valid name attribute."
            )
        if list(child) or (child.text and child.text.strip()):
            raise CollectorParsingError(
                "NGINX Security XML patch has unsupported nested content."
            )
        patches.append(dict(child.attrib))

    return {"attributes": dict(item.attrib), "patches": patches}


def _parse_catalog(xml_payload: bytes) -> tuple[RawSourceRecord, ...]:
    if not xml_payload:
        raise CollectorParsingError("NGINX Security XML response is empty.")
    if len(xml_payload) > MAX_NGINX_SECURITY_XML_BYTES:
        raise CollectorParsingError("NGINX Security XML response is too large.")

    try:
        root = ElementTree.fromstring(xml_payload)
    except (ElementTree.ParseError, ValueError, RecursionError) as error:
        raise CollectorParsingError(
            "NGINX Security response is not a complete, valid XML document."
        ) from error

    if root.tag != "article":
        raise CollectorParsingError(
            "NGINX Security XML has an unexpected root element."
        )
    sections = root.findall("./section/security")
    if len(sections) != 1:
        raise CollectorParsingError(
            "NGINX Security XML must contain exactly one security catalog."
        )
    security = sections[0]
    items = list(security)
    if not items or any(item.tag != "item" for item in items):
        raise CollectorParsingError(
            "NGINX Security XML has no complete advisory item list."
        )

    records: list[RawSourceRecord] = []
    seen_ids: set[str] = set()
    for item in items:
        name = _required_attribute(item, "name")
        attributes = dict(item.attrib)
        record_id = _external_record_id(attributes)
        if record_id in seen_ids:
            raise CollectorParsingError(
                "NGINX Security XML contains a duplicate advisory identifier."
            )
        seen_ids.add(record_id)
        records.append(
            RawSourceRecord(
                external_record_id=record_id,
                payload={"name": name, **_record_payload(item)},
                source_url=NGINX_SECURITY_PAGE_URL,
            )
        )
    return tuple(records)


class NginxSecurityCollector:
    """Fetch one complete, validated NGINX security advisory snapshot."""

    source_code = "nginx_security"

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
            raise CollectorCursorError(
                "NGINX Security full snapshots do not accept a cursor."
            )
        if not isinstance(context, SyncContext) or context.mode != "full_snapshot":
            raise CollectorResponseError(
                "NGINX Security collection requires a full_snapshot SyncContext."
            )

        try:
            if self._client is not None:
                response = self._client.get(
                    NGINX_SECURITY_XML_URL,
                    timeout=self._network_policy.request_timeout_seconds,
                )
            else:
                with httpx.Client() as client:
                    response = client.get(
                        NGINX_SECURITY_XML_URL,
                        timeout=self._network_policy.request_timeout_seconds,
                    )
        except httpx.TimeoutException as error:
            raise CollectorTimeoutError("NGINX Security request timed out.") from error
        except httpx.NetworkError as error:
            raise CollectorNetworkError(
                "NGINX Security network request failed."
            ) from error
        except httpx.RequestError as error:
            raise CollectorNetworkError(
                "NGINX Security request could not be completed."
            ) from error

        if response.status_code == 429:
            raise CollectorRateLimitError(
                "NGINX Security source rate limit was reached."
            )
        if response.status_code in {500, 502, 503, 504}:
            raise CollectorNetworkError(
                "NGINX Security source temporarily failed with HTTP {}.".format(
                    response.status_code
                )
            )
        if not 200 <= response.status_code < 300:
            raise CollectorResponseError(
                "NGINX Security source returned HTTP {}.".format(response.status_code)
            )

        records = _parse_catalog(response.content)
        return CollectorPage(records, None, False)


__all__ = [
    "MAX_NGINX_SECURITY_XML_BYTES",
    "NGINX_SECURITY_PAGE_URL",
    "NGINX_SECURITY_XML_URL",
    "NginxSecurityCollector",
]
