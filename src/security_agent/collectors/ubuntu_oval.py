"""Collector for the Canonical Ubuntu OVAL CVE metadata feed.

Streams the bz2-compressed OVAL definitions feed for Ubuntu 26.04 LTS
(resolute), keeps only vulnerability definitions that carry package
(dpkginfo) criteria, and serves deterministic pages ordered by definition
suffix. Kernel-only definitions (uname/variable criteria without package
criteria) are excluded; ambiguous or malformed structures fail the run
instead of emitting partial data.
"""

import bz2
import json
import re
from bisect import bisect_right
from typing import Any, NoReturn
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


UBUNTU_OVAL_FEED_URL = (
    "https://security-metadata.canonical.com/oval/"
    "com.ubuntu.resolute.cve.oval.xml.bz2"
)
MAX_UBUNTU_OVAL_COMPRESSED_BYTES = 32 * 1024 * 1024
MAX_UBUNTU_OVAL_DECOMPRESSED_BYTES = 256 * 1024 * 1024
UBUNTU_OVAL_PAGE_SIZE = 1000

_STREAM_CHUNK_BYTES = 64 * 1024
_CURSOR_VERSION = 1

_OVAL = "{http://oval.mitre.org/XMLSchema/oval-definitions-5}"
_LINUX = "{http://oval.mitre.org/XMLSchema/oval-definitions-5#linux}"

_DEFINITION_ID_PATTERN = re.compile(r"oval:com\.ubuntu\.resolute:def:[0-9]+\Z")
_KERNEL_MARKER = "kernel"
_KERNEL_TEST_KINDS = frozenset({"uname_test", "variable_test"})
_ROOT_CHILD_KINDS = (
    "generator",
    "definitions",
    "tests",
    "objects",
    "states",
    "variables",
)


def _fail(message: str) -> NoReturn:
    raise CollectorParsingError(message)


def _local_name(tag: Any) -> str:
    if isinstance(tag, str) and tag.startswith("{"):
        return tag[1:].split("}", 1)[1]
    return str(tag)


def _required_attribute(element: ElementTree.Element, name: str, context: str) -> str:
    value = element.get(name)
    if not isinstance(value, str) or not value.strip():
        _fail(
            "Ubuntu OVAL {} has an invalid or missing {} attribute.".format(
                context, name
            )
        )
    return value.strip()


def _required_text(element: ElementTree.Element, context: str) -> str:
    text = element.text
    if text is None or not text.strip():
        _fail("Ubuntu OVAL {} has no text content.".format(context))
    return text.strip()


def _decode_cursor(cursor: str | None) -> int:
    if cursor is None:
        return 0
    if not isinstance(cursor, str) or not cursor.strip():
        raise CollectorCursorError(
            "Ubuntu OVAL cursor must be a non-empty versioned JSON string."
        )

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
        raise CollectorCursorError("Ubuntu OVAL cursor is not valid JSON.") from error
    if (
        not isinstance(decoded, dict)
        or set(decoded) != {"version", "lastSuffix"}
        or type(decoded["version"]) is not int
        or decoded["version"] != _CURSOR_VERSION
        or type(decoded["lastSuffix"]) is not int
        or decoded["lastSuffix"] < 1
    ):
        raise CollectorCursorError(
            "Ubuntu OVAL cursor has an unsupported format or position."
        )
    return decoded["lastSuffix"]


def _encode_cursor(last_suffix: int) -> str:
    return json.dumps(
        {"version": _CURSOR_VERSION, "lastSuffix": last_suffix},
        separators=(",", ":"),
        sort_keys=True,
    )


def _record_suffix(definition_id: str) -> int:
    return int(definition_id.rsplit(":", 1)[1])


def _check_response_status(response: httpx.Response) -> None:
    if response.status_code == 429:
        raise CollectorRateLimitError(
            "Ubuntu OVAL source rate limit was reached."
        )
    if response.status_code in {500, 502, 503, 504}:
        raise CollectorNetworkError(
            "Ubuntu OVAL source temporarily failed with HTTP {}.".format(
                response.status_code
            )
        )
    if not 200 <= response.status_code < 300:
        raise CollectorResponseError(
            "Ubuntu OVAL source returned HTTP {}.".format(response.status_code)
        )


class _UbuntuOvalFeedParser:
    """Single-pass streaming parser over XMLPullParser start/end events.

    The feed references a small pool of shared tests (~10 criteria per
    definition), so tests, objects, states, and variables are indexed
    globally and resolved only after the stream completes. Elements are
    captured at their own end event because clear() wipes attributes and
    text; cleared elements are released deliberately to bound memory.
    """

    def __init__(self) -> None:
        self._depth = 0
        self._stack: list[Any] = []
        self._skip_depth = 0
        self._root_children = {name: 0 for name in _ROOT_CHILD_KINDS}
        self._def_ids: set[str] = set()
        self._inventory_id: str | None = None
        self._inventory_count = 0
        self._cur_def: str | None = None
        self._vuln_defs: dict[str, dict[str, Any]] = {}
        self._tests: dict[str, dict[str, Any]] = {}
        self._objects: dict[str, dict[str, Any]] = {}
        self._states: dict[str, dict[str, Any]] = {}
        self._variables: dict[str, dict[str, Any]] = {}
        self._pending_item: dict[str, Any] | None = None

    # -- event dispatch ---------------------------------------------------

    def handle(self, event: str, elem: ElementTree.Element) -> None:
        tag = elem.tag
        if event == "start":
            self._depth += 1
            if self._skip_depth and self._depth > self._skip_depth:
                return
            self._stack.append(tag)
            self._on_start(tag, elem)
            return
        if self._skip_depth and self._depth > self._skip_depth:
            self._depth -= 1
            return
        parent = self._stack[-2] if len(self._stack) >= 2 else None
        self._stack.pop()
        if self._skip_depth and self._depth == self._skip_depth:
            self._skip_depth = 0
        self._on_end(tag, elem, parent)
        elem.clear()
        self._depth -= 1

    def _on_start(self, tag: Any, elem: ElementTree.Element) -> None:
        if self._depth == 1:
            if tag != _OVAL + "oval_definitions":
                _fail("Ubuntu OVAL feed has an unexpected root element.")
            return
        parent = self._stack[-2]
        if parent == _OVAL + "oval_definitions":
            self._start_root_child(tag)
        elif parent == _OVAL + "definitions":
            if tag == _OVAL + "definition":
                self._start_definition(elem)
            else:
                _fail(
                    "Ubuntu OVAL feed contains an unexpected child of the "
                    "definitions section."
                )
        elif parent == _OVAL + "definition":
            self._start_definition_child(tag, elem)
        elif parent == _OVAL + "metadata":
            self._start_metadata_child(tag, elem)
        elif parent == _OVAL + "affected":
            self._start_affected_child(tag, elem)
        elif parent == _OVAL + "advisory":
            self._start_advisory_child(tag, elem)
        elif parent == _OVAL + "criteria":
            self._start_criteria_child(tag, elem)
        elif parent == _OVAL + "tests":
            self._start_test(elem)
        elif parent == _OVAL + "objects":
            self._start_object(elem)
        elif parent == _OVAL + "states":
            self._start_state(elem)
        elif parent == _OVAL + "variables":
            self._start_variable(elem)
        elif parent == _LINUX + "dpkginfo_test":
            self._start_dpkg_test_child(tag, elem)
        elif parent == _LINUX + "dpkginfo_object":
            self._start_dpkg_object_child(tag, elem)
        elif parent == _LINUX + "dpkginfo_state":
            self._start_dpkg_state_child(tag, elem)
        elif parent == _OVAL + "constant_variable":
            if tag != _OVAL + "value":
                _fail(
                    "Ubuntu OVAL constant_variable contains an unexpected "
                    "child element."
                )
        else:
            _fail(
                "Ubuntu OVAL feed contains an unexpected element: {}.".format(
                    _local_name(tag)
                )
            )

    def _on_end(self, tag: Any, elem: ElementTree.Element, parent: Any) -> None:
        if self._depth == 1:
            return
        if tag == _OVAL + "definition":
            self._cur_def = None
            return
        if parent == _OVAL + "oval_definitions" or parent == _OVAL + "definitions":
            return
        if parent == _OVAL + "definition":
            return
        if parent == _OVAL + "metadata":
            if tag == _OVAL + "advisory":
                self._end_advisory(self._require_buffer())
            else:
                self._end_metadata_child(tag, elem)
            return
        if parent == _OVAL + "affected":
            if tag == _OVAL + "platform":
                self._require_buffer()["platform"] = _required_text(
                    elem, "affected platform element"
                )
            return
        if parent == _OVAL + "advisory":
            self._end_advisory_child(tag, elem)
            return
        if parent == _OVAL + "criteria":
            if tag == _OVAL + "extend_definition":
                grandparent = self._stack[-2] if len(self._stack) >= 2 else None
                if grandparent != _OVAL + "definition":
                    _fail(
                        "Ubuntu OVAL feed contains an extend_definition that "
                        "is not a direct child of the top-level criteria."
                    )
            return
        if parent in (
            _OVAL + "tests",
            _OVAL + "objects",
            _OVAL + "states",
            _OVAL + "variables",
        ):
            self._end_indexed_item()
            return
        if parent == _LINUX + "dpkginfo_state" and tag == _LINUX + "evr":
            self._pending_item["version"] = _required_text(
                elem, "dpkginfo_state evr element"
            )
            return
        if parent == _OVAL + "constant_variable" and tag == _OVAL + "value":
            self._pending_item["values"].append(
                _required_text(elem, "constant_variable value element")
            )
            return

    # -- root and definition structure ------------------------------------

    def _start_root_child(self, tag: Any) -> None:
        local = _local_name(tag)
        if local not in self._root_children:
            _fail(
                "Ubuntu OVAL feed contains an unexpected child of the root "
                "element."
            )
        self._root_children[local] += 1
        if self._root_children[local] > 1:
            _fail(
                "Ubuntu OVAL feed contains more than one {} section.".format(local)
            )
        if local == "generator":
            # The generator carries a volatile timestamp; never read it.
            self._skip_depth = self._depth

    def _start_definition(self, elem: ElementTree.Element) -> None:
        definition_id = _required_attribute(elem, "id", "definition")
        if _DEFINITION_ID_PATTERN.fullmatch(definition_id) is None:
            _fail(
                "Ubuntu OVAL feed contains a definition with an invalid id "
                "\"{}\".".format(definition_id)
            )
        if definition_id in self._def_ids:
            _fail(
                "Ubuntu OVAL feed contains a duplicate definition id "
                "\"{}\".".format(definition_id)
            )
        self._def_ids.add(definition_id)
        version = _required_attribute(elem, "version", "definition")
        definition_class = elem.get("class")
        if definition_class == "inventory":
            self._inventory_count += 1
            self._inventory_id = definition_id
            self._skip_depth = self._depth
            return
        if definition_class == "vulnerability":
            self._cur_def = definition_id
            self._vuln_defs[definition_id] = {
                "version": version,
                "title": None,
                "affected_count": 0,
                "platform": None,
                "references": [],
                "description": None,
                "advisory": None,
                "criteria": [],
                "extend_refs": [],
                "top_criteria_count": 0,
            }
            return
        _fail(
            "Ubuntu OVAL feed contains a definition with an unsupported "
            "class: {}.".format(definition_class)
        )

    def _start_definition_child(self, tag: Any, elem: ElementTree.Element) -> None:
        buffer = self._require_buffer()
        if tag == _OVAL + "metadata":
            return
        if tag == _OVAL + "criteria":
            if elem.get("operator") is not None:
                _fail(
                    "Ubuntu OVAL feed contains top-level criteria with an "
                    "operator attribute."
                )
            buffer["top_criteria_count"] += 1
            if buffer["top_criteria_count"] > 1:
                _fail(
                    "Ubuntu OVAL feed contains a definition with more than "
                    "one top-level criteria."
                )
            return
        _fail(
            "Ubuntu OVAL feed contains an unsupported child of definition: "
            "{}.".format(_local_name(tag))
        )

    def _require_buffer(self) -> dict[str, Any]:
        buffer = self._vuln_defs.get(self._cur_def or "")
        if buffer is None:
            _fail(
                "Ubuntu OVAL feed has definition content outside a "
                "vulnerability definition."
            )
        return buffer

    # -- metadata ----------------------------------------------------------

    def _start_metadata_child(self, tag: Any, elem: ElementTree.Element) -> None:
        buffer = self._require_buffer()
        local = _local_name(tag)
        if local == "title":
            if buffer["title"] is not None:
                _fail(
                    "Ubuntu OVAL feed contains a definition with more than "
                    "one title."
                )
        elif local == "affected":
            buffer["affected_count"] += 1
            if buffer["affected_count"] > 1:
                _fail(
                    "Ubuntu OVAL feed contains a definition with more than "
                    "one affected section."
                )
        elif local == "reference":
            buffer["references"].append(
                {
                    "source": _required_attribute(elem, "source", "definition reference"),
                    "ref_id": _required_attribute(elem, "ref_id", "definition reference"),
                    "ref_url": _required_attribute(elem, "ref_url", "definition reference"),
                }
            )
        elif local == "description":
            if buffer["description"] is not None:
                _fail(
                    "Ubuntu OVAL feed contains a definition with more than "
                    "one description."
                )
        elif local == "advisory":
            if buffer["advisory"] is not None:
                _fail(
                    "Ubuntu OVAL feed contains a definition with more than "
                    "one advisory."
                )
            buffer["advisory"] = {
                "from": _required_attribute(elem, "from", "definition advisory"),
                "severity": None,
                "rights": None,
                "public_date": None,
                "bug": [],
                "cve": None,
            }
        else:
            _fail(
                "Ubuntu OVAL feed contains an unsupported metadata element: "
                "{}.".format(local)
            )

    def _end_metadata_child(self, tag: Any, elem: ElementTree.Element) -> None:
        buffer = self._require_buffer()
        local = _local_name(tag)
        if local == "title":
            buffer["title"] = _required_text(elem, "definition title element")
        elif local == "description":
            # Raw text; may legitimately be empty.
            buffer["description"] = elem.text or ""

    def _start_affected_child(self, tag: Any, elem: ElementTree.Element) -> None:
        buffer = self._require_buffer()
        if tag == _OVAL + "platform":
            if buffer["platform"] is not None:
                _fail(
                    "Ubuntu OVAL feed contains an affected section with "
                    "more than one platform."
                )
            return
        _fail(
            "Ubuntu OVAL feed contains an unsupported child of affected: "
            "{}.".format(_local_name(tag))
        )

    # -- advisory ----------------------------------------------------------

    def _start_advisory_child(self, tag: Any, elem: ElementTree.Element) -> None:
        advisory = self._require_buffer()["advisory"]
        local = _local_name(tag)
        if local in ("severity", "rights", "public_date"):
            if advisory[local] is not None:
                _fail(
                    "Ubuntu OVAL feed contains a definition advisory with "
                    "more than one {} element.".format(local)
                )
        elif local == "cve":
            if advisory["cve"] is not None:
                _fail(
                    "Ubuntu OVAL feed contains a definition advisory with "
                    "more than one cve element."
                )
            # Optional usns/cvss_* attributes are deliberately ignored.
            advisory["cve"] = {
                "href": _required_attribute(elem, "href", "advisory cve element"),
                "priority": _required_attribute(
                    elem, "priority", "advisory cve element"
                ),
                "public": _required_attribute(elem, "public", "advisory cve element"),
            }
        elif local != "bug":
            _fail(
                "Ubuntu OVAL feed contains an unsupported advisory child "
                "element: {}.".format(local)
            )

    def _end_advisory_child(self, tag: Any, elem: ElementTree.Element) -> None:
        advisory = self._require_buffer()["advisory"]
        local = _local_name(tag)
        if local in ("severity", "rights", "public_date"):
            advisory[local] = _required_text(
                elem, "definition advisory {} element".format(local)
            )
        elif local == "cve":
            # The CVE identifier text is validated but not stored.
            _required_text(elem, "definition advisory cve element")
        elif local == "bug":
            advisory["bug"].append(
                _required_text(elem, "definition advisory bug element")
            )

    def _end_advisory(self, buffer: dict[str, Any]) -> None:
        advisory = buffer["advisory"]
        for field in ("severity", "rights", "public_date", "cve"):
            if advisory[field] is None:
                _fail(
                    "Ubuntu OVAL feed contains a definition advisory "
                    "without a {} element.".format(field)
                )

    # -- criteria ----------------------------------------------------------

    def _start_criteria_child(self, tag: Any, elem: ElementTree.Element) -> None:
        buffer = self._require_buffer()
        if tag == _OVAL + "criterion":
            test_ref = _required_attribute(elem, "test_ref", "criterion element")
            buffer["criteria"].append((test_ref, elem.get("comment")))
            return
        if tag == _OVAL + "criteria":
            if elem.get("operator") not in ("OR", "AND"):
                _fail(
                    "Ubuntu OVAL feed contains nested criteria without a "
                    "valid operator attribute."
                )
            return
        if tag == _OVAL + "extend_definition":
            if elem.get("applicability_check") != "true":
                _fail(
                    "Ubuntu OVAL feed contains an extend_definition whose "
                    "applicability_check is not \"true\"."
                )
            buffer["extend_refs"].append(
                _required_attribute(elem, "definition_ref", "extend_definition element")
            )
            return
        _fail(
            "Ubuntu OVAL feed contains an unsupported child of criteria: "
            "{}.".format(_local_name(tag))
        )

    # -- tests -------------------------------------------------------------

    def _start_test(self, elem: ElementTree.Element) -> None:
        item_id = _required_attribute(elem, "id", "test")
        _required_attribute(elem, "version", "test")
        if item_id in self._tests:
            _fail("Ubuntu OVAL feed contains a duplicate test id.")
        kind = _local_name(elem.tag)
        entry: dict[str, Any] = {"kind": kind}
        self._tests[item_id] = entry
        if kind == "dpkginfo_test":
            if (
                elem.get("check") != "at least one"
                or elem.get("check_existence") != "at_least_one_exists"
            ):
                _fail(
                    "Ubuntu OVAL feed contains a dpkginfo_test with "
                    "unsupported check attributes."
                )
            entry["object_ref"] = None
            entry["state_ref"] = None
            self._pending_item = entry
            return
        if kind == "variable_test":
            comment = elem.get("comment")
            if not isinstance(comment, str) or _KERNEL_MARKER not in comment.lower():
                _fail(
                    "Ubuntu OVAL feed contains a variable_test without a "
                    "kernel marker in its comment; its applicability is "
                    "ambiguous."
                )
            if (
                elem.get("check") != "all"
                or elem.get("check_existence") != "all_exist"
            ):
                _fail(
                    "Ubuntu OVAL feed contains a variable_test with "
                    "unsupported check attributes."
                )
        elif kind in ("uname_test", "family_test", "textfilecontent54_test"):
            if (
                elem.get("check") != "at least one"
                or elem.get("check_existence") != "at_least_one_exists"
            ):
                _fail(
                    "Ubuntu OVAL feed contains a {} with unsupported check "
                    "attributes.".format(kind)
                )
        # Kernel-only and unknown kinds are never expanded; skip their
        # subtrees. Unreferenced unknown kinds stay tolerated.
        self._skip_depth = self._depth

    def _start_dpkg_test_child(self, tag: Any, elem: ElementTree.Element) -> None:
        pending = self._pending_item
        if pending is None or pending["kind"] != "dpkginfo_test":
            _fail("Ubuntu OVAL feed has a dpkginfo_test child out of context.")
        if tag == _LINUX + "object":
            if pending["object_ref"] is not None:
                _fail(
                    "Ubuntu OVAL feed contains a dpkginfo_test with more "
                    "than one object reference."
                )
            pending["object_ref"] = _required_attribute(
                elem, "object_ref", "dpkginfo_test object element"
            )
            return
        if tag == _LINUX + "state":
            if pending["state_ref"] is not None:
                _fail(
                    "Ubuntu OVAL feed contains a dpkginfo_test with more "
                    "than one state reference."
                )
            pending["state_ref"] = _required_attribute(
                elem, "state_ref", "dpkginfo_test state element"
            )
            return
        _fail(
            "Ubuntu OVAL feed contains an unexpected child of dpkginfo_test."
        )

    # -- objects -----------------------------------------------------------

    def _start_object(self, elem: ElementTree.Element) -> None:
        item_id = _required_attribute(elem, "id", "object")
        _required_attribute(elem, "version", "object")
        if item_id in self._objects:
            _fail("Ubuntu OVAL feed contains a duplicate object id.")
        kind = _local_name(elem.tag)
        entry: dict[str, Any] = {"kind": kind}
        self._objects[item_id] = entry
        if kind == "dpkginfo_object":
            entry["var_ref"] = None
            self._pending_item = entry
            return
        self._skip_depth = self._depth

    def _start_dpkg_object_child(self, tag: Any, elem: ElementTree.Element) -> None:
        pending = self._pending_item
        if pending is None or pending["kind"] != "dpkginfo_object":
            _fail("Ubuntu OVAL feed has a dpkginfo_object child out of context.")
        if tag != _LINUX + "name":
            _fail(
                "Ubuntu OVAL feed contains an unexpected child of "
                "dpkginfo_object."
            )
        if pending["var_ref"] is not None:
            _fail(
                "Ubuntu OVAL feed contains a dpkginfo_object with more than "
                "one name element."
            )
        var_ref = elem.get("var_ref")
        if not isinstance(var_ref, str) or not var_ref.strip():
            _fail(
                "Ubuntu OVAL feed contains a dpkginfo_object name without a "
                "var_ref; literal package names are not supported."
            )
        if elem.get("var_check") != "at least one":
            _fail(
                "Ubuntu OVAL feed contains a dpkginfo_object name with an "
                "unsupported var_check."
            )
        pending["var_ref"] = var_ref.strip()

    # -- states ------------------------------------------------------------

    def _start_state(self, elem: ElementTree.Element) -> None:
        item_id = _required_attribute(elem, "id", "state")
        _required_attribute(elem, "version", "state")
        if item_id in self._states:
            _fail("Ubuntu OVAL feed contains a duplicate state id.")
        kind = _local_name(elem.tag)
        entry: dict[str, Any] = {"kind": kind}
        self._states[item_id] = entry
        if kind == "dpkginfo_state":
            entry["version"] = None
            entry["operation"] = None
            self._pending_item = entry
            return
        self._skip_depth = self._depth

    def _start_dpkg_state_child(self, tag: Any, elem: ElementTree.Element) -> None:
        pending = self._pending_item
        if pending is None or pending["kind"] != "dpkginfo_state":
            _fail("Ubuntu OVAL feed has a dpkginfo_state child out of context.")
        if tag != _LINUX + "evr":
            _fail(
                "Ubuntu OVAL feed contains an unexpected child of "
                "dpkginfo_state."
            )
        if pending["version"] is not None:
            _fail(
                "Ubuntu OVAL feed contains a dpkginfo_state with more than "
                "one evr element."
            )
        if elem.get("datatype") != "debian_evr_string":
            _fail(
                "Ubuntu OVAL feed contains a dpkginfo_state evr with an "
                "unsupported datatype."
            )
        if elem.get("var_ref") is not None:
            _fail(
                "Ubuntu OVAL feed contains a dpkginfo_state evr with a "
                "var_ref; only literal versions are supported."
            )
        if elem.get("operation") != "less than":
            _fail(
                "Ubuntu OVAL feed contains a dpkginfo_state evr with an "
                "unsupported operation."
            )
        pending["operation"] = "less than"

    # -- variables ---------------------------------------------------------

    def _start_variable(self, elem: ElementTree.Element) -> None:
        item_id = _required_attribute(elem, "id", "variable")
        _required_attribute(elem, "version", "variable")
        if item_id in self._variables:
            _fail("Ubuntu OVAL feed contains a duplicate variable id.")
        kind = _local_name(elem.tag)
        entry: dict[str, Any] = {"kind": kind}
        self._variables[item_id] = entry
        if kind == "constant_variable":
            if elem.get("datatype") != "string":
                _fail(
                    "Ubuntu OVAL feed contains a constant_variable with an "
                    "unsupported datatype."
                )
            entry["values"] = []
            self._pending_item = entry
            return
        self._skip_depth = self._depth

    def _end_indexed_item(self) -> None:
        pending = self._pending_item
        if pending is None:
            return
        if pending["kind"] == "dpkginfo_test":
            if pending["object_ref"] is None:
                _fail(
                    "Ubuntu OVAL feed contains a dpkginfo_test without an "
                    "object reference."
                )
        elif pending["kind"] == "dpkginfo_object":
            if pending["var_ref"] is None:
                _fail(
                    "Ubuntu OVAL feed contains a dpkginfo_object without a "
                    "name variable reference."
                )
        elif pending["kind"] == "dpkginfo_state":
            if pending["version"] is None:
                _fail(
                    "Ubuntu OVAL feed contains a dpkginfo_state without an "
                    "evr version."
                )
        elif pending["kind"] == "constant_variable":
            if not pending["values"]:
                _fail(
                    "Ubuntu OVAL feed contains a constant_variable without "
                    "values."
                )
        self._pending_item = None

    # -- resolution --------------------------------------------------------

    def finalize(self) -> tuple[RawSourceRecord, ...]:
        for name in _ROOT_CHILD_KINDS:
            if self._root_children[name] != 1:
                _fail(
                    "Ubuntu OVAL feed must contain exactly one {} section.".format(
                        name
                    )
                )
        if self._inventory_count != 1:
            _fail(
                "Ubuntu OVAL feed must contain exactly one inventory "
                "definition."
            )
        if not self._vuln_defs:
            _fail(
                "Ubuntu OVAL feed must contain at least one vulnerability "
                "definition."
            )
        return self._resolve_records()

    def _resolve_records(self) -> tuple[RawSourceRecord, ...]:
        records: list[RawSourceRecord] = []
        for definition_id, buffer in self._vuln_defs.items():
            if len(buffer["extend_refs"]) != 1:
                _fail(
                    "Ubuntu OVAL feed contains a definition with {} "
                    "extend_definition elements; exactly one is required.".format(
                        len(buffer["extend_refs"])
                    )
                )
            if buffer["extend_refs"][0] != self._inventory_id:
                _fail(
                    "Ubuntu OVAL feed contains an extend_definition that "
                    "does not reference the inventory definition."
                )
            for field in ("title", "platform", "description", "advisory"):
                if buffer[field] is None:
                    _fail(
                        "Ubuntu OVAL feed contains a definition without a "
                        "{}.".format(field)
                    )
            if not buffer["references"]:
                _fail(
                    "Ubuntu OVAL feed contains a definition without "
                    "references."
                )
            if not buffer["criteria"]:
                _fail(
                    "Ubuntu OVAL feed contains a definition without "
                    "criteria."
                )

            package_criteria: list[tuple[str, str | None]] = []
            kernel_criteria = 0
            for test_ref, comment in buffer["criteria"]:
                test = self._tests.get(test_ref)
                if test is None:
                    _fail(
                        "Ubuntu OVAL feed contains a dangling test reference "
                        "\"{}\".".format(test_ref)
                    )
                kind = test["kind"]
                if kind == "dpkginfo_test":
                    package_criteria.append((test_ref, comment))
                elif kind in _KERNEL_TEST_KINDS:
                    kernel_criteria += 1
                else:
                    _fail(
                        "Ubuntu OVAL feed contains a vulnerability definition "
                        "criterion with an unsupported test kind: {}.".format(
                            kind
                        )
                    )
            if not package_criteria:
                if kernel_criteria == 0:
                    _fail(
                        "Ubuntu OVAL feed contains a vulnerability definition "
                        "without classifiable criteria."
                    )
                # Pure-kernel definition: excluded by design.
                continue

            packages = self._expand_packages(package_criteria)
            suffix = _record_suffix(definition_id)
            if suffix < 1:
                _fail(
                    "Ubuntu OVAL feed contains a definition id whose "
                    "numeric suffix is not positive."
                )
            advisory = buffer["advisory"]
            records.append(
                RawSourceRecord(
                    external_record_id=definition_id,
                    payload={
                        "definition_id": definition_id,
                        "version": buffer["version"],
                        "title": buffer["title"],
                        "platform": buffer["platform"],
                        "references": buffer["references"],
                        "description": buffer["description"],
                        "advisory": {
                            "from": advisory["from"],
                            "severity": advisory["severity"],
                            "rights": advisory["rights"],
                            "public_date": advisory["public_date"],
                            "bug": advisory["bug"],
                            "cve": advisory["cve"],
                        },
                        "packages": packages,
                    },
                    source_published_at=advisory["public_date"],
                    source_updated_at=None,
                    source_url=UBUNTU_OVAL_FEED_URL,
                )
            )
        if not records:
            _fail(
                "Ubuntu OVAL feed does not contain any definition with "
                "package criteria."
            )
        records.sort(key=lambda record: _record_suffix(record.external_record_id))
        return tuple(records)

    def _expand_packages(
        self, package_criteria: list[tuple[str, str | None]]
    ) -> list[dict[str, Any]]:
        packages: list[dict[str, Any]] = []
        seen: set[tuple[str, str | None, str | None]] = set()
        for test_ref, comment in package_criteria:
            test = self._tests[test_ref]
            object_entry = self._objects.get(test["object_ref"])
            if object_entry is None or object_entry["kind"] != "dpkginfo_object":
                _fail(
                    "Ubuntu OVAL feed contains a dpkginfo_test whose object "
                    "reference is missing or unsupported."
                )
            variable = self._variables.get(object_entry["var_ref"])
            if variable is None or variable["kind"] != "constant_variable":
                _fail(
                    "Ubuntu OVAL feed contains a dpkginfo_object whose name "
                    "variable reference is missing or unsupported."
                )
            fixed_version: str | None = None
            operation: str | None = None
            state_ref = test["state_ref"]
            if state_ref is not None:
                state = self._states.get(state_ref)
                if state is None or state["kind"] != "dpkginfo_state":
                    _fail(
                        "Ubuntu OVAL feed contains a dpkginfo_test whose "
                        "state reference is missing or unsupported."
                    )
                fixed_version = state["version"]
                operation = state["operation"]
            for name in variable["values"]:
                # The feed repeats shared test references within one
                # definition; keep the first expansion only.
                key = (name, fixed_version, operation)
                if key in seen:
                    continue
                seen.add(key)
                packages.append(
                    {
                        "name": name,
                        "fixed_version": fixed_version,
                        "operation": operation,
                        "comment": comment,
                    }
                )
        return packages


class UbuntuOvalCollector:
    """Fetch deterministic pages of the Ubuntu OVAL CVE snapshot."""

    # Release-scoped: one Source Registry code per Ubuntu OVAL release feed
    # file; a future release gets its own code and collector instance.
    source_code = "ubuntu_oval_cve_resolute"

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
        self._cache_session_id: str | None = None
        self._cache_records: tuple[RawSourceRecord, ...] | None = None
        self._cache_suffixes: list[int] | None = None

    def fetch_page(
        self,
        cursor: str | None = None,
        context: SyncContext | None = None,
    ) -> CollectorPage:
        if not isinstance(context, SyncContext) or context.mode != "full_snapshot":
            raise CollectorResponseError(
                "Ubuntu OVAL collection requires a full_snapshot SyncContext."
            )
        last_suffix = _decode_cursor(cursor)

        if (
            self._cache_records is not None
            and self._cache_session_id == context.session_id
        ):
            records = self._cache_records
            suffixes = self._cache_suffixes
        else:
            records = self._collect_records()
            suffixes = [_record_suffix(record.external_record_id) for record in records]
            self._cache_session_id = context.session_id
            self._cache_records = records
            self._cache_suffixes = suffixes

        start = bisect_right(suffixes, last_suffix)
        page = records[start : start + UBUNTU_OVAL_PAGE_SIZE]
        served = start + len(page)
        has_more = served < len(records)
        next_cursor = _encode_cursor(suffixes[served - 1]) if has_more else None
        return CollectorPage(page, next_cursor, has_more)

    def _collect_records(self) -> tuple[RawSourceRecord, ...]:
        parser = _UbuntuOvalFeedParser()
        try:
            if self._client is not None:
                self._stream_feed(parser, self._client)
            else:
                with httpx.Client() as client:
                    self._stream_feed(parser, client)
        except httpx.TimeoutException as error:
            raise CollectorTimeoutError("Ubuntu OVAL request timed out.") from error
        except httpx.NetworkError as error:
            raise CollectorNetworkError(
                "Ubuntu OVAL network request failed."
            ) from error
        except httpx.RequestError as error:
            raise CollectorNetworkError(
                "Ubuntu OVAL request could not be completed."
            ) from error
        return parser.finalize()

    def _stream_feed(
        self, parser: _UbuntuOvalFeedParser, client: httpx.Client
    ) -> None:
        decompressor = bz2.BZ2Decompressor()
        pull = ElementTree.XMLPullParser(events=("start", "end"))
        compressed_size = 0
        decompressed_size = 0
        with client.stream(
            "GET",
            UBUNTU_OVAL_FEED_URL,
            timeout=self._network_policy.request_timeout_seconds,
        ) as response:
            _check_response_status(response)
            for chunk in response.iter_bytes(_STREAM_CHUNK_BYTES):
                compressed_size += len(chunk)
                if compressed_size > MAX_UBUNTU_OVAL_COMPRESSED_BYTES:
                    _fail(
                        "Ubuntu OVAL feed exceeds the compressed size cap of "
                        "{} bytes.".format(MAX_UBUNTU_OVAL_COMPRESSED_BYTES)
                    )
                try:
                    data = decompressor.decompress(chunk)
                except OSError as error:
                    raise CollectorParsingError(
                        "Ubuntu OVAL feed is not a valid bzip2 stream."
                    ) from error
                decompressed_size += len(data)
                if decompressed_size > MAX_UBUNTU_OVAL_DECOMPRESSED_BYTES:
                    _fail(
                        "Ubuntu OVAL feed exceeds the decompressed size cap "
                        "of {} bytes.".format(MAX_UBUNTU_OVAL_DECOMPRESSED_BYTES)
                    )
                if data:
                    try:
                        pull.feed(data)
                        for event, elem in pull.read_events():
                            parser.handle(event, elem)
                    except ElementTree.ParseError as error:
                        raise CollectorParsingError(
                            "Ubuntu OVAL feed is not a complete, valid XML "
                            "document."
                        ) from error
        if not decompressor.eof:
            _fail("Ubuntu OVAL feed is a truncated bzip2 stream.")
        try:
            pull.close()
            for event, elem in pull.read_events():
                parser.handle(event, elem)
        except ElementTree.ParseError as error:
            raise CollectorParsingError(
                "Ubuntu OVAL feed is not a complete, valid XML document."
            ) from error


__all__ = [
    "MAX_UBUNTU_OVAL_COMPRESSED_BYTES",
    "MAX_UBUNTU_OVAL_DECOMPRESSED_BYTES",
    "UBUNTU_OVAL_FEED_URL",
    "UBUNTU_OVAL_PAGE_SIZE",
    "UbuntuOvalCollector",
]