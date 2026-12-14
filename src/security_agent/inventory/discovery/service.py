"""Discovery service coordinating probes, parsers and Inventory writes.

Stage 6.5 building block. ``DiscoveryService`` runs the fixed, allowlisted
Stage 6.2 probes, verifies every ``CommandResult`` before parsing, applies
the Stage 6.3/6.4 parsers, and records the facts through the existing
Inventory Store functions. It never introduces a parallel persistence
mechanism: ``set_os``/``set_nginx`` keep their existing short, self-owned
transactions, and no outer transaction wraps them.

Execution order (transaction discipline):

1. Run every required probe (``OS_RELEASE``, ``INSTALLED_PACKAGES``) —
   subprocess execution happens before any database access, and no
   transaction is open during it. Unused probes are never run.
2. Verify each result (``SUCCESS`` and untruncated stdout), then parse.
3. Inspect the latest sealed snapshot via ``get_current_inventory``.
4. Decide and write only when required.

Outcome statuses:

- ``APPLIED`` — all required facts were obtained and the necessary
  snapshot writes completed.
- ``NO_CHANGE`` — no effective values changed; no snapshot was created.
- ``PARTIAL`` — the initial Inventory was incomplete or absent, at least
  one component had unavailable facts, and the resulting snapshot was
  successfully created (a component is normally recorded ``unknown``).
- ``FAILED`` — discovery could not safely create a snapshot (existing
  complete Inventory plus a probe failure, or a pre-existing draft), or a
  persistence operation failed.

Known limitation (documented, not fixed here): the Store writes one
component per transaction, so a two-component update creates two
consecutive sealed revisions. If the second write fails, the first
successful write remains committed; the outcome then reports ``FAILED``
with the actual latest revision. Multi-component persistence is never
atomic.

Effective-value comparison excludes provenance (``source_type``,
``source_reference``): when a manual value equals the discovered value,
its original provenance is preserved and no revision is created. Values
are compared exactly; case is never normalized. Components whose current
``source_type`` is not ``discovery`` are treated as protected manual or
external data unless ``allow_manual_overwrite`` is set.

UNKNOWN evidence is never mapped to Inventory ``absent``: an unavailable
nginx fact is recorded ``unknown`` (initial Inventory path) or blocks all
writes (existing complete Inventory). The same holds for a failed
``INSTALLED_PACKAGES`` probe: since Stage 6.6.3 the scoped dpkg query
exits non-zero when ``nginx`` is absent from the dpkg database, and that
result is treated as unavailable facts, never as absence.
"""

from dataclasses import dataclass
from enum import StrEnum
from typing import Final, Optional, Tuple

from sqlalchemy.engine import Engine

from security_agent.inventory import store
from security_agent.inventory.discovery.nginx_package import (
    NGINX_PACKAGE_NAME,
    NginxPackageFacts,
    NginxPackageState,
    parse_nginx_package_output,
)
from security_agent.inventory.discovery.os_release import (
    OsReleaseFacts,
    OsReleaseParseStatus,
    parse_os_release,
)
from security_agent.inventory.discovery.runner import (
    CommandOutcome,
    CommandResult,
    CommandRunner,
    DiscoveryCommand,
)
from security_agent.inventory.store import InventoryDraftExistsError, InventoryValidationError

DISCOVERY_SOURCE_TYPE: Final = "discovery"
OS_SOURCE_REFERENCE: Final = "discovery:v1:os_release"
NGINX_SOURCE_REFERENCE: Final = "discovery:v1:installed_packages"
NGINX_INSTALLATION_SOURCE: Final = "dpkg"

# Inventory column widths; over-width discovered values fail closed.
_OS_VALUE_MAX_LENGTH: Final = 128
_CODENAME_MAX_LENGTH: Final = 128
_NGINX_VALUE_MAX_LENGTH: Final = 256

_COMPONENT_TYPES: Final = ("operating_system", "nginx")
_OS_EFFECTIVE_FIELDS: Final = (
    "presence_state",
    "distribution_name",
    "distribution_version",
    "distribution_codename",
)
_NGINX_EFFECTIVE_FIELDS: Final = (
    "presence_state",
    "package_name",
    "package_version",
    "installation_source",
    "upstream_version",
)


class DiscoveryStatus(StrEnum):
    """Outcome of one discovery run."""

    APPLIED = "applied"
    NO_CHANGE = "no_change"
    PARTIAL = "partial"
    FAILED = "failed"


class ProbeFailureCode(StrEnum):
    """Explicit reason a required probe could not yield facts."""

    COMMAND_FAILED = "command_failed"
    TIMED_OUT = "timed_out"
    EXECUTABLE_MISSING = "executable_missing"
    OUTPUT_TRUNCATED = "output_truncated"
    FACTS_UNAVAILABLE = "facts_unavailable"


class ComponentDisposition(StrEnum):
    """What happened to one Inventory component during a run."""

    UPDATED = "updated"
    RECORDED_UNKNOWN = "recorded_unknown"
    PRESERVED_MANUAL = "preserved_manual"
    UNCHANGED = "unchanged"
    BLOCKED = "blocked"
    WRITE_FAILED = "write_failed"


@dataclass(frozen=True)
class ProbeFailure:
    """One required probe that could not yield usable facts."""

    command: DiscoveryCommand
    code: ProbeFailureCode

    def __post_init__(self) -> None:
        if not isinstance(self.command, DiscoveryCommand):
            raise TypeError("command must be a DiscoveryCommand.")
        if not isinstance(self.code, ProbeFailureCode):
            raise TypeError("code must be a ProbeFailureCode.")


@dataclass(frozen=True)
class ComponentUpdate:
    """The single disposition reported for one Inventory component."""

    component_type: str
    disposition: ComponentDisposition
    reason: Optional[str]

    def __post_init__(self) -> None:
        if self.component_type not in _COMPONENT_TYPES:
            raise ValueError(
                "component_type must be one of {}.".format(_COMPONENT_TYPES)
            )
        if not isinstance(self.disposition, ComponentDisposition):
            raise TypeError("disposition must be a ComponentDisposition.")
        if self.reason is not None and (
            not isinstance(self.reason, str) or not self.reason.strip()
        ):
            raise TypeError("reason must be a non-empty string or None.")
        requires_reason = self.disposition in (
            ComponentDisposition.PRESERVED_MANUAL,
            ComponentDisposition.RECORDED_UNKNOWN,
            ComponentDisposition.BLOCKED,
            ComponentDisposition.WRITE_FAILED,
        )
        if requires_reason and self.reason is None:
            raise ValueError(
                "{} dispositions must carry an explicit reason.".format(
                    self.disposition.value
                )
            )


@dataclass(frozen=True)
class DiscoveryOutcome:
    """Immutable result of one discovery run.

    Success is never reported before all required writes completed: a
    persistence failure yields ``FAILED`` with the components' actual
    dispositions and the actual latest revision.
    """

    status: DiscoveryStatus
    snapshot_created: bool
    revision: Optional[int]
    failures: Tuple[ProbeFailure, ...]
    components: Tuple[ComponentUpdate, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.status, DiscoveryStatus):
            raise TypeError("status must be a DiscoveryStatus.")
        if not isinstance(self.snapshot_created, bool):
            raise TypeError("snapshot_created must be a bool.")
        if self.revision is not None and type(self.revision) is not int:
            raise TypeError("revision must be an integer or None.")
        if (
            not isinstance(self.failures, tuple)
            or not all(isinstance(item, ProbeFailure) for item in self.failures)
        ):
            raise TypeError("failures must be a tuple of ProbeFailure.")
        if len({item.command for item in self.failures}) != len(self.failures):
            raise ValueError("failures must not repeat a probe command.")
        if (
            not isinstance(self.components, tuple)
            or not all(isinstance(item, ComponentUpdate) for item in self.components)
            or tuple(sorted(item.component_type for item in self.components))
            != tuple(sorted(_COMPONENT_TYPES))
        ):
            raise ValueError(
                "components must carry exactly one disposition per component type."
            )
        write_failed = any(
            item.disposition is ComponentDisposition.WRITE_FAILED
            for item in self.components
        )
        if write_failed and self.status is not DiscoveryStatus.FAILED:
            raise ValueError("A write failure must produce a FAILED status.")
        if self.status is DiscoveryStatus.APPLIED:
            if not self.snapshot_created or self.revision is None:
                raise ValueError("APPLIED results must report the created snapshot.")
            if not any(
                item.disposition is ComponentDisposition.UPDATED
                for item in self.components
            ):
                raise ValueError("APPLIED results must report an updated component.")
        elif self.status is DiscoveryStatus.NO_CHANGE:
            if self.snapshot_created or self.revision is not None:
                raise ValueError("NO_CHANGE results must not report a snapshot.")
            if any(
                item.disposition
                not in (ComponentDisposition.UNCHANGED, ComponentDisposition.PRESERVED_MANUAL)
                for item in self.components
            ):
                raise ValueError("NO_CHANGE results must not report writes.")
        elif self.status is DiscoveryStatus.PARTIAL:
            if not self.snapshot_created or self.revision is None:
                raise ValueError("PARTIAL results must report the created snapshot.")


class DiscoveryService:
    """Coordinate discovery probes, verification, parsing and Inventory writes."""

    def __init__(
        self,
        runner: CommandRunner,
        engine: Engine,
        *,
        allow_manual_overwrite: bool = False,
    ) -> None:
        # CommandRunner is a structural Protocol; only the flag is validated.
        if not isinstance(allow_manual_overwrite, bool):
            raise TypeError("allow_manual_overwrite must be a bool.")
        self._runner = runner
        self._engine = engine
        self._allow_manual_overwrite = allow_manual_overwrite

    def run(self) -> DiscoveryOutcome:
        # Phase 1: every required subprocess runs before any database access.
        os_result = self._runner.run(DiscoveryCommand.OS_RELEASE)
        nginx_result = self._runner.run(DiscoveryCommand.INSTALLED_PACKAGES)

        os_facts, os_failure = _evaluate_os_probe(os_result)
        nginx_facts, nginx_failure = _evaluate_nginx_probe(nginx_result)
        failures = tuple(
            failure
            for failure in (os_failure, nginx_failure)
            if failure is not None
        )

        # Phase 2: inspect the latest sealed snapshot after the probes.
        current = store.get_current_inventory(self._engine)
        current_components = (
            {row["component_type"]: row for row in current["components"]}
            if current is not None
            else {}
        )

        if failures:
            return self._run_failure_path(
                failures,
                current,
                current_components,
                os_facts=os_facts,
                nginx_facts=nginx_facts,
            )
        return self._run_comparison_path(
            current, current_components, os_facts, nginx_facts
        )

    # ------------------------------------------------------------------
    # Decision paths
    # ------------------------------------------------------------------

    def _run_failure_path(
        self,
        failures: Tuple[ProbeFailure, ...],
        current: Optional[dict],
        current_components: dict,
        *,
        os_facts: Optional[OsReleaseFacts],
        nginx_facts: Optional[NginxPackageFacts],
    ) -> DiscoveryOutcome:
        if current is not None and current["is_complete"]:
            # Existing complete Inventory: never write on failed probes.
            return DiscoveryOutcome(
                status=DiscoveryStatus.FAILED,
                snapshot_created=False,
                revision=None,
                failures=failures,
                components=(
                    ComponentUpdate(
                        "operating_system",
                        ComponentDisposition.BLOCKED,
                        "probe_failed",
                    ),
                    ComponentUpdate(
                        "nginx",
                        ComponentDisposition.BLOCKED,
                        "probe_failed",
                    ),
                ),
            )

        # Absent or incomplete initial Inventory: fill gaps only; existing
        # values are never modified on this path.
        targets = {
            "operating_system": _os_target(os_facts) if os_facts is not None else None,
            "nginx": _nginx_target(nginx_facts) if nginx_facts is not None else None,
        }
        plans = []
        for component_type in _COMPONENT_TYPES:
            if component_type in current_components:
                plans.append(
                    (
                        component_type,
                        None,
                        ComponentDisposition.UNCHANGED,
                        "existing_value_preserved",
                    )
                )
            elif targets[component_type] is not None:
                plans.append(
                    (
                        component_type,
                        targets[component_type],
                        ComponentDisposition.UPDATED,
                        None,
                    )
                )
            else:
                plans.append(
                    (
                        component_type,
                        None,
                        ComponentDisposition.RECORDED_UNKNOWN,
                        "evidence_unavailable",
                    )
                )
        return self._execute_plans(
            failures=failures,
            current=current,
            plans=plans,
            applied_status=DiscoveryStatus.PARTIAL,
        )

    def _run_comparison_path(
        self,
        current: Optional[dict],
        current_components: dict,
        os_facts: OsReleaseFacts,
        nginx_facts: NginxPackageFacts,
    ) -> DiscoveryOutcome:
        targets = {
            "operating_system": _os_target(os_facts),
            "nginx": _nginx_target(nginx_facts),
        }
        plans = []
        for component_type in _COMPONENT_TYPES:
            target = targets[component_type]
            row = current_components.get(component_type)
            if row is None:
                plans.append((component_type, target, ComponentDisposition.UPDATED, None))
            elif _effective_values_equal(row, target, component_type):
                plans.append((component_type, None, ComponentDisposition.UNCHANGED, None))
            elif (
                row["source_type"] != DISCOVERY_SOURCE_TYPE
                and not self._allow_manual_overwrite
            ):
                plans.append(
                    (
                        component_type,
                        None,
                        ComponentDisposition.PRESERVED_MANUAL,
                        "manual_value_preserved",
                    )
                )
            else:
                plans.append((component_type, target, ComponentDisposition.UPDATED, None))
        return self._execute_plans(
            failures=(),
            current=current,
            plans=plans,
            applied_status=DiscoveryStatus.APPLIED,
        )

    # ------------------------------------------------------------------
    # Write execution
    # ------------------------------------------------------------------

    def _execute_plans(
        self,
        *,
        failures: Tuple[ProbeFailure, ...],
        current: Optional[dict],
        plans: list,
        applied_status: DiscoveryStatus,
    ) -> DiscoveryOutcome:
        dispositions = {}
        revisions = []
        write_failed = False
        baseline = current["revision"] if current is not None else 0
        for component_type, target, planned_disposition, planned_reason in plans:
            if write_failed:
                dispositions[component_type] = ComponentUpdate(
                    component_type,
                    ComponentDisposition.BLOCKED,
                    "write_aborted",
                )
                continue
            if planned_disposition not in (
                ComponentDisposition.UPDATED,
                ComponentDisposition.RECORDED_UNKNOWN,
            ):
                # UNCHANGED and PRESERVED_MANUAL plans never write.
                dispositions[component_type] = ComponentUpdate(
                    component_type, planned_disposition, planned_reason
                )
                continue
            try:
                revision = _write_component(self._engine, component_type, target)
            except (InventoryValidationError, InventoryDraftExistsError, RuntimeError) as error:
                write_failed = True
                dispositions[component_type] = ComponentUpdate(
                    component_type,
                    ComponentDisposition.WRITE_FAILED,
                    _persistence_reason(error),
                )
                continue
            revisions.append(revision)
            dispositions[component_type] = ComponentUpdate(
                component_type, planned_disposition, planned_reason
            )

        components = tuple(dispositions[name] for name in _COMPONENT_TYPES)
        snapshot_created = any(revision > baseline for revision in revisions)
        revision = revisions[-1] if revisions else None

        if write_failed:
            return DiscoveryOutcome(
                status=DiscoveryStatus.FAILED,
                snapshot_created=snapshot_created,
                revision=revision,
                failures=failures,
                components=components,
            )
        if not revisions:
            if failures:
                # Unreachable by construction: an incomplete or absent initial
                # Inventory always requires at least one gap-fill write. Fail
                # closed so a PARTIAL result never claims no snapshot.
                return DiscoveryOutcome(
                    status=DiscoveryStatus.FAILED,
                    snapshot_created=False,
                    revision=None,
                    failures=failures,
                    components=components,
                )
            # No write was required; nothing changed.
            return DiscoveryOutcome(
                status=DiscoveryStatus.NO_CHANGE,
                snapshot_created=False,
                revision=None,
                failures=failures,
                components=components,
            )
        # Every planned write completed and created a revision.
        return DiscoveryOutcome(
            status=applied_status,
            snapshot_created=True,
            revision=revision,
            failures=failures,
            components=components,
        )


# ----------------------------------------------------------------------
# Probe verification
# ----------------------------------------------------------------------


def _probe_failure(
    result: CommandResult, command: DiscoveryCommand
) -> Optional[ProbeFailure]:
    outcome = result.outcome
    if outcome is CommandOutcome.TIMED_OUT:
        return ProbeFailure(command, ProbeFailureCode.TIMED_OUT)
    if outcome is CommandOutcome.EXECUTABLE_MISSING:
        return ProbeFailure(command, ProbeFailureCode.EXECUTABLE_MISSING)
    if outcome is CommandOutcome.FAILED:
        return ProbeFailure(command, ProbeFailureCode.COMMAND_FAILED)
    if result.stdout_truncated:
        return ProbeFailure(command, ProbeFailureCode.OUTPUT_TRUNCATED)
    return None


def _evaluate_os_probe(
    result: CommandResult,
) -> Tuple[Optional[OsReleaseFacts], Optional[ProbeFailure]]:
    failure = _probe_failure(result, DiscoveryCommand.OS_RELEASE)
    if failure is not None:
        return None, failure
    facts = parse_os_release(result.stdout)
    if facts.status is not OsReleaseParseStatus.PARSED:
        return None, ProbeFailure(
            DiscoveryCommand.OS_RELEASE, ProbeFailureCode.FACTS_UNAVAILABLE
        )
    if not _os_values_usable(facts):
        return None, ProbeFailure(
            DiscoveryCommand.OS_RELEASE, ProbeFailureCode.FACTS_UNAVAILABLE
        )
    return facts, None


def _evaluate_nginx_probe(
    result: CommandResult,
) -> Tuple[Optional[NginxPackageFacts], Optional[ProbeFailure]]:
    # Stage 6.6.3 (Option A): the scoped dpkg query exits non-zero when the
    # package is absent from the dpkg database; that failure is facts
    # unavailable, never absence evidence. The parser only ever sees
    # verified-successful, untruncated output.
    failure = _probe_failure(result, DiscoveryCommand.INSTALLED_PACKAGES)
    if failure is not None:
        return None, failure
    facts = parse_nginx_package_output(result.stdout)
    if facts.state is NginxPackageState.NOT_INSTALLED:
        return facts, None
    if facts.state is not NginxPackageState.INSTALLED:
        # UNKNOWN evidence is never usable absence; it stays unavailable.
        return None, ProbeFailure(
            DiscoveryCommand.INSTALLED_PACKAGES, ProbeFailureCode.FACTS_UNAVAILABLE
        )
    if not _nginx_values_usable(facts):
        return None, ProbeFailure(
            DiscoveryCommand.INSTALLED_PACKAGES, ProbeFailureCode.FACTS_UNAVAILABLE
        )
    return facts, None


def _os_values_usable(facts: OsReleaseFacts) -> bool:
    if len(facts.distribution_id) > _OS_VALUE_MAX_LENGTH:
        return False
    if len(facts.version_id) > _OS_VALUE_MAX_LENGTH:
        return False
    codename = facts.codename
    if codename is not None:
        if not codename.strip():
            return False
        if len(codename) > _CODENAME_MAX_LENGTH:
            return False
        if any(character.isspace() or not character.isprintable() for character in codename):
            return False
    return True


def _nginx_values_usable(facts: NginxPackageFacts) -> bool:
    if len(facts.package_version) > _NGINX_VALUE_MAX_LENGTH:
        return False
    if facts.upstream_version is not None and len(facts.upstream_version) > _NGINX_VALUE_MAX_LENGTH:
        return False
    return True


# ----------------------------------------------------------------------
# Targets, comparison and writes
# ----------------------------------------------------------------------


def _os_target(facts: OsReleaseFacts) -> dict:
    return {
        "presence_state": "present",
        "distribution_name": facts.distribution_id,
        "distribution_version": facts.version_id,
        "distribution_codename": facts.codename,
    }


def _nginx_target(facts: NginxPackageFacts) -> dict:
    if facts.state is NginxPackageState.NOT_INSTALLED:
        return {
            "presence_state": "absent",
            "package_name": None,
            "package_version": None,
            "installation_source": None,
            "upstream_version": None,
        }
    return {
        "presence_state": "present",
        "package_name": NGINX_PACKAGE_NAME,
        "package_version": facts.package_version,
        "installation_source": NGINX_INSTALLATION_SOURCE,
        "upstream_version": facts.upstream_version,
    }


def _effective_values_equal(row: dict, target: dict, component_type: str) -> bool:
    fields = (
        _OS_EFFECTIVE_FIELDS
        if component_type == "operating_system"
        else _NGINX_EFFECTIVE_FIELDS
    )
    return all(row[field] == target[field] for field in fields)


def _write_component(engine: Engine, component_type: str, target: Optional[dict]) -> int:
    if component_type == "operating_system":
        if target is None:
            return store.set_os(
                engine,
                presence="unknown",
                source_reference=OS_SOURCE_REFERENCE,
                source_type=DISCOVERY_SOURCE_TYPE,
            )
        return store.set_os(
            engine,
            presence="present",
            distribution_name=target["distribution_name"],
            distribution_version=target["distribution_version"],
            source_reference=OS_SOURCE_REFERENCE,
            distribution_codename=target["distribution_codename"],
            source_type=DISCOVERY_SOURCE_TYPE,
        )
    if target is None:
        return store.set_nginx(
            engine,
            presence="unknown",
            source_reference=NGINX_SOURCE_REFERENCE,
            source_type=DISCOVERY_SOURCE_TYPE,
        )
    if target["presence_state"] == "absent":
        return store.set_nginx(
            engine,
            presence="absent",
            source_reference=NGINX_SOURCE_REFERENCE,
            source_type=DISCOVERY_SOURCE_TYPE,
        )
    return store.set_nginx(
        engine,
        presence="present",
        package_name=target["package_name"],
        package_version=target["package_version"],
        installation_source=target["installation_source"],
        upstream_version=target["upstream_version"],
        source_reference=NGINX_SOURCE_REFERENCE,
        source_type=DISCOVERY_SOURCE_TYPE,
    )


def _persistence_reason(error: Exception) -> str:
    if isinstance(error, InventoryDraftExistsError):
        return "inventory_draft_exists"
    if isinstance(error, InventoryValidationError):
        return "inventory_validation_error"
    return "inventory_persistence_error"


__all__ = [
    "DISCOVERY_SOURCE_TYPE",
    "NGINX_INSTALLATION_SOURCE",
    "NGINX_SOURCE_REFERENCE",
    "OS_SOURCE_REFERENCE",
    "ComponentDisposition",
    "ComponentUpdate",
    "DiscoveryOutcome",
    "DiscoveryService",
    "DiscoveryStatus",
    "ProbeFailure",
    "ProbeFailureCode",
]