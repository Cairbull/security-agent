"""Load one sealed Inventory Snapshot into Assessment component DTOs."""

from collections.abc import Mapping

from sqlalchemy import select
from sqlalchemy.engine import Connection

from security_agent.assessment.claim_evaluation import (
    InventoryComponentData,
    InventoryComponentRef,
    InventoryPresence,
)
from security_agent.assessment.exceptions import (
    AssessmentInventoryVersionSchemeError,
    AssessmentIntegrityError,
)
from security_agent.assessment.product_matching import InventoryProductIdentity
from security_agent.assessment.version_comparison import VersionValue
from security_agent.inventory.models import (
    InventoryComponent,
    InventorySnapshot,
    InventorySnapshotSeal,
)


_COMPONENT_TYPES = ("operating_system", "nginx")
_VERSION_FIELDS = {
    "operating_system": ("distribution_version",),
    "nginx": ("package_version", "upstream_version"),
}


class InventorySnapshotLoader:
    """Load only the requested sealed snapshot using the supplied Connection."""

    def __init__(
        self,
        *,
        version_schemes: Mapping[tuple[str, str], str],
    ) -> None:
        if not isinstance(version_schemes, Mapping):
            raise TypeError("version_schemes must be a mapping.")
        schemes = dict(version_schemes)
        for key, scheme in schemes.items():
            if (
                not isinstance(key, tuple)
                or len(key) != 2
                or not isinstance(key[0], str)
                or not isinstance(key[1], str)
                or key[0] not in _VERSION_FIELDS
                or key[1] not in _VERSION_FIELDS[key[0]]
            ):
                raise ValueError(
                    "version_schemes keys must be supported (component_type, field) pairs."
                )
            if not isinstance(scheme, str) or not scheme.strip():
                raise ValueError("version scheme values must be non-empty strings.")
        self._version_schemes = schemes

    def load(
        self,
        connection: Connection,
        *,
        inventory_snapshot_id: int,
    ) -> tuple[InventoryComponentData, ...]:
        _validate_inputs(connection, inventory_snapshot_id)

        snapshot = InventorySnapshot.__table__
        snapshot_row = connection.execute(
            select(snapshot.c.id).where(snapshot.c.id == inventory_snapshot_id)
        ).scalar_one_or_none()
        if snapshot_row is None:
            raise AssessmentIntegrityError(
                "Inventory Snapshot {} does not exist.".format(inventory_snapshot_id)
            )

        seal = InventorySnapshotSeal.__table__
        sealed_snapshot_id = connection.execute(
            select(seal.c.snapshot_id).where(
                seal.c.snapshot_id == inventory_snapshot_id
            )
        ).scalar_one_or_none()
        if sealed_snapshot_id is None:
            raise AssessmentIntegrityError(
                "Inventory Snapshot {} is not sealed.".format(inventory_snapshot_id)
            )

        component = InventoryComponent.__table__
        rows = connection.execute(
            select(component)
            .where(component.c.snapshot_id == inventory_snapshot_id)
            .order_by(component.c.component_type)
        ).mappings().all()
        by_type: dict[str, Mapping[str, object]] = {}
        for row in rows:
            component_type = row["component_type"]
            if component_type not in _COMPONENT_TYPES or component_type in by_type:
                raise AssessmentIntegrityError(
                    "Inventory Snapshot contains an invalid or duplicate component type."
                )
            by_type[component_type] = row

        return tuple(
            self._to_component(
                inventory_snapshot_id,
                component_type,
                by_type.get(component_type),
            )
            for component_type in _COMPONENT_TYPES
        )

    def _to_component(
        self,
        inventory_snapshot_id: int,
        component_type: str,
        row: Mapping[str, object] | None,
    ) -> InventoryComponentData:
        if row is None:
            return InventoryComponentData(
                ref=InventoryComponentRef(
                    component_id=None,
                    component_type=component_type,
                    is_virtual=True,
                    inventory_snapshot_id=inventory_snapshot_id,
                ),
                presence=InventoryPresence.MISSING,
                identity=InventoryProductIdentity(component_type=component_type),
            )

        try:
            presence = InventoryPresence(row["presence_state"])
        except ValueError as error:
            raise AssessmentIntegrityError(
                "Inventory component has an unsupported presence state."
            ) from error

        identity = InventoryProductIdentity(
            component_type=component_type,
            package_name=row["package_name"],
            package_id=row["package_id"],
            installation_source=row["installation_source"],
            distribution_name=row["distribution_name"],
        )
        versions: dict[str, VersionValue | None] = {}
        for field in _VERSION_FIELDS[component_type]:
            raw_version = row[field]
            if raw_version is None:
                versions[field] = None
                continue
            scheme = self._version_schemes.get((component_type, field))
            if scheme is None:
                raise AssessmentInventoryVersionSchemeError(
                    "No version scheme is configured for {}.{}.".format(
                        component_type, field
                    )
                )
            if not isinstance(raw_version, str) or not raw_version.strip():
                raise AssessmentIntegrityError(
                    "Inventory component {} is not non-empty text.".format(field)
                )
            versions[field] = VersionValue(value=raw_version, scheme=scheme)

        return InventoryComponentData(
            ref=InventoryComponentRef(
                component_id=row["id"],
                component_type=component_type,
                is_virtual=False,
                inventory_snapshot_id=inventory_snapshot_id,
            ),
            presence=presence,
            identity=identity,
            distribution_version=versions.get("distribution_version"),
            package_version=versions.get("package_version"),
            upstream_version=versions.get("upstream_version"),
        )


def _validate_inputs(connection: object, inventory_snapshot_id: object) -> None:
    if not isinstance(connection, Connection):
        raise TypeError("connection must be a SQLAlchemy Connection.")
    if type(inventory_snapshot_id) is not int or inventory_snapshot_id <= 0:
        raise ValueError("inventory_snapshot_id must be a positive integer.")


__all__ = ["InventorySnapshotLoader"]
