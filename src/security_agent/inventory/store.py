"""Transactional copy-forward operations for manual Inventory snapshots."""

from typing import Any, Dict, Optional

from sqlalchemy import exists, insert, select
from sqlalchemy.engine import Engine

from security_agent.inventory.models import (
    InventoryAsset,
    InventoryComponent,
    InventorySnapshot,
    InventorySnapshotSeal,
    utc_timestamp,
)


class InventoryValidationError(ValueError):
    """Raised when a component entry does not match its presence state."""


class InventoryDraftExistsError(RuntimeError):
    """Raised when an unpublished draft prevents a new Inventory revision."""

    def __init__(self, asset_identifier: str, draft_revision: int) -> None:
        self.asset_identifier = asset_identifier
        self.draft_revision = draft_revision
        super().__init__(
            "Inventory asset {!r} has an unpublished draft at revision {}.".format(
                asset_identifier, draft_revision
            )
        )


class InventorySnapshotNotFoundError(LookupError):
    """Raised when a requested Inventory snapshot does not exist."""


class InventorySnapshotNotSealedError(LookupError):
    """Raised when a requested Inventory snapshot is still a mutable draft."""


_COMPONENT_FIELDS = (
    "component_type",
    "presence_state",
    "distribution_name",
    "distribution_version",
    "distribution_codename",
    "package_name",
    "package_id",
    "package_version",
    "installation_source",
    "upstream_version",
    "source_type",
    "source_reference",
)


def _reference(value: Optional[str]) -> Optional[str]:
    if value is not None and not value.strip():
        raise InventoryValidationError("source_reference must not be empty.")
    return value


def _required_text(value: Optional[str], field_name: str) -> str:
    if value is None or not value.strip():
        raise InventoryValidationError("{} is required and must not be empty.".format(field_name))
    return value


def _os_component(
    presence: str,
    distribution_name: Optional[str],
    distribution_version: Optional[str],
    source_reference: Optional[str],
    distribution_codename: Optional[str] = None,
    source_type: str = "manual_cli",
) -> Dict[str, Any]:
    source_reference = _reference(source_reference)
    source_type = _required_text(source_type, "source_type")
    if presence == "present":
        distribution_name = _required_text(distribution_name, "distribution_name")
        distribution_version = _required_text(
            distribution_version, "distribution_version"
        )
        if distribution_codename is not None:
            distribution_codename = _required_text(
                distribution_codename, "distribution_codename"
            )
    elif presence == "unknown":
        if (
            distribution_name is not None
            or distribution_version is not None
            or distribution_codename is not None
        ):
            raise InventoryValidationError(
                "OS fields must be omitted when presence is unknown."
            )
        distribution_name = None
        distribution_version = None
        distribution_codename = None
    else:
        raise InventoryValidationError("OS presence must be present or unknown.")

    return {
        "component_type": "operating_system",
        "presence_state": presence,
        "distribution_name": distribution_name,
        "distribution_version": distribution_version,
        "distribution_codename": distribution_codename,
        "package_name": None,
        "package_id": None,
        "package_version": None,
        "installation_source": None,
        "upstream_version": None,
        "source_type": source_type,
        "source_reference": source_reference,
    }


def _nginx_component(
    presence: str,
    package_name: Optional[str],
    package_id: Optional[str],
    package_version: Optional[str],
    installation_source: Optional[str],
    upstream_version: Optional[str],
    source_reference: Optional[str],
    source_type: str = "manual_cli",
) -> Dict[str, Any]:
    source_reference = _reference(source_reference)
    source_type = _required_text(source_type, "source_type")
    if presence == "present":
        package_name = _required_text(package_name, "package_name")
        package_version = _required_text(package_version, "package_version")
        installation_source = _required_text(
            installation_source, "installation_source"
        )
        if package_id is not None:
            package_id = _required_text(package_id, "package_id")
        if upstream_version is not None:
            upstream_version = _required_text(upstream_version, "upstream_version")
    elif presence in {"absent", "unknown"}:
        if any(
            value is not None
            for value in (
                package_name,
                package_id,
                package_version,
                installation_source,
                upstream_version,
            )
        ):
            raise InventoryValidationError(
                "Nginx package fields must be omitted when presence is {}.".format(
                    presence
                )
            )
    else:
        raise InventoryValidationError(
            "Nginx presence must be present, absent, or unknown."
        )

    return {
        "component_type": "nginx",
        "presence_state": presence,
        "distribution_name": None,
        "distribution_version": None,
        # Distribution codenames are OS-only; nginx rows never carry one.
        "distribution_codename": None,
        "package_name": package_name,
        "package_id": package_id,
        "package_version": package_version,
        "installation_source": installation_source,
        "upstream_version": upstream_version,
        "source_type": source_type,
        "source_reference": source_reference,
    }


def set_os(
    engine: Engine,
    presence: str,
    distribution_name: Optional[str] = None,
    distribution_version: Optional[str] = None,
    source_reference: Optional[str] = None,
    distribution_codename: Optional[str] = None,
    source_type: str = "manual_cli",
) -> int:
    component = _os_component(
        presence,
        distribution_name,
        distribution_version,
        source_reference,
        distribution_codename=distribution_codename,
        source_type=source_type,
    )
    return _write_component(engine, component)


def set_nginx(
    engine: Engine,
    presence: str,
    package_name: Optional[str] = None,
    package_id: Optional[str] = None,
    package_version: Optional[str] = None,
    installation_source: Optional[str] = None,
    upstream_version: Optional[str] = None,
    source_reference: Optional[str] = None,
    source_type: str = "manual_cli",
) -> int:
    component = _nginx_component(
        presence,
        package_name,
        package_id,
        package_version,
        installation_source,
        upstream_version,
        source_reference,
        source_type=source_type,
    )
    return _write_component(engine, component)


def _write_component(engine: Engine, replacement: Dict[str, Any]) -> int:
    asset_table = InventoryAsset.__table__
    snapshot_table = InventorySnapshot.__table__
    seal_table = InventorySnapshotSeal.__table__
    component_table = InventoryComponent.__table__

    with engine.connect() as connection:
        connection.exec_driver_sql("BEGIN IMMEDIATE")
        try:
            asset_id = connection.execute(
                select(asset_table.c.id).where(asset_table.c.asset_key == "default")
            ).scalar_one_or_none()
            if asset_id is None:
                raise RuntimeError("Default Inventory Asset is missing; run the migration first.")

            draft_revisions = connection.execute(
                select(snapshot_table.c.revision)
                .where(snapshot_table.c.asset_id == asset_id)
                .where(
                    ~exists(
                        select(1).where(
                            seal_table.c.snapshot_id == snapshot_table.c.id
                        )
                    )
                )
                .order_by(snapshot_table.c.revision)
            ).scalars().all()
            if draft_revisions:
                raise InventoryDraftExistsError("default", min(draft_revisions))

            current_snapshot = connection.execute(
                select(snapshot_table.c.id, snapshot_table.c.revision)
                .where(snapshot_table.c.asset_id == asset_id)
                .where(
                    exists(
                        select(1).where(
                            seal_table.c.snapshot_id == snapshot_table.c.id
                        )
                    )
                )
                .order_by(snapshot_table.c.revision.desc())
                .limit(1)
            ).mappings().first()

            current_components: Dict[str, Dict[str, Any]] = {}
            current_revision = 0
            if current_snapshot is not None:
                current_revision = current_snapshot["revision"]
                rows = connection.execute(
                    select(component_table)
                    .where(component_table.c.snapshot_id == current_snapshot["id"])
                ).mappings()
                current_components = {
                    row["component_type"]: {
                        field: row[field] for field in _COMPONENT_FIELDS
                    }
                    for row in rows
                }

            existing = current_components.get(replacement["component_type"])
            if existing == replacement:
                connection.commit()
                return current_revision

            next_components = dict(current_components)
            next_components[replacement["component_type"]] = replacement
            revision = current_revision + 1
            created_at = utc_timestamp()
            snapshot_result = connection.execute(
                insert(snapshot_table).values(
                    asset_id=asset_id,
                    revision=revision,
                    created_at=created_at,
                )
            )
            snapshot_id = snapshot_result.inserted_primary_key[0]
            for component in next_components.values():
                connection.execute(
                    insert(component_table).values(
                        snapshot_id=snapshot_id,
                        **component,
                    )
                )
            connection.execute(
                insert(seal_table).values(
                    snapshot_id=snapshot_id,
                    sealed_at=created_at,
                )
            )
            connection.commit()
            return revision
        except Exception:
            connection.rollback()
            raise


def get_current_inventory(engine: Engine) -> Optional[Dict[str, Any]]:
    asset_table = InventoryAsset.__table__
    snapshot_table = InventorySnapshot.__table__
    seal_table = InventorySnapshotSeal.__table__
    component_table = InventoryComponent.__table__

    with engine.connect() as connection:
        asset = connection.execute(
            select(asset_table.c.id, asset_table.c.asset_key).where(
                asset_table.c.asset_key == "default"
            )
        ).mappings().first()
        if asset is None:
            return None

        snapshot = connection.execute(
            select(snapshot_table)
            .where(snapshot_table.c.asset_id == asset["id"])
            .where(
                exists(
                    select(1).where(seal_table.c.snapshot_id == snapshot_table.c.id)
                )
            )
            .order_by(snapshot_table.c.revision.desc())
            .limit(1)
        ).mappings().first()
        if snapshot is None:
            return None

        components = connection.execute(
            select(component_table)
            .where(component_table.c.snapshot_id == snapshot["id"])
            .order_by(component_table.c.component_type)
        ).mappings()
        component_rows = [
            {field: row[field] for field in _COMPONENT_FIELDS} for row in components
        ]

    kinds = {component["component_type"] for component in component_rows}
    return {
        "asset_key": asset["asset_key"],
        "revision": snapshot["revision"],
        "created_at": snapshot["created_at"],
        "is_complete": kinds == {"operating_system", "nginx"},
        "components": component_rows,
    }


def get_sealed_inventory_snapshot(
    engine: Engine, inventory_snapshot_id: int
) -> Dict[str, Any]:
    """Load one exact sealed snapshot without dropping component provenance."""
    if type(inventory_snapshot_id) is not int or inventory_snapshot_id <= 0:
        raise ValueError("inventory_snapshot_id must be a positive integer.")

    snapshot_table = InventorySnapshot.__table__
    seal_table = InventorySnapshotSeal.__table__
    component_table = InventoryComponent.__table__
    with engine.connect() as connection:
        snapshot = connection.execute(
            select(snapshot_table).where(snapshot_table.c.id == inventory_snapshot_id)
        ).mappings().first()
        if snapshot is None:
            raise InventorySnapshotNotFoundError(
                "Inventory snapshot {} does not exist.".format(inventory_snapshot_id)
            )

        sealed_at = connection.execute(
            select(seal_table.c.sealed_at).where(
                seal_table.c.snapshot_id == inventory_snapshot_id
            )
        ).scalar_one_or_none()
        if sealed_at is None:
            raise InventorySnapshotNotSealedError(
                "Inventory snapshot {} is not sealed.".format(inventory_snapshot_id)
            )

        rows = connection.execute(
            select(component_table)
            .where(component_table.c.snapshot_id == inventory_snapshot_id)
            .order_by(component_table.c.component_type)
        ).mappings().all()

    components = [
        {
            "component_id": row["id"],
            "inventory_snapshot_id": row["snapshot_id"],
            **{field: row[field] for field in _COMPONENT_FIELDS},
        }
        for row in rows
    ]
    return {
        "inventory_snapshot_id": snapshot["id"],
        "asset_id": snapshot["asset_id"],
        "revision": snapshot["revision"],
        "created_at": snapshot["created_at"],
        "sealed_at": sealed_at,
        "is_complete": {item["component_type"] for item in components}
        == {"operating_system", "nginx"},
        "components": components,
    }


def get_inventory_history(engine: Engine) -> list[Dict[str, Any]]:
    asset_table = InventoryAsset.__table__
    snapshot_table = InventorySnapshot.__table__
    seal_table = InventorySnapshotSeal.__table__
    component_table = InventoryComponent.__table__

    with engine.connect() as connection:
        asset_id = connection.execute(
            select(asset_table.c.id).where(asset_table.c.asset_key == "default")
        ).scalar_one_or_none()
        if asset_id is None:
            return []

        snapshots = connection.execute(
            select(snapshot_table)
            .where(snapshot_table.c.asset_id == asset_id)
            .where(
                exists(
                    select(1).where(seal_table.c.snapshot_id == snapshot_table.c.id)
                )
            )
            .order_by(snapshot_table.c.revision.desc())
        ).mappings().all()
        history = []
        for snapshot in snapshots:
            components = connection.execute(
                select(component_table)
                .where(component_table.c.snapshot_id == snapshot["id"])
                .order_by(component_table.c.component_type)
            ).mappings()
            component_rows = [
                {field: row[field] for field in _COMPONENT_FIELDS}
                for row in components
            ]
            kinds = {component["component_type"] for component in component_rows}
            history.append(
                {
                    "revision": snapshot["revision"],
                    "created_at": snapshot["created_at"],
                    "is_complete": kinds == {"operating_system", "nginx"},
                    "components": component_rows,
                }
            )
    return history
