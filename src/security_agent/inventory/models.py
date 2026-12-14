"""SQLAlchemy models for the limited Inventory MVP scope."""

from datetime import datetime, timezone

from sqlalchemy import (
    CheckConstraint,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utc_timestamp() -> str:
    """Return a sortable, explicit UTC timestamp for SQLite text storage."""
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace(
        "+00:00", "Z"
    )


class Base(DeclarativeBase):
    pass


class InventoryAsset(Base):
    __tablename__ = "inventory_asset"
    __table_args__ = (
        CheckConstraint("asset_key = 'default'", name="ck_inventory_asset_default_only"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    asset_key: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    created_at: Mapped[str] = mapped_column(
        String(32), nullable=False, default=utc_timestamp
    )

    snapshots: Mapped[list["InventorySnapshot"]] = relationship(
        back_populates="asset"
    )


class InventorySnapshot(Base):
    __tablename__ = "inventory_snapshot"
    __table_args__ = (
        UniqueConstraint("asset_id", "revision", name="uq_inventory_snapshot_revision"),
        CheckConstraint("revision > 0", name="ck_inventory_snapshot_revision_positive"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    asset_id: Mapped[int] = mapped_column(
        ForeignKey("inventory_asset.id", ondelete="RESTRICT"), nullable=False
    )
    revision: Mapped[int] = mapped_column(Integer, nullable=False)
    created_at: Mapped[str] = mapped_column(
        String(32), nullable=False, default=utc_timestamp
    )

    asset: Mapped[InventoryAsset] = relationship(back_populates="snapshots")
    components: Mapped[list["InventoryComponent"]] = relationship(
        back_populates="snapshot"
    )
    seal: Mapped["InventorySnapshotSeal | None"] = relationship(
        back_populates="snapshot", uselist=False
    )

    @property
    def is_complete(self) -> bool:
        """A snapshot covers both required slots, including explicit unknowns."""
        return {component.component_type for component in self.components} == {
            "operating_system",
            "nginx",
        }


class InventorySnapshotSeal(Base):
    __tablename__ = "inventory_snapshot_seal"

    snapshot_id: Mapped[int] = mapped_column(
        ForeignKey("inventory_snapshot.id", ondelete="RESTRICT"), primary_key=True
    )
    sealed_at: Mapped[str] = mapped_column(String(32), nullable=False)

    snapshot: Mapped[InventorySnapshot] = relationship(back_populates="seal")


class InventoryComponent(Base):
    __tablename__ = "inventory_component"
    __table_args__ = (
        UniqueConstraint(
            "snapshot_id", "component_type", name="uq_inventory_component_snapshot_type"
        ),
        Index(
            "uq_inventory_component_id_snapshot",
            "id",
            "snapshot_id",
            unique=True,
        ),
        CheckConstraint(
            "(component_type = 'operating_system' AND presence_state IN ('present', 'unknown')) "
            "OR (component_type = 'nginx' AND presence_state IN ('present', 'absent', 'unknown'))",
            name="ck_inventory_component_type_presence",
        ),
        CheckConstraint(
            "(component_type = 'operating_system' AND package_name IS NULL AND package_id IS NULL "
            "AND package_version IS NULL AND installation_source IS NULL AND upstream_version IS NULL) "
            "OR (component_type = 'nginx' AND distribution_name IS NULL AND distribution_version IS NULL)",
            name="ck_inventory_component_fields_by_type",
        ),
        CheckConstraint(
            "(component_type = 'operating_system' AND presence_state = 'present' "
            "AND distribution_name IS NOT NULL AND length(trim(distribution_name)) > 0 "
            "AND distribution_version IS NOT NULL AND length(trim(distribution_version)) > 0) "
            "OR (component_type = 'operating_system' AND presence_state = 'unknown' "
            "AND distribution_name IS NULL AND distribution_version IS NULL) "
            "OR (component_type = 'nginx' AND presence_state = 'present' "
            "AND package_name IS NOT NULL AND length(trim(package_name)) > 0 "
            "AND package_version IS NOT NULL AND length(trim(package_version)) > 0 "
            "AND installation_source IS NOT NULL AND length(trim(installation_source)) > 0) "
            "OR (component_type = 'nginx' AND presence_state IN ('absent', 'unknown') "
            "AND package_name IS NULL AND package_id IS NULL AND package_version IS NULL "
            "AND installation_source IS NULL AND upstream_version IS NULL)",
            name="ck_inventory_component_required_values",
        ),
        CheckConstraint(
            "length(trim(source_type)) > 0", name="ck_inventory_component_source_type_nonempty"
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    snapshot_id: Mapped[int] = mapped_column(
        ForeignKey("inventory_snapshot.id", ondelete="RESTRICT"), nullable=False
    )
    component_type: Mapped[str] = mapped_column(String(32), nullable=False)
    presence_state: Mapped[str] = mapped_column(String(16), nullable=False)

    distribution_name: Mapped[str | None] = mapped_column(String(128))
    distribution_version: Mapped[str | None] = mapped_column(String(128))
    # Optional OS-only distribution codename (e.g. "resolute" for Ubuntu
    # 26.04). NULL for nginx rows and for OS entries recorded without one;
    # OS-only usage is enforced by the store builders, not by a CHECK.
    distribution_codename: Mapped[str | None] = mapped_column(String(128))

    package_name: Mapped[str | None] = mapped_column(String(256))
    package_id: Mapped[str | None] = mapped_column(String(256))
    package_version: Mapped[str | None] = mapped_column(String(256))
    installation_source: Mapped[str | None] = mapped_column(String(256))
    upstream_version: Mapped[str | None] = mapped_column(String(256))

    source_type: Mapped[str] = mapped_column(
        String(32), nullable=False, default="manual_cli", server_default="manual_cli"
    )
    source_reference: Mapped[str | None] = mapped_column(Text)

    snapshot: Mapped[InventorySnapshot] = relationship(back_populates="components")
