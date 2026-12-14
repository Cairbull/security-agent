import pytest
from sqlalchemy import insert, select

from security_agent.assessment import (
    AssessmentIntegrityError,
    AssessmentInventoryVersionSchemeError,
    InventoryPresence,
    InventorySnapshotLoader,
    assessment_read_transaction,
)
from security_agent.db import create_sqlite_engine
from security_agent.inventory.models import (
    InventoryAsset,
    InventoryComponent,
    InventorySnapshot,
    InventorySnapshotSeal,
)


NOW = "2026-03-04T05:06:07.123456Z"
VERSION_SCHEMES = {
    ("operating_system", "distribution_version"): "test-distro-scheme",
    ("nginx", "package_version"): "test-package-scheme",
    ("nginx", "upstream_version"): "test-upstream-scheme",
}


def _create_snapshot(connection, *, revision, components=(), sealed=True):
    asset_id = connection.execute(
        select(InventoryAsset.id).where(InventoryAsset.asset_key == "default")
    ).scalar_one()
    snapshot_id = connection.execute(
        insert(InventorySnapshot.__table__)
        .values(asset_id=asset_id, revision=revision, created_at=NOW)
        .returning(InventorySnapshot.id)
    ).scalar_one()
    component_ids = {}
    for values in components:
        component_id = connection.execute(
            insert(InventoryComponent.__table__)
            .values(snapshot_id=snapshot_id, source_type="test", **values)
            .returning(InventoryComponent.id)
        ).scalar_one()
        component_ids[values["component_type"]] = component_id
    if sealed:
        connection.execute(
            insert(InventorySnapshotSeal.__table__).values(
                snapshot_id=snapshot_id,
                sealed_at=NOW,
            )
        )
    return snapshot_id, component_ids


def _present_components(*, os_version="24.04", package_version="1.22.1-9", upstream_version="1.22.1"):
    return (
        {
            "component_type": "operating_system",
            "presence_state": "present",
            "distribution_name": "Ubuntu",
            "distribution_version": os_version,
        },
        {
            "component_type": "nginx",
            "presence_state": "present",
            "package_name": "nginx",
            "package_id": "nginx:amd64",
            "package_version": package_version,
            "installation_source": "apt",
            "upstream_version": upstream_version,
            "source_reference": "inventory://test",
        },
    )


def _component_map(components):
    return {component.ref.component_type: component for component in components}


def test_loads_sealed_snapshot_and_converts_os_nginx_and_separate_versions(
    inventory_engine,
):
    with inventory_engine.begin() as connection:
        snapshot_id, component_ids = _create_snapshot(
            connection,
            revision=701,
            components=_present_components(),
        )

    with inventory_engine.connect() as connection:
        with assessment_read_transaction(connection):
            components = InventorySnapshotLoader(
                version_schemes=VERSION_SCHEMES
            ).load(connection, inventory_snapshot_id=snapshot_id)
            by_type = _component_map(components)

            os_data = by_type["operating_system"]
            assert os_data.ref.component_id == component_ids["operating_system"]
            assert os_data.ref.inventory_snapshot_id == snapshot_id
            assert not os_data.ref.is_virtual
            assert os_data.presence is InventoryPresence.PRESENT
            assert os_data.identity.distribution_name == "Ubuntu"
            assert os_data.distribution_version.value == "24.04"
            assert os_data.distribution_version.scheme == "test-distro-scheme"
            assert os_data.package_version is None
            assert os_data.upstream_version is None

            nginx_data = by_type["nginx"]
            assert nginx_data.ref.component_id == component_ids["nginx"]
            assert nginx_data.ref.inventory_snapshot_id == snapshot_id
            assert nginx_data.presence is InventoryPresence.PRESENT
            assert nginx_data.identity.package_name == "nginx"
            assert nginx_data.identity.package_id == "nginx:amd64"
            assert nginx_data.identity.installation_source == "apt"
            assert nginx_data.package_version.value == "1.22.1-9"
            assert nginx_data.package_version.scheme == "test-package-scheme"
            assert nginx_data.upstream_version.value == "1.22.1"
            assert nginx_data.upstream_version.scheme == "test-upstream-scheme"
            assert nginx_data.distribution_version is None
            assert connection.connection.driver_connection.in_transaction is True

        assert connection.connection.driver_connection.in_transaction is False
        assert connection.execute(select(InventorySnapshot.id)).first() is not None


def test_loads_only_the_requested_snapshot_when_other_snapshots_exist(inventory_engine):
    with inventory_engine.begin() as connection:
        first_id, _ = _create_snapshot(
            connection,
            revision=702,
            components=_present_components(os_version="22.04"),
        )
        _create_snapshot(
            connection,
            revision=703,
            components=_present_components(os_version="24.04"),
        )

    with inventory_engine.connect() as connection:
        with assessment_read_transaction(connection):
            components = InventorySnapshotLoader(
                version_schemes=VERSION_SCHEMES
            ).load(connection, inventory_snapshot_id=first_id)
            assert _component_map(components)[
                "operating_system"
            ].distribution_version.value == "22.04"


def test_loader_rejects_missing_snapshot(inventory_engine):
    with inventory_engine.connect() as connection:
        with assessment_read_transaction(connection):
            with pytest.raises(AssessmentIntegrityError, match="does not exist"):
                InventorySnapshotLoader(version_schemes={}).load(
                    connection, inventory_snapshot_id=999999
                )


def test_loader_rejects_unsealed_snapshot(inventory_engine):
    with inventory_engine.begin() as connection:
        snapshot_id, _ = _create_snapshot(connection, revision=704, sealed=False)

    with inventory_engine.connect() as connection:
        with assessment_read_transaction(connection):
            with pytest.raises(AssessmentIntegrityError, match="not sealed"):
                InventorySnapshotLoader(version_schemes={}).load(
                    connection, inventory_snapshot_id=snapshot_id
                )


def test_missing_component_is_virtual_missing_and_distinct_from_nginx_absent(
    inventory_engine,
):
    with inventory_engine.begin() as connection:
        missing_snapshot_id, _ = _create_snapshot(
            connection,
            revision=705,
            components=(
                {
                    "component_type": "operating_system",
                    "presence_state": "unknown",
                },
            ),
        )
        absent_snapshot_id, _ = _create_snapshot(
            connection,
            revision=706,
            components=(
                {
                    "component_type": "nginx",
                    "presence_state": "absent",
                },
            ),
        )

    with inventory_engine.connect() as connection:
        with assessment_read_transaction(connection):
            loader = InventorySnapshotLoader(version_schemes={})
            missing_nginx = _component_map(
                loader.load(connection, inventory_snapshot_id=missing_snapshot_id)
            )["nginx"]
            absent_nginx = _component_map(
                loader.load(connection, inventory_snapshot_id=absent_snapshot_id)
            )["nginx"]

            assert missing_nginx.presence is InventoryPresence.MISSING
            assert missing_nginx.ref.is_virtual
            assert missing_nginx.ref.component_id is None
            assert absent_nginx.presence is InventoryPresence.ABSENT
            assert not absent_nginx.ref.is_virtual
            assert absent_nginx.ref.component_id is not None


@pytest.mark.parametrize(
    ("components", "configured_schemes", "missing_mapping"),
    [
        (
            _present_components(),
            {
                ("nginx", "package_version"): "test-package-scheme",
                ("nginx", "upstream_version"): "test-upstream-scheme",
            },
            "operating_system.distribution_version",
        ),
        (
            _present_components(),
            {
                ("operating_system", "distribution_version"): "test-distro-scheme",
                ("nginx", "upstream_version"): "test-upstream-scheme",
            },
            "nginx.package_version",
        ),
        (
            _present_components(),
            {
                ("operating_system", "distribution_version"): "test-distro-scheme",
                ("nginx", "package_version"): "test-package-scheme",
            },
            "nginx.upstream_version",
        ),
    ],
)
def test_saved_version_without_explicit_scheme_mapping_is_rejected(
    inventory_engine, components, configured_schemes, missing_mapping
):
    with inventory_engine.begin() as connection:
        snapshot_id, _ = _create_snapshot(
            connection,
            revision=707,
            components=components,
        )

    with inventory_engine.connect() as connection:
        with assessment_read_transaction(connection):
            with pytest.raises(AssessmentInventoryVersionSchemeError, match=missing_mapping):
                InventorySnapshotLoader(
                    version_schemes=configured_schemes
                ).load(connection, inventory_snapshot_id=snapshot_id)


def test_codename_column_does_not_leak_into_assessment_component_data(
    inventory_engine,
):
    # A snapshot whose OS component carries a distribution codename must load
    # into the same Assessment component data as one without it: the codename
    # is Inventory provenance, never an Assessment input or version field.
    plain_components = _present_components()
    codename_components = tuple(
        dict(component, distribution_codename="resolute")
        if component["component_type"] == "operating_system"
        else component
        for component in plain_components
    )
    with inventory_engine.begin() as connection:
        plain_id, plain_ids = _create_snapshot(
            connection, revision=720, components=plain_components
        )
        codename_id, codename_ids = _create_snapshot(
            connection, revision=721, components=codename_components
        )

    loader = InventorySnapshotLoader(version_schemes=VERSION_SCHEMES)
    with inventory_engine.connect() as connection:
        with assessment_read_transaction(connection):
            plain = _component_map(loader.load(connection, inventory_snapshot_id=plain_id))
            codename = _component_map(
                loader.load(connection, inventory_snapshot_id=codename_id)
            )

    plain_os = plain["operating_system"]
    codename_os = codename["operating_system"]
    assert codename_os.ref.component_id == codename_ids["operating_system"]
    assert codename_os.ref.inventory_snapshot_id == codename_id
    assert codename_os.presence is plain_os.presence
    assert (
        codename_os.identity.distribution_name
        == plain_os.identity.distribution_name
    )
    assert (
        codename_os.distribution_version.value
        == plain_os.distribution_version.value
    )
    assert (
        codename_os.distribution_version.scheme
        == plain_os.distribution_version.scheme
    )

    plain_nginx = plain["nginx"]
    codename_nginx = codename["nginx"]
    assert (
        codename_nginx.package_version.value == plain_nginx.package_version.value
    )
    assert (
        codename_nginx.upstream_version.value
        == plain_nginx.upstream_version.value
    )
