"""End-to-end discovery lifecycle tests against temporary migrated databases.

The CommandRunner is always an injected fake; no real system command ever
executes. Assertions combine the service outcome with the existing Store
readers to verify provenance, copy-forward and history behavior.
"""

import pytest
from sqlalchemy import text

from security_agent.inventory import store
from security_agent.inventory.discovery.runner import (
    CommandOutcome,
    CommandResult,
    DiscoveryCommand,
)
from security_agent.inventory.discovery.service import (
    ComponentDisposition,
    DiscoveryService,
    DiscoveryStatus,
    ProbeFailure,
    ProbeFailureCode,
)


OS_CONTENT = "ID=ubuntu\nVERSION_ID=26.04\nVERSION_CODENAME=resolute\n"
NGINX_LISTING = "nginx\tinstall ok installed\t1.24.0-2ubuntu7\n"


class FakeCommandRunner:
    """Injected stand-in for the CommandRunner protocol; executes nothing."""

    def __init__(self, results):
        self._results = results
        self.calls = []

    def run(self, command):
        self.calls.append(command)
        return self._results[command]


def _success(command, stdout):
    return CommandResult(
        command=command,
        outcome=CommandOutcome.SUCCESS,
        exit_code=0,
        stdout=stdout,
        stderr="",
        stdout_truncated=False,
        stderr_truncated=False,
    )


def _failed(command):
    return CommandResult(
        command=command,
        outcome=CommandOutcome.FAILED,
        exit_code=1,
        stdout="",
        stderr="",
        stdout_truncated=False,
        stderr_truncated=False,
    )


def _runner(**overrides):
    results = {
        DiscoveryCommand.OS_RELEASE: _success(DiscoveryCommand.OS_RELEASE, OS_CONTENT),
        DiscoveryCommand.INSTALLED_PACKAGES: _success(
            DiscoveryCommand.INSTALLED_PACKAGES, NGINX_LISTING
        ),
    }
    results.update(overrides)
    return FakeCommandRunner(results)


def _service(engine, runner=None, **kwargs):
    return DiscoveryService(
        runner if runner is not None else _runner(), engine, **kwargs
    )


def _component(inventory, component_type):
    return next(
        row
        for row in inventory["components"]
        if row["component_type"] == component_type
    )


def _revision_components(inventory_engine, revision):
    for snapshot in store.get_inventory_history(inventory_engine):
        if snapshot["revision"] == revision:
            return {row["component_type"]: row for row in snapshot["components"]}
    raise AssertionError("revision {} not found".format(revision))


def test_discovery_lifecycle_history_preserves_revisions_and_provenance(
    inventory_engine,
):
    first = _service(inventory_engine).run()
    assert first.status is DiscoveryStatus.APPLIED
    assert first.revision == 2

    upgraded = NGINX_LISTING.replace("1.24.0-2ubuntu7", "1.27.4-1ubuntu1")
    second = _service(
        inventory_engine,
        runner=_runner(
            **{
                DiscoveryCommand.INSTALLED_PACKAGES: _success(
                    DiscoveryCommand.INSTALLED_PACKAGES, upgraded
                )
            }
        ),
    ).run()

    assert second.status is DiscoveryStatus.APPLIED
    assert second.revision == 3
    assert [
        item["revision"]
        for item in store.get_inventory_history(inventory_engine)
    ] == [3, 2, 1]

    latest = _revision_components(inventory_engine, 3)
    assert latest["nginx"]["package_version"] == "1.27.4-1ubuntu1"
    assert latest["nginx"]["upstream_version"] == "1.27.4"
    assert latest["nginx"]["installation_source"] == "dpkg"
    assert latest["nginx"]["source_type"] == "discovery"
    assert latest["operating_system"]["distribution_codename"] == "resolute"
    assert latest["operating_system"]["source_reference"] == "discovery:v1:os_release"

    # Immutable history: the earlier revision keeps the old version.
    older = _revision_components(inventory_engine, 2)
    assert older["nginx"]["package_version"] == "1.24.0-2ubuntu7"


def test_rerun_does_not_duplicate_revisions(inventory_engine):
    _service(inventory_engine).run()
    _service(inventory_engine).run()

    outcome = _service(inventory_engine).run()

    assert outcome.status is DiscoveryStatus.NO_CHANGE
    assert [
        item["revision"] for item in store.get_inventory_history(inventory_engine)
    ] == [2, 1]


def test_installed_then_identical_rerun_applies_then_no_change(inventory_engine):
    # Stage 6.6.3: the scoped single-record probe yields APPLIED on the
    # first run and NO_CHANGE on an identical rerun (idempotency).
    first = _service(inventory_engine).run()
    assert first.status is DiscoveryStatus.APPLIED

    second = _service(inventory_engine).run()

    assert second.status is DiscoveryStatus.NO_CHANGE
    assert second.snapshot_created is False
    assert [
        item["revision"] for item in store.get_inventory_history(inventory_engine)
    ] == [2, 1]


def test_unknown_upgrades_to_present_when_probe_recovers(inventory_engine):
    partial = _service(
        inventory_engine,
        runner=_runner(**{DiscoveryCommand.INSTALLED_PACKAGES: _failed(DiscoveryCommand.INSTALLED_PACKAGES)}),
    ).run()
    assert partial.status is DiscoveryStatus.PARTIAL
    assert (
        _component(store.get_current_inventory(inventory_engine), "nginx")[
            "presence_state"
        ]
        == "unknown"
    )

    complete = _service(inventory_engine).run()

    assert complete.status is DiscoveryStatus.APPLIED
    assert complete.revision == 3
    assert (
        _component(store.get_current_inventory(inventory_engine), "nginx")[
            "presence_state"
        ]
        == "present"
    )
    assert _revision_components(inventory_engine, 2)["nginx"]["presence_state"] == "unknown"


@pytest.mark.parametrize(
    "stdout",
    ["", "nginx\tinstall ok "],
)
def test_failed_nginx_probe_records_unknown_never_absent(inventory_engine, stdout):
    # Stage 6.6.3: dpkg's package-not-found exit (non-zero, empty stdout)
    # and a failed probe with partial output both persist nginx "unknown"
    # with the discovery provenance — never "absent".
    failure = CommandResult(
        command=DiscoveryCommand.INSTALLED_PACKAGES,
        outcome=CommandOutcome.FAILED,
        exit_code=1,
        stdout=stdout,
        stderr="",
        stdout_truncated=False,
        stderr_truncated=False,
    )

    outcome = _service(
        inventory_engine,
        runner=_runner(**{DiscoveryCommand.INSTALLED_PACKAGES: failure}),
    ).run()

    assert outcome.status is DiscoveryStatus.PARTIAL
    assert outcome.failures == (
        ProbeFailure(DiscoveryCommand.INSTALLED_PACKAGES, ProbeFailureCode.COMMAND_FAILED),
    )
    nginx_row = _component(store.get_current_inventory(inventory_engine), "nginx")
    assert nginx_row["presence_state"] == "unknown"
    assert nginx_row["presence_state"] != "absent"
    assert nginx_row["source_type"] == "discovery"
    assert nginx_row["source_reference"] == "discovery:v1:installed_packages"


def test_absent_then_installed_transition(inventory_engine):
    # Stage 6.6.3 note: a SUCCESS listing without an nginx record is
    # unreachable from the scoped probe (a no-match arrives as FAILED),
    # but it remains a valid parser/service contract and stays tested.
    listing_without_nginx = "adduser\tinstall ok installed\t3.118ubuntu5\n"
    _service(
        inventory_engine,
        runner=_runner(
            **{
                DiscoveryCommand.INSTALLED_PACKAGES: _success(
                    DiscoveryCommand.INSTALLED_PACKAGES, listing_without_nginx
                )
            }
        ),
    ).run()
    assert (
        _component(store.get_current_inventory(inventory_engine), "nginx")[
            "presence_state"
        ]
        == "absent"
    )

    _service(inventory_engine).run()

    assert (
        _component(store.get_current_inventory(inventory_engine), "nginx")[
            "presence_state"
        ]
        == "present"
    )
    assert (
        _revision_components(inventory_engine, 2)["nginx"]["presence_state"]
        == "absent"
    )


def test_draft_blocks_discovery_without_partial_data(inventory_engine):
    store.set_os(
        inventory_engine,
        presence="present",
        distribution_name="Ubuntu",
        distribution_version="24.04",
    )
    with inventory_engine.begin() as connection:
        asset_id = connection.execute(
            text("SELECT id FROM inventory_asset WHERE asset_key = 'default'")
        ).scalar_one()
        connection.execute(
            text(
                "INSERT INTO inventory_snapshot (asset_id, revision, created_at) "
                "VALUES (:asset_id, 2, 'draft')"
            ),
            {"asset_id": asset_id},
        )

    outcome = _service(inventory_engine).run()

    assert outcome.status is DiscoveryStatus.FAILED
    assert outcome.snapshot_created is False
    assert [
        item["revision"] for item in store.get_inventory_history(inventory_engine)
    ] == [1]
    with inventory_engine.connect() as connection:
        sealed_count = connection.execute(
            text(
                "SELECT count(*) FROM inventory_snapshot_seal WHERE snapshot_id = "
                "(SELECT id FROM inventory_snapshot WHERE revision = 2)"
            )
        ).scalar_one()
    assert sealed_count == 0


def test_second_write_failure_leaves_committed_revision_consistent(
    inventory_engine, monkeypatch
):
    store.set_os(
        inventory_engine,
        presence="present",
        distribution_name="Ubuntu",
        distribution_version="24.04",
    )

    from security_agent.inventory.store import InventoryValidationError

    def _fail_nginx(*args, **kwargs):
        raise InventoryValidationError("simulated nginx write failure")

    monkeypatch.setattr(store, "set_nginx", _fail_nginx)

    outcome = _service(inventory_engine, allow_manual_overwrite=True).run()

    assert outcome.status is DiscoveryStatus.FAILED
    assert outcome.snapshot_created is True
    assert outcome.revision == 2
    dispositions = {item.component_type: item for item in outcome.components}
    assert dispositions["operating_system"].disposition is ComponentDisposition.UPDATED
    assert dispositions["nginx"].disposition is ComponentDisposition.WRITE_FAILED

    # The committed revision is consistent: OS updated; the nginx write was
    # aborted, so no nginx component exists yet (the draft had none either).
    current = store.get_current_inventory(inventory_engine)
    assert current["revision"] == 2
    assert (
        _component(current, "operating_system")["distribution_name"] == "ubuntu"
    )
    assert current["is_complete"] is False
    assert [
        row["component_type"] for row in current["components"]
    ] == ["operating_system"]


def test_manual_protection_lifecycle(inventory_engine):
    store.set_os(
        inventory_engine,
        presence="present",
        distribution_name="Ubuntu",
        distribution_version="24.04",
    )
    store.set_nginx(
        inventory_engine,
        presence="present",
        package_name="nginx",
        package_version="1.18.6-1ubuntu1.8",
        installation_source="apt",
    )

    preserved = _service(inventory_engine).run()
    assert preserved.status is DiscoveryStatus.NO_CHANGE
    assert [
        item["revision"] for item in store.get_inventory_history(inventory_engine)
    ] == [2, 1]

    overwritten = _service(inventory_engine, allow_manual_overwrite=True).run()
    assert overwritten.status is DiscoveryStatus.APPLIED
    assert overwritten.revision == 4
    assert [
        item["revision"]
        for item in store.get_inventory_history(inventory_engine)
    ] == [4, 3, 2, 1]

    # History keeps the manual revisions untouched.
    manual_components = _revision_components(inventory_engine, 2)
    assert manual_components["operating_system"]["distribution_name"] == "Ubuntu"
    assert manual_components["operating_system"]["source_type"] == "manual_cli"
    latest = _revision_components(inventory_engine, 4)
    assert latest["operating_system"]["distribution_name"] == "ubuntu"
    assert latest["operating_system"]["source_type"] == "discovery"
    assert latest["nginx"]["installation_source"] == "dpkg"