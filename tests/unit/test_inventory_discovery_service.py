import pytest
from sqlalchemy import text

from security_agent.inventory import store
from security_agent.inventory.discovery import service as service_module
from security_agent.inventory.discovery.runner import (
    CommandOutcome,
    CommandResult,
    DiscoveryCommand,
)
from security_agent.inventory.discovery.service import (
    DISCOVERY_SOURCE_TYPE,
    ComponentDisposition,
    ComponentUpdate,
    DiscoveryOutcome,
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


def _runner(**overrides):
    results = {
        DiscoveryCommand.OS_RELEASE: _success(DiscoveryCommand.OS_RELEASE, OS_CONTENT),
        DiscoveryCommand.INSTALLED_PACKAGES: _success(
            DiscoveryCommand.INSTALLED_PACKAGES, NGINX_LISTING
        ),
    }
    results.update(overrides)
    return FakeCommandRunner(results)


def _service(inventory_engine, runner=None, allow_manual_overwrite=False):
    return DiscoveryService(
        runner if runner is not None else _runner(),
        inventory_engine,
        allow_manual_overwrite=allow_manual_overwrite,
    )


def _component(inventory, component_type):
    return next(
        row for row in inventory["components"] if row["component_type"] == component_type
    )


def _existing_manual(inventory_engine):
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
        package_id="nginx:amd64",
        package_version="1.18.6-1ubuntu1.8",
        installation_source="apt",
    )


def _insert_draft(inventory_engine, revision):
    with inventory_engine.begin() as connection:
        asset_id = connection.execute(
            text("SELECT id FROM inventory_asset WHERE asset_key = 'default'")
        ).scalar_one()
        connection.execute(
            text(
                "INSERT INTO inventory_snapshot (asset_id, revision, created_at) "
                "VALUES (:asset_id, :revision, 'draft')"
            ),
            {"asset_id": asset_id, "revision": revision},
        )


def _parser_spy(monkeypatch):
    """Wrap the service's nginx parser entry point with a call recorder.

    Stage 6.6.3 regression support: FAILED probe results must be rejected
    before parsing, so a spy on ``parse_nginx_package_output`` proves the
    parser is never invoked for failed commands.
    """
    calls = []
    original = service_module.parse_nginx_package_output

    def _spy(content):
        calls.append(content)
        return original(content)

    monkeypatch.setattr(service_module, "parse_nginx_package_output", _spy)
    return calls


# ----------------------------------------------------------------------
# Initial discovery
# ----------------------------------------------------------------------


def test_initial_discovery_applies_both_components_with_discovery_provenance(
    inventory_engine,
):
    outcome = _service(inventory_engine).run()

    assert outcome.status is DiscoveryStatus.APPLIED
    assert outcome.snapshot_created is True
    # The Store writes one component per transaction: the initial run
    # creates two consecutive sealed revisions (documented limitation).
    assert outcome.revision == 2
    assert outcome.failures == ()

    inventory = store.get_current_inventory(inventory_engine)
    assert inventory["is_complete"] is True
    os_row = _component(inventory, "operating_system")
    assert os_row["presence_state"] == "present"
    assert os_row["distribution_name"] == "ubuntu"
    assert os_row["distribution_version"] == "26.04"
    assert os_row["distribution_codename"] == "resolute"
    assert os_row["source_type"] == DISCOVERY_SOURCE_TYPE
    assert os_row["source_reference"] == "discovery:v1:os_release"
    nginx_row = _component(inventory, "nginx")
    assert nginx_row["presence_state"] == "present"
    assert nginx_row["package_name"] == "nginx"
    assert nginx_row["package_version"] == "1.24.0-2ubuntu7"
    assert nginx_row["installation_source"] == "dpkg"
    assert nginx_row["upstream_version"] == "1.24.0"
    assert nginx_row["source_type"] == DISCOVERY_SOURCE_TYPE
    assert nginx_row["source_reference"] == "discovery:v1:installed_packages"


def test_only_required_probes_are_run(inventory_engine):
    runner = _runner()

    _service(inventory_engine, runner=runner).run()

    assert runner.calls == [
        DiscoveryCommand.OS_RELEASE,
        DiscoveryCommand.INSTALLED_PACKAGES,
    ]


def test_explicit_not_installed_is_recorded_as_absent(inventory_engine):
    listing = "adduser\tinstall ok installed\t3.118ubuntu5\n"
    runner = _runner(
        **{
            DiscoveryCommand.INSTALLED_PACKAGES: _success(
                DiscoveryCommand.INSTALLED_PACKAGES, listing
            )
        }
    )

    outcome = _service(inventory_engine, runner=runner).run()

    assert outcome.status is DiscoveryStatus.APPLIED
    nginx_row = _component(store.get_current_inventory(inventory_engine), "nginx")
    assert nginx_row["presence_state"] == "absent"


def test_explicit_removal_record_is_absent_evidence(inventory_engine):
    # Stage 6.6.3 (Option A): evidence-based absence survives the scoped
    # query — an explicit deinstall/purge/remove record with a
    # non-installed state is positive evidence. Only "never present in the
    # dpkg database" (a failed probe) degrades to unknown.
    listing = "nginx\tdeinstall ok config-files\t\n"
    runner = _runner(
        **{
            DiscoveryCommand.INSTALLED_PACKAGES: _success(
                DiscoveryCommand.INSTALLED_PACKAGES, listing
            )
        }
    )

    outcome = _service(inventory_engine, runner=runner).run()

    assert outcome.status is DiscoveryStatus.APPLIED
    nginx_row = _component(store.get_current_inventory(inventory_engine), "nginx")
    assert nginx_row["presence_state"] == "absent"


# ----------------------------------------------------------------------
# Probe failures
# ----------------------------------------------------------------------


def test_one_failed_probe_records_unknown_component_as_partial(inventory_engine):
    failure = CommandResult(
        command=DiscoveryCommand.INSTALLED_PACKAGES,
        outcome=CommandOutcome.TIMED_OUT,
        exit_code=None,
        stdout="",
        stderr="",
        stdout_truncated=False,
        stderr_truncated=False,
    )
    runner = _runner(**{DiscoveryCommand.INSTALLED_PACKAGES: failure})

    outcome = _service(inventory_engine, runner=runner).run()

    assert outcome.status is DiscoveryStatus.PARTIAL
    assert outcome.snapshot_created is True
    # OS facts (revision 1) plus the recorded unknown nginx (revision 2).
    assert outcome.revision == 2
    assert outcome.failures == (
        ProbeFailure(DiscoveryCommand.INSTALLED_PACKAGES, ProbeFailureCode.TIMED_OUT),
    )
    nginx_row = _component(store.get_current_inventory(inventory_engine), "nginx")
    assert nginx_row["presence_state"] == "unknown"
    assert nginx_row["source_type"] == DISCOVERY_SOURCE_TYPE


def test_both_probes_unavailable_record_unknown_states_without_inferring_absence(
    inventory_engine,
):
    os_failure = CommandResult(
        command=DiscoveryCommand.OS_RELEASE,
        outcome=CommandOutcome.FAILED,
        exit_code=1,
        stdout="",
        stderr="",
        stdout_truncated=False,
        stderr_truncated=False,
    )
    nginx_failure = CommandResult(
        command=DiscoveryCommand.INSTALLED_PACKAGES,
        outcome=CommandOutcome.EXECUTABLE_MISSING,
        exit_code=None,
        stdout="",
        stderr="",
        stdout_truncated=False,
        stderr_truncated=False,
    )
    runner = _runner(
        **{
            DiscoveryCommand.OS_RELEASE: os_failure,
            DiscoveryCommand.INSTALLED_PACKAGES: nginx_failure,
        }
    )

    outcome = _service(inventory_engine, runner=runner).run()

    assert outcome.status is DiscoveryStatus.PARTIAL
    assert outcome.failures == (
        ProbeFailure(DiscoveryCommand.OS_RELEASE, ProbeFailureCode.COMMAND_FAILED),
        ProbeFailure(
            DiscoveryCommand.INSTALLED_PACKAGES, ProbeFailureCode.EXECUTABLE_MISSING
        ),
    )
    inventory = store.get_current_inventory(inventory_engine)
    assert inventory["is_complete"] is True
    assert _component(inventory, "operating_system")["presence_state"] == "unknown"
    assert _component(inventory, "nginx")["presence_state"] == "unknown"


@pytest.mark.parametrize(
    "outcome, truncated, code",
    [
        (CommandOutcome.FAILED, False, ProbeFailureCode.COMMAND_FAILED),
        (CommandOutcome.TIMED_OUT, False, ProbeFailureCode.TIMED_OUT),
        (
            CommandOutcome.EXECUTABLE_MISSING,
            False,
            ProbeFailureCode.EXECUTABLE_MISSING,
        ),
        (CommandOutcome.SUCCESS, True, ProbeFailureCode.OUTPUT_TRUNCATED),
    ],
)
def test_probe_failure_with_existing_inventory_blocks_all_writes(
    inventory_engine, outcome, truncated, code
):
    _existing_manual(inventory_engine)
    if outcome in (CommandOutcome.TIMED_OUT, CommandOutcome.EXECUTABLE_MISSING):
        exit_code = None
    elif outcome is CommandOutcome.SUCCESS:
        exit_code = 0
    else:
        exit_code = 1
    bad = CommandResult(
        command=DiscoveryCommand.OS_RELEASE,
        outcome=outcome,
        exit_code=exit_code,
        stdout=OS_CONTENT,
        stderr="",
        stdout_truncated=truncated,
        stderr_truncated=False,
    )
    runner = _runner(**{DiscoveryCommand.OS_RELEASE: bad})

    result = _service(inventory_engine, runner=runner).run()

    assert result.status is DiscoveryStatus.FAILED
    assert result.snapshot_created is False
    assert result.revision is None
    assert result.failures == (ProbeFailure(DiscoveryCommand.OS_RELEASE, code),)
    assert result.components == (
        ComponentUpdate(
            "operating_system", ComponentDisposition.BLOCKED, "probe_failed"
        ),
        ComponentUpdate("nginx", ComponentDisposition.BLOCKED, "probe_failed"),
    )
    inventory = store.get_current_inventory(inventory_engine)
    assert inventory["revision"] == 2
    os_row = _component(inventory, "operating_system")
    assert os_row["distribution_name"] == "Ubuntu"
    assert os_row["source_type"] == "manual_cli"


def test_truncated_stdout_is_rejected_before_parsing(inventory_engine):
    truncated = CommandResult(
        command=DiscoveryCommand.OS_RELEASE,
        outcome=CommandOutcome.SUCCESS,
        exit_code=0,
        stdout=OS_CONTENT,
        stderr="",
        stdout_truncated=True,
        stderr_truncated=False,
    )
    runner = _runner(**{DiscoveryCommand.OS_RELEASE: truncated})

    outcome = _service(inventory_engine, runner=runner).run()

    assert outcome.status is DiscoveryStatus.PARTIAL
    assert outcome.failures == (
        ProbeFailure(DiscoveryCommand.OS_RELEASE, ProbeFailureCode.OUTPUT_TRUNCATED),
    )
    os_row = _component(store.get_current_inventory(inventory_engine), "operating_system")
    assert os_row["presence_state"] == "unknown"


@pytest.mark.parametrize(
    "stdout",
    ["", "nginx\tinstall ok ", "error output\n"],
)
def test_failed_nginx_probe_never_parses_or_infers_absence(
    inventory_engine, monkeypatch, stdout
):
    # Stage 6.6.3: dpkg's package-not-found exit (non-zero, empty stdout)
    # and every other failed shape with partial or error output are
    # verified before parsing: the parser must never run and nginx must
    # never become "absent".
    parser_calls = _parser_spy(monkeypatch)
    failure = CommandResult(
        command=DiscoveryCommand.INSTALLED_PACKAGES,
        outcome=CommandOutcome.FAILED,
        exit_code=1,
        stdout=stdout,
        stderr="",
        stdout_truncated=False,
        stderr_truncated=False,
    )
    runner = _runner(**{DiscoveryCommand.INSTALLED_PACKAGES: failure})

    outcome = _service(inventory_engine, runner=runner).run()

    assert outcome.status is DiscoveryStatus.PARTIAL
    assert outcome.failures == (
        ProbeFailure(
            DiscoveryCommand.INSTALLED_PACKAGES, ProbeFailureCode.COMMAND_FAILED
        ),
    )
    assert parser_calls == []
    nginx_row = _component(store.get_current_inventory(inventory_engine), "nginx")
    assert nginx_row["presence_state"] == "unknown"
    assert nginx_row["presence_state"] != "absent"


@pytest.mark.parametrize("stdout", ["", "nginx\tinstall ok "])
def test_failed_nginx_probe_with_existing_inventory_blocks_before_parsing(
    inventory_engine, monkeypatch, stdout
):
    # Same verification-before-parsing guarantee on the failure path with
    # an existing complete Inventory: both components block, the parser
    # never runs, and nothing is written.
    parser_calls = _parser_spy(monkeypatch)
    _existing_manual(inventory_engine)
    failure = CommandResult(
        command=DiscoveryCommand.INSTALLED_PACKAGES,
        outcome=CommandOutcome.FAILED,
        exit_code=1,
        stdout=stdout,
        stderr="",
        stdout_truncated=False,
        stderr_truncated=False,
    )
    runner = _runner(**{DiscoveryCommand.INSTALLED_PACKAGES: failure})

    outcome = _service(inventory_engine, runner=runner).run()

    assert outcome.status is DiscoveryStatus.FAILED
    assert outcome.snapshot_created is False
    assert parser_calls == []
    assert outcome.components == (
        ComponentUpdate(
            "operating_system", ComponentDisposition.BLOCKED, "probe_failed"
        ),
        ComponentUpdate("nginx", ComponentDisposition.BLOCKED, "probe_failed"),
    )
    inventory = store.get_current_inventory(inventory_engine)
    assert inventory["revision"] == 2
    assert _component(inventory, "nginx")["presence_state"] == "present"


def test_unknown_want_not_installed_record_is_never_absent_evidence(
    inventory_engine,
):
    # Stage 6.6.3 invariant: the dpkg "unknown ok not-installed" shape
    # (what the verified VPS reports for nginx variant packages) is never
    # absence evidence — it stays UNKNOWN and blocks the facts path.
    listing = "nginx\tunknown ok not-installed\t\n"
    runner = _runner(
        **{
            DiscoveryCommand.INSTALLED_PACKAGES: _success(
                DiscoveryCommand.INSTALLED_PACKAGES, listing
            )
        }
    )

    outcome = _service(inventory_engine, runner=runner).run()

    assert outcome.status is DiscoveryStatus.PARTIAL
    assert outcome.failures == (
        ProbeFailure(
            DiscoveryCommand.INSTALLED_PACKAGES, ProbeFailureCode.FACTS_UNAVAILABLE
        ),
    )
    nginx_row = _component(store.get_current_inventory(inventory_engine), "nginx")
    assert nginx_row["presence_state"] == "unknown"
    assert nginx_row["presence_state"] != "absent"


def test_unknown_nginx_evidence_is_recorded_as_unknown_never_absent(inventory_engine):
    listing = "nginx\tinstall ok unpacked\t1.24.0-2ubuntu7\n"
    runner = _runner(
        **{
            DiscoveryCommand.INSTALLED_PACKAGES: _success(
                DiscoveryCommand.INSTALLED_PACKAGES, listing
            )
        }
    )

    outcome = _service(inventory_engine, runner=runner).run()

    assert outcome.status is DiscoveryStatus.PARTIAL
    assert outcome.failures == (
        ProbeFailure(
            DiscoveryCommand.INSTALLED_PACKAGES, ProbeFailureCode.FACTS_UNAVAILABLE
        ),
    )
    nginx_row = _component(store.get_current_inventory(inventory_engine), "nginx")
    assert nginx_row["presence_state"] == "unknown"
    assert nginx_row["presence_state"] != "absent"


def test_unknown_nginx_evidence_with_existing_inventory_blocks_writes(
    inventory_engine,
):
    _existing_manual(inventory_engine)
    listing = "nginx\tinstall ok unpacked\t1.24.0-2ubuntu7\n"
    runner = _runner(
        **{
            DiscoveryCommand.INSTALLED_PACKAGES: _success(
                DiscoveryCommand.INSTALLED_PACKAGES, listing
            )
        }
    )

    outcome = _service(inventory_engine, runner=runner).run()

    assert outcome.status is DiscoveryStatus.FAILED
    inventory = store.get_current_inventory(inventory_engine)
    assert inventory["revision"] == 2
    assert _component(inventory, "nginx")["presence_state"] == "present"


# ----------------------------------------------------------------------
# No-op and manual protection
# ----------------------------------------------------------------------


def test_identical_rerun_is_no_change(inventory_engine):
    _service(inventory_engine).run()

    outcome = _service(inventory_engine).run()

    assert outcome.status is DiscoveryStatus.NO_CHANGE
    assert outcome.snapshot_created is False
    assert outcome.revision is None
    assert [
        item["revision"] for item in store.get_inventory_history(inventory_engine)
    ] == [2, 1]


def test_manual_values_are_preserved_by_default(inventory_engine):
    _existing_manual(inventory_engine)

    outcome = _service(inventory_engine).run()

    assert outcome.status is DiscoveryStatus.NO_CHANGE
    assert outcome.components == (
        ComponentUpdate(
            "operating_system",
            ComponentDisposition.PRESERVED_MANUAL,
            "manual_value_preserved",
        ),
        ComponentUpdate(
            "nginx",
            ComponentDisposition.PRESERVED_MANUAL,
            "manual_value_preserved",
        ),
    )
    inventory = store.get_current_inventory(inventory_engine)
    assert inventory["revision"] == 2
    os_row = _component(inventory, "operating_system")
    assert os_row["distribution_name"] == "Ubuntu"
    assert os_row["source_type"] == "manual_cli"


def test_manual_overwrite_requires_explicit_option(inventory_engine):
    _existing_manual(inventory_engine)

    outcome = _service(inventory_engine, allow_manual_overwrite=True).run()

    assert outcome.status is DiscoveryStatus.APPLIED
    assert outcome.revision == 4
    inventory = store.get_current_inventory(inventory_engine)
    os_row = _component(inventory, "operating_system")
    assert os_row["distribution_name"] == "ubuntu"
    assert os_row["distribution_codename"] == "resolute"
    assert os_row["source_type"] == DISCOVERY_SOURCE_TYPE
    nginx_row = _component(inventory, "nginx")
    assert nginx_row["package_version"] == "1.24.0-2ubuntu7"
    assert nginx_row["installation_source"] == "dpkg"
    assert nginx_row["source_type"] == DISCOVERY_SOURCE_TYPE
    # Replaced manual nginx records intentionally lose their package_id.
    assert nginx_row["package_id"] is None


def test_equal_manual_and_discovered_values_preserve_manual_provenance(
    inventory_engine,
):
    store.set_os(
        inventory_engine,
        presence="present",
        distribution_name="ubuntu",
        distribution_version="26.04",
        distribution_codename="resolute",
    )
    store.set_nginx(
        inventory_engine,
        presence="present",
        package_name="nginx",
        package_version="1.24.0-2ubuntu7",
        installation_source="dpkg",
        upstream_version="1.24.0",
    )

    outcome = _service(inventory_engine).run()

    assert outcome.status is DiscoveryStatus.NO_CHANGE
    assert outcome.components == (
        ComponentUpdate("operating_system", ComponentDisposition.UNCHANGED, None),
        ComponentUpdate("nginx", ComponentDisposition.UNCHANGED, None),
    )
    inventory = store.get_current_inventory(inventory_engine)
    assert inventory["revision"] == 2
    assert _component(inventory, "operating_system")["source_type"] == "manual_cli"
    assert _component(inventory, "nginx")["source_type"] == "manual_cli"


def test_write_copies_forward_other_component_with_provenance_intact(
    inventory_engine,
):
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
        package_version="1.24.0-2ubuntu7",
        installation_source="dpkg",
        upstream_version="1.24.0",
    )

    outcome = _service(inventory_engine, allow_manual_overwrite=True).run()

    assert outcome.status is DiscoveryStatus.APPLIED
    assert outcome.revision == 3
    inventory = store.get_current_inventory(inventory_engine)
    assert _component(inventory, "operating_system")["source_type"] == DISCOVERY_SOURCE_TYPE
    nginx_row = _component(inventory, "nginx")
    assert nginx_row["source_type"] == "manual_cli"
    assert nginx_row["package_version"] == "1.24.0-2ubuntu7"


def test_incomplete_inventory_completed_by_discovery(inventory_engine):
    store.set_os(
        inventory_engine,
        presence="present",
        distribution_name="Ubuntu",
        distribution_version="24.04",
    )

    outcome = _service(inventory_engine).run()

    assert outcome.status is DiscoveryStatus.APPLIED
    assert outcome.revision == 2
    assert {item.component_type: item.disposition for item in outcome.components} == {
        "operating_system": ComponentDisposition.PRESERVED_MANUAL,
        "nginx": ComponentDisposition.UPDATED,
    }
    inventory = store.get_current_inventory(inventory_engine)
    assert inventory["is_complete"] is True


# ----------------------------------------------------------------------
# Codename and value validation
# ----------------------------------------------------------------------


@pytest.mark.parametrize("codename", ["res olute", "res\x01ute", "x" * 129])
def test_invalid_codename_fails_closed(inventory_engine, codename):
    content = 'ID=ubuntu\nVERSION_ID=26.04\nVERSION_CODENAME="{}"\n'.format(codename)
    runner = _runner(
        **{DiscoveryCommand.OS_RELEASE: _success(DiscoveryCommand.OS_RELEASE, content)}
    )

    outcome = _service(inventory_engine, runner=runner).run()

    assert outcome.status is DiscoveryStatus.PARTIAL
    assert outcome.failures == (
        ProbeFailure(DiscoveryCommand.OS_RELEASE, ProbeFailureCode.FACTS_UNAVAILABLE),
    )
    os_row = _component(store.get_current_inventory(inventory_engine), "operating_system")
    assert os_row["presence_state"] == "unknown"


def test_over_width_package_version_fails_closed(inventory_engine):
    listing = "nginx\tinstall ok installed\t{}\n".format("x" * 257)
    runner = _runner(
        **{
            DiscoveryCommand.INSTALLED_PACKAGES: _success(
                DiscoveryCommand.INSTALLED_PACKAGES, listing
            )
        }
    )

    outcome = _service(inventory_engine, runner=runner).run()

    assert outcome.status is DiscoveryStatus.PARTIAL
    assert outcome.failures == (
        ProbeFailure(
            DiscoveryCommand.INSTALLED_PACKAGES, ProbeFailureCode.FACTS_UNAVAILABLE
        ),
    )
    nginx_row = _component(store.get_current_inventory(inventory_engine), "nginx")
    assert nginx_row["presence_state"] == "unknown"


# ----------------------------------------------------------------------
# Draft protection and partial writes
# ----------------------------------------------------------------------


def test_pre_existing_draft_fails_without_new_data(inventory_engine):
    store.set_os(
        inventory_engine,
        presence="present",
        distribution_name="Ubuntu",
        distribution_version="24.04",
    )
    _insert_draft(inventory_engine, 2)

    outcome = _service(inventory_engine).run()

    assert outcome.status is DiscoveryStatus.FAILED
    assert outcome.snapshot_created is False
    assert outcome.revision is None
    nginx_update = next(
        item for item in outcome.components if item.component_type == "nginx"
    )
    assert nginx_update.disposition is ComponentDisposition.WRITE_FAILED
    assert nginx_update.reason == "inventory_draft_exists"
    assert [item["revision"] for item in store.get_inventory_history(inventory_engine)] == [
        1
    ]


def test_second_write_failure_reports_failed_with_actual_revision(
    inventory_engine, monkeypatch
):
    store.set_os(
        inventory_engine,
        presence="present",
        distribution_name="Ubuntu",
        distribution_version="24.04",
    )

    def _fail_nginx(*args, **kwargs):
        from security_agent.inventory.store import InventoryValidationError

        raise InventoryValidationError("simulated nginx write failure")

    monkeypatch.setattr(store, "set_nginx", _fail_nginx)

    outcome = _service(inventory_engine, allow_manual_overwrite=True).run()

    assert outcome.status is DiscoveryStatus.FAILED
    assert outcome.snapshot_created is True
    assert outcome.revision == 2
    dispositions = {item.component_type: item for item in outcome.components}
    assert dispositions["operating_system"].disposition is ComponentDisposition.UPDATED
    assert dispositions["nginx"].disposition is ComponentDisposition.WRITE_FAILED
    assert dispositions["nginx"].reason == "inventory_validation_error"
    inventory = store.get_current_inventory(inventory_engine)
    assert inventory["revision"] == 2
    assert _component(inventory, "operating_system")["distribution_name"] == "ubuntu"


# ----------------------------------------------------------------------
# Outcome DTO validation
# ----------------------------------------------------------------------


def test_outcome_write_failure_requires_failed_status():
    with pytest.raises(ValueError, match="write failure"):
        DiscoveryOutcome(
            status=DiscoveryStatus.APPLIED,
            snapshot_created=True,
            revision=1,
            failures=(),
            components=(
                ComponentUpdate(
                    "operating_system", ComponentDisposition.WRITE_FAILED, "x"
                ),
                ComponentUpdate("nginx", ComponentDisposition.UPDATED, None),
            ),
        )


def test_outcome_requires_one_disposition_per_component():
    with pytest.raises(ValueError, match="exactly one disposition"):
        DiscoveryOutcome(
            status=DiscoveryStatus.NO_CHANGE,
            snapshot_created=False,
            revision=None,
            failures=(),
            components=(
                ComponentUpdate("operating_system", ComponentDisposition.UNCHANGED, None),
            ),
        )


def test_component_update_requires_reason_for_negative_dispositions():
    with pytest.raises(ValueError, match="explicit reason"):
        ComponentUpdate("nginx", ComponentDisposition.BLOCKED, None)

    with pytest.raises(TypeError, match="non-empty string"):
        ComponentUpdate(
            "nginx", ComponentDisposition.WRITE_FAILED, "   "
        )


def test_service_rejects_non_bool_overwrite_flag(inventory_engine):
    with pytest.raises(TypeError, match="allow_manual_overwrite"):
        DiscoveryService(_runner(), inventory_engine, allow_manual_overwrite="yes")