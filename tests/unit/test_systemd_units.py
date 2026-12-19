import shlex
from pathlib import Path


REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
SYSTEMD_DIR = REPOSITORY_ROOT / "systemd"
SERVICE_PATH = SYSTEMD_DIR / "security-agent-notify.service"
TIMER_PATH = SYSTEMD_DIR / "security-agent-notify.timer"
LOCK_PATH = "/run/lock/security-agent-notify.lock"
PRODUCTION_COMPOSE_PATH = "/opt/security-agent/compose.production.yaml"


def _parse_unit(path: Path) -> dict[str, dict[str, list[str]]]:
    sections: dict[str, dict[str, list[str]]] = {}
    current: dict[str, list[str]] | None = None
    for raw_line in path.read_text().splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = sections.setdefault(line[1:-1], {})
            continue
        assert current is not None, "assignment before any section"
        key, separator, value = line.partition("=")
        assert separator, "expected Key=Value"
        current.setdefault(key, []).append(value)
    return sections


def _single(section: dict[str, list[str]], key: str) -> str:
    values = section[key]
    assert len(values) == 1
    return values[0]


def test_notification_delivery_units_exist():
    assert SERVICE_PATH.is_file()
    assert TIMER_PATH.is_file()


def test_timer_schedules_the_notify_service_every_five_minutes():
    timer = _parse_unit(TIMER_PATH)

    assert _single(timer["Timer"], "OnCalendar") == "*:0/5"
    assert _single(timer["Timer"], "AccuracySec") == "30s"
    assert _single(timer["Timer"], "Unit") == "security-agent-notify.service"
    assert _single(timer["Install"], "WantedBy") == "timers.target"


def test_service_is_a_privilege_limited_one_shot_compose_invocation():
    service = _parse_unit(SERVICE_PATH)

    assert _single(service["Unit"], "After") == "network-online.target"
    assert _single(service["Service"], "Type") == "oneshot"
    assert _single(service["Service"], "User") == "security-agent"
    assert _single(service["Service"], "Group") == "security-agent"
    assert _single(service["Service"], "SupplementaryGroups") == "docker"
    assert _single(service["Service"], "WorkingDirectory") == "/opt/security-agent"
    assert _single(service["Service"], "TimeoutStartSec") == "300"

    runtime_directory = _single(service["Service"], "RuntimeDirectory")
    assert _single(service["Service"], "Environment") == "HOME=/run/{}".format(
        runtime_directory
    )


def test_service_runs_locked_one_shot_notify_delivery_through_production_compose():
    service = _parse_unit(SERVICE_PATH)
    argv = shlex.split(_single(service["Service"], "ExecStart"))

    assert argv[:3] == ["/usr/bin/flock", "--nonblock", "--conflict-exit-code"]
    assert argv[3] == "0"
    assert argv[4] == LOCK_PATH
    assert argv[5:] == [
        "/usr/bin/env",
        "docker",
        "compose",
        "-f",
        PRODUCTION_COMPOSE_PATH,
        "run",
        "--rm",
        "-T",
        "--no-deps",
        "security-agent",
        "notify",
        "run",
    ]


def test_service_targets_the_production_compose_service():
    compose_text = (REPOSITORY_ROOT / "compose.production.yaml").read_text()
    assert "\n  security-agent:\n" in compose_text
    assert PRODUCTION_COMPOSE_PATH.endswith("/compose.production.yaml")
