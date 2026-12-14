"""Safe command execution and discovery parsers for automated inventory."""

from security_agent.inventory.discovery.nginx_package import (
    NGINX_PACKAGE_NAME,
    NginxPackageFacts,
    NginxPackageState,
    parse_nginx_package_output,
)
from security_agent.inventory.discovery.os_release import (
    OS_RELEASE_REQUIRED_KEYS,
    OsReleaseFacts,
    OsReleaseIdentity,
    OsReleaseParseStatus,
    parse_os_release,
)
from security_agent.inventory.discovery.runner import (
    ALLOWED_EXECUTABLES,
    COMMAND_TIMEOUT_SECONDS,
    DISCOVERY_COMMANDS,
    MAX_CAPTURED_OUTPUT_BYTES,
    CommandOutcome,
    CommandResult,
    CommandRunner,
    DiscoveryCommand,
    SubprocessCommandRunner,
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

__all__ = [
    "ALLOWED_EXECUTABLES",
    "COMMAND_TIMEOUT_SECONDS",
    "DISCOVERY_COMMANDS",
    "DISCOVERY_SOURCE_TYPE",
    "MAX_CAPTURED_OUTPUT_BYTES",
    "NGINX_PACKAGE_NAME",
    "OS_RELEASE_REQUIRED_KEYS",
    "CommandOutcome",
    "CommandResult",
    "CommandRunner",
    "ComponentDisposition",
    "ComponentUpdate",
    "DiscoveryCommand",
    "DiscoveryOutcome",
    "DiscoveryService",
    "DiscoveryStatus",
    "NginxPackageFacts",
    "NginxPackageState",
    "OsReleaseFacts",
    "OsReleaseIdentity",
    "OsReleaseParseStatus",
    "ProbeFailure",
    "ProbeFailureCode",
    "SubprocessCommandRunner",
    "parse_nginx_package_output",
    "parse_os_release",
]