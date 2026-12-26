# Deployment, Backup and Restore

Canonical deployment and recovery runbook for the owner's single VPS. Architecture summary: [ARCHITECTURE.md](ARCHITECTURE.md). Status and open decisions: [PROJECT_STATUS.md](PROJECT_STATUS.md). Security boundaries: [SECURITY_MODEL.md](SECURITY_MODEL.md).

## 1. Scope and status

This document describes the approved deployment architecture and retains historical local validation records for deployment-readiness procedures. It is a runbook, not evidence that anything was deployed to production.

- Historical local validation records from 2026-12-15/16 on macOS with Docker 29.10.1 and Docker Compose v5.8.1 are retained in [Local validation record](#19-local-validation-record). They cover earlier repository states and are not validation of current release `1.1.5` or schema `0019_assessment_state_receipts`.
- Release `1.1.5` (operator inspection and notification diagnostics, on top of the `1.1.4` Assessment Policy v3) is prepared in this repository: the application version is `1.1.5`, the repository `compose.production.yaml` pin is `security-agent:1.1.5`, and the image was built locally for `linux/amd64` and verified (Section 19). It has not been deployed: the Compose file on the production VPS is not updated by this repository change. The owner reports production currently runs `1.1.2`; that report is not independently verified (a local production DB copy contains Assessment rows written by `1.1.3` code on 2026-12-22…23), and the production database revision is unverified — do not assume `0019_assessment_state_receipts` has been applied.
- No production VPS was accessed; no SSH, firewall, systemd, Docker installation, migration, backup, restore, secret change or real Telegram/NVD request was performed against production.
- The production image tag convention is decided: `security-agent:<version>` (current release `1.1.5`; the previous `1.1.4` image and the previously verified production image are retained for rollback), never `latest`; the production host paths are fixed in Section 6. Local backup retention of the newest 7 backups is implemented by `backup run`; notification delivery timer units exist in the repository (Section 12) but are not installed on any VPS. Host ownership provisioning method, sync/assessment/backup timers and their schedules, backup scheduling/cadence, offsite storage, RPO/RTO, host inventory discovery mechanism and BeAdmin capability remain open in [PROJECT_STATUS.md](PROJECT_STATUS.md).

## 2. Approved deployment architecture

The approved deployment path for the VPS is Docker Engine + Compose running one-shot application containers. Systemd timers own scheduled execution: the Telegram delivery timer units are defined in `systemd/` (Section 12) and installed only as a separate owner-approved step; timers for sync, assessment and backup remain undecided. No daemon, web panel or broker is part of the architecture.

Runtime shape defined by `Dockerfile`, `compose.yaml` and `docker/entrypoint.sh`:

| Property | Approved value |
|---|---|
| Base image | `python:3.13-slim` |
| Application UID/GID | `10001:10001` (`security-agent`) |
| Container filesystem | Read-only root filesystem, `/tmp` tmpfs 64 MB |
| Resource limits | 768 MB memory, 1.0 CPU, 256 PIDs |
| Restart policy | `restart: "no"`; containers are one-shot |
| Network exposure | No published ports, no privileged mode, no host namespaces, no Docker socket mount |
| Database mount | `./runtime-data:/var/lib/security-agent` (read-write) |
| Database path in container | `/var/lib/security-agent/security-agent.sqlite3` |
| Secret file mount | `./runtime-secrets/security-agent.env:/run/secrets/security-agent.env:ro` |
| SQLite journal mode | `DELETE` only; never enable WAL |
| Migrations | Explicit operator command only; never automatic on container start |

`compose.yaml` declares `image: security-agent:local` for local development and tests; releases do not change it. `compose.production.yaml` is the standalone production Compose file: it pins the current release `image: security-agent:1.1.5` in this repository, uses the absolute host paths in Section 6 and is run from `/opt/security-agent` (the copy on the VPS is updated only as an explicit deployment step). The production image tag is `security-agent:<version>`, where `<version>` is `security_agent.__version__` — the single source of truth in `src/security_agent/__init__.py`; `latest` must never be used. Release sequence: bump `__version__`, rebuild and tag `security-agent:<version>`, update the pin in `compose.production.yaml`, and record the release in [CHANGELOG.md](../CHANGELOG.md). The `1.1.5` image is distinct from the `1.1.4` image and the previously verified production image retained for rollback; `1.1.5` has been built locally but not deployed.

Run application commands as one-shot Compose invocations, for example:

```sh
docker compose run --rm -T security-agent check-config
```

`docker compose run` does not keep a service running; the container exits after the command. No publishing ports or background restart is needed. The deployment Compose file may add a version-pinned image override; all examples below use the service name `security-agent`.

## 3. Responsibilities and tool boundaries

| Tool/component | Responsibility in this design | Not assumed |
|---|---|---|
| Docker Engine on VPS | Runs containers and enforces image/runtime controls | Installation source and host provisioning are open |
| Docker CLI | `docker load`, `docker save`, `docker image inspect`, container execution | Not a deployment scheduler |
| Docker Compose | Declares the one-shot service, mounts, environment and limits; `docker compose run` executes one command | Not a daemon or scheduler; no automatic migrations |
| BeAdmin | Owner's VPS administration surface; may or may not support Compose or TAR image import | Capabilities are unconfirmed; do not assume Compose or TAR import works |
| VPS terminal | Fallback and verification path for `docker load`, image inspection, Compose validation and one-shot runs | No assumption that a GUI can perform these steps |
| Systemd timers | Scheduled one-shot invocations with overlap protection | Notification delivery units exist in `systemd/` (not yet installed on the VPS); sync/assessment/backup timers remain open |
| Application entrypoint | Sets umask, requires `/run/secrets/security-agent.env` to be a readable regular file, parses restricted `KEY=VALUE` lines without shell execution, exports them and execs `security-agent` | Does not migrate the DB, start a daemon or require optional NVD/Telegram variables; application configuration validation remains in the CLI (see Section 8) |

Never connect to or change the real VPS without owner permission.

## 4. Image build

Build on the development machine (or another controlled Docker host) from the repository root. The image architecture must match the VPS CPU architecture. A historical local Mac build produced `linux/arm64`; do not assume that matches the VPS, and do not load or run an architecture-mismatched image. Determine the VPS architecture from the host before building and pass the matching platform explicitly when needed (for example `linux/amd64` or `linux/arm64`).

```sh
# Replace <target-platform> with the platform matching the VPS.
# Replace <versioned-image-ref> with the owner-approved versioned tag; never use latest.
docker build --platform <target-platform> -t <versioned-image-ref> .
```

Tag the image with the application version from `src/security_agent/__init__.py` (`security-agent:1.1.5` for the current release). The package version installed into the image is read from the same value, so `--version` inside the image must match the tag. The historical 2026-12-15 local validation used a `-test` suffix (`security-agent:0.1.0-test`) so the local `security-agent:local` tag stayed untouched; that record is retained in Section 19 and is not validation of release `1.1.5`.

The build context is filtered by `.dockerignore`: `.git/`, `.venv/`, caches, build artifacts, `.env`/real env files, credentials/private keys, SQLite databases and sidecars, local runtime data, backups and temporary files are excluded. `runtime-data/`, `runtime-test/` and `runtime-secrets/` are explicitly excluded. Source files needed by the build (and tests needed by any future test stage) remain in the build context; the runtime Dockerfile only installs the application package and packaged migrations.

After building, confirm image identity, platform and runtime user before distribution:

```sh
docker image inspect <versioned-image-ref> \
  --format 'ID={{.Id}} Os={{.Os}} Arch={{.Architecture}} User={{.Config.User}} Entrypoint={{json .Config.Entrypoint}}'
```

Expected: `User=10001:10001`, entrypoint `/usr/local/bin/entrypoint.sh`, and a platform matching the VPS. For the `1.1.5` release, `security-agent:1.1.5` is the target image and the `1.1.4` image plus the previously verified production image are retained rollback images. Keep the previous known-good images on the VPS and in any local archive/cache needed for rollback; never rely on `latest` and do not delete the previous images during an upgrade. See Section 16 for the Outbox v1/v2 duplicate-notification rollback risk before using an older image after `1.1.4` or `1.1.5` has run.

## 5. Image distribution: save, load and verify

The approved transfer is local built image → `docker save` archive → transfer to VPS → `docker load` → verification. The transfer channel itself is the owner's choice. Treat the archive as a deployment artifact and verify its checksum after transfer; it contains application code but no secrets or runtime database, because those are excluded from the build context.

On the build host:

```sh
docker save -o ./security-agent-<image-id>.tar <versioned-image-ref>
shasum -a 256 ./security-agent-<image-id>.tar
```

On the VPS terminal (using the same archive path and verifying the checksum):

```sh
sha256sum ./security-agent-<image-id>.tar
docker load -i ./security-agent-<image-id>.tar
docker image inspect <versioned-image-ref> \
  --format 'ID={{.Id}} Os={{.Os}} Arch={{.Architecture}} User={{.Config.User}} Entrypoint={{json .Config.Entrypoint}}'
```

Confirm the loaded image ID matches the built image ID (the build-host ID may be shown as `sha256:...` and the loaded inspect output is canonically prefixed), the platform matches the VPS, `User` is `10001:10001` and the entrypoint is `/usr/local/bin/entrypoint.sh`. Then smoke-test the imported image in one-shot read-only invocations. The entrypoint validates the secret file for every normal invocation, including `--version` and `--help`, so mount a disposable placeholder file readable by container UID `10001`; never mount real secrets for this smoke test or leave the temporary file behind:

```sh
smoke_secret_dir="$(mktemp -d)"
printf '# disposable smoke-test file; no secrets\n' > "$smoke_secret_dir/security-agent.env"
chmod 0755 "$smoke_secret_dir"
chmod 0644 "$smoke_secret_dir/security-agent.env"
docker run --rm --read-only --tmpfs /tmp:size=64m \
  --memory 768m --cpus 1.0 --pids-limit 256 \
  -v "$smoke_secret_dir/security-agent.env:/run/secrets/security-agent.env:ro" \
  <versioned-image-ref> --version
docker run --rm --read-only --tmpfs /tmp:size=64m \
  --memory 768m --cpus 1.0 --pids-limit 256 \
  -v "$smoke_secret_dir/security-agent.env:/run/secrets/security-agent.env:ro" \
  <versioned-image-ref> --help
rm -r "$smoke_secret_dir"
docker run --rm --entrypoint id <versioned-image-ref>
```

BeAdmin TAR import is unconfirmed. Do not instruct the owner to rely on BeAdmin for TAR import or Compose management; if BeAdmin cannot import/load the image, run the documented Docker CLI commands in the VPS terminal. Do not claim BeAdmin supports Compose unless the owner verifies that capability.

## 6. Host layout and permissions

The bind-mount sources in `compose.yaml` are relative to the local Compose project directory as declared in `compose.yaml`:

- `./runtime-data/` mounts to `/var/lib/security-agent/`. It contains the live database `security-agent.sqlite3` and is the natural host location for `backups/` created by the backup runbook. Backups stored here are outside the image but inside the host data volume; `backup run` implements local retention of the newest 7 backups, while offsite copies remain open.
- `./runtime-secrets/security-agent.env` mounts read-only to `/run/secrets/security-agent.env`. It must be a regular file created by the owner on the host before the first run.

Production instead uses the absolute host paths declared in `compose.production.yaml` (approved 2026-12-16):

- `/opt/security-agent/` — Compose project directory on the VPS holding `compose.production.yaml`; it contains no runtime data, secrets or image archives that must be preserved separately.
- `/var/lib/security-agent/` — runtime data (live database, backups, restore copies), bind-mounted read-write to the same container path.
- `/etc/security-agent/security-agent.env` — secret file, bind-mounted read-only to `/run/secrets/security-agent.env`.

Ownership provisioning method and preflight automation remain open. For any actual layout, enforce least privilege:

- runtime data directory and backup/restore directories: mode `0700`, owner matching container UID/GID `10001:10001`;
- live database, backup files and restored copies: mode `0600`, owner matching `10001:10001`;
- secret file: regular file, mode `0600`, readable by UID `10001`, never in Git and never world-readable.

If a bind-mounted secret source file is missing, Docker can create a directory at the source path. Always check that the secret source is a regular file (`test -f ./runtime-secrets/security-agent.env` locally, `test -f /etc/security-agent/security-agent.env` in production) before running; never leave a directory there. Compose-relative paths in local commands assume the operator runs from the local Compose project directory; production commands use `-f /opt/security-agent/compose.production.yaml` and absolute paths.

## 7. Secrets and configuration

Application settings come from environment variables; `.env.example` is the tracked template and contains the variable names/defaults, including optional Telegram variables. Every normal container invocation, including `--help` and `--version`, requires `/run/secrets/security-agent.env` to exist as a regular readable file; the entrypoint validates it and parses restricted `KEY=VALUE` lines (Section 8), exports assignments so file values override existing container environment variables, then execs the CLI. Compose sets `SECURITY_AGENT_DATABASE_PATH=/var/lib/security-agent/security-agent.sqlite3` in the container environment.

- Required for ordinary operation: a non-empty `SECURITY_AGENT_DATABASE_PATH` and a valid `SECURITY_AGENT_LOG_LEVEL` (`CRITICAL`, `ERROR`, `WARNING`, `INFO`, `DEBUG`). Compose supplies the database path by default.
- Optional: `NVD_API_KEY`, `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, and the `SECURITY_AGENT_SYNC_*` policy variables. Empty Telegram/NVD values are treated as unset. `notify run` requires valid Telegram settings and exits `2` when they are absent or invalid; other commands must not be made to require optional secrets. The entrypoint does not make any of these optional variables globally mandatory.
- The secret file is trusted input but is not shell code: the entrypoint parses it without sourcing, `eval`, command substitution or variable expansion. Protect it as an owner-only regular file, do not commit it, and do not paste tokens into chats, tickets, logs or docs. Do not put `SECURITY_AGENT_DATABASE_PATH` in the secret file: because file assignments are applied after Compose sets the environment, they can override the Compose database path. Prefer keeping only secret values in the file and keeping non-secret deployment paths in Compose/override config.
- Maintenance invocations that override the entrypoint (`docker compose run --entrypoint python ...`) bypass this validation and `umask 0077`; see Sections 8 and 13.
- Never log, print or commit real tokens. Test runs in the validation record used a disposable placeholder secret file only.

Ensure the host secret file exists and is a regular readable file before invoking Compose containers (Section 6). Example host preflight:

```sh
test -f ./runtime-secrets/security-agent.env
test -r ./runtime-secrets/security-agent.env
```

Do not ask the owner to paste tokens into a conversation. No secret values are documented here.

## 8. Entrypoint secret-file validation and restricted parsing

`docker/entrypoint.sh` runs `set -eu` and `umask 0077`, then applies this policy before every normal container invocation, including `security-agent --help` and `security-agent --version`:

1. `/run/secrets/security-agent.env` must exist, not be a symbolic link or directory, be a regular file, and be readable by the container user (UID `10001`). Missing, unreadable, directory, symlink or other non-regular path fails fast with a nonzero exit and a clear non-secret diagnostic naming the path and problem.
2. The file is parsed without sourcing or evaluating shell syntax. It never executes shell commands, command substitutions, substitutions or variable expansions.
3. Blank and whitespace-only lines are ignored. Lines whose first non-whitespace character is `#` are comments. Every other line must be `KEY=VALUE`, split at the first `=`; `KEY` must match `[A-Za-z_][A-Za-z0-9_]*`. Values may be empty and are preserved literally, including `=`, commas, spaces, `#`, quotes, `$`, backticks and backslashes. Quotes are not removed, inline comments are not stripped, and no escaping or expansion is performed.
4. Malformed lines, invalid variable names and duplicate keys fail with a nonzero exit identifying the problem and line number (where useful), without printing secret values or full malformed lines.
5. Valid assignments are exported so secret-file values override existing container environment variables, matching the prior behavior, and then the entrypoint `exec`s `security-agent "$@"`.
6. Variable-name validation is syntax-only; there is no fixed variable allowlist, so future valid configuration names work without changing the entrypoint. The parser does not validate application setting values or require optional variables: empty files and comment-only files are valid, and `NVD_API_KEY`, `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` and sync settings stay optional unless the invoked CLI command requires them. Application-level validation remains unchanged (for example, `check-config`/`notify run` return `2` for invalid or missing required configuration they need).
7. A maintenance invocation such as `docker compose run --entrypoint python ...` bypasses the entrypoint, including secret-file validation and `umask 0077`; maintenance scripts must set `os.umask(0o077)` and enforce `0600`/`0700` themselves.

The host must still provision `runtime-secrets/security-agent.env` as a regular `0600` file owned/readable by UID `10001` (Section 6). The entrypoint cannot verify that the owner's real secret file uses only this grammar without reading it; operators should validate their file separately before deployment.

## 9. Database lifecycle and explicit migrations

The only application database is SQLite at `/var/lib/security-agent/security-agent.sqlite3` in the container (host `/var/lib/security-agent/security-agent.sqlite3` in production, `./runtime-data/security-agent.sqlite3` under the local Compose layout). The database journal mode is `DELETE`; never enable WAL. WAL sidecar files are not part of this deployment.

There is no automatic migration at container startup or entrypoint. Apply migrations only as an explicit operator action against the named path, after taking and verifying a backup (Section 14) and ensuring no overlapping application runs:

```sh
docker compose run --rm -T security-agent \
  db upgrade --database /var/lib/security-agent/security-agent.sqlite3 --yes
```

The CLI requires `--database` and `--yes` for non-interactive use and prints a generic failure without exposing secrets. A failed migration exits `2`; do not blindly retry. Inspect the error, preserve the failed database file, and restore the pre-migration backup and previous image if rollback is required (Section 16). Migrations are covered on disposable temporary databases; never run the production migration or a real local database migration without explicit approval.

Verify the database after migration using the verification procedure in Section 14 against the live path read-only, confirming `PRAGMA integrity_check`, `PRAGMA foreign_key_check`, expected tables, a single alembic version row and `journal_mode=delete`. The current repository migration head is `0019_assessment_state_receipts` (the schema expected by release `1.1.5`; releases `1.1.4` and `1.1.5` add no migration); the expected revision must match the image being deployed. Do not assume the production database is already at `0019`; its revision has not been independently verified. The earlier local validation image used `0016_inventory_codename`; that is a historical record, not the current head.

## 10. One-shot execution with Compose

There is no resident application daemon. Run one command per container:

```sh
docker compose run --rm -T security-agent check-config
docker compose run --rm -T security-agent sources list
docker compose run --rm -T security-agent inventory show
docker compose run --rm -T security-agent assessments list
docker compose run --rm -T security-agent notify list
docker compose run --rm -T security-agent notify health
```

`docker compose run` does not publish ports or start a background service; the container exits with the command's status. Sync and Telegram delivery are explicit one-shot commands; `notify run` processes one bounded batch and exits. `assessments list` and `notify health` are read-only inspection commands: they write no rows, make no network calls and require no Telegram settings (`assessments list` defaults to `--status affected` and the latest sealed Inventory snapshot; `notify health` defaults to `--overdue-seconds 900 --limit 20`; both accept filters as shown in `--help`). Avoid overlapping manual invocations; scheduled notification delivery uses the host `flock` wrapper in Section 12, and manual `notify run` invocations should use the same lock.

Compose configuration can be validated without starting anything:

```sh
docker compose config
```

Confirm from the rendered config: `restart: "no"`, `read_only: true`, tmpfs `/tmp:size=64m`, memory/CPU/PID limits, no published ports, no privileged mode, no host network, no Docker socket mount, database bind mount and read-only secret bind mount.

## 11. Inventory discovery boundary in containers

`security-agent inventory discover` runs fixed probes (`cat /etc/os-release`, `uname`, `dpkg-query` scoped to `nginx`, `nginx -v`) inside the process/container where it runs. In a `python:3.13-slim` container it observes the container's OS and package database, not the Ubuntu host VPS. Do not use containerized `inventory discover` as the source of truth for the VPS's OS/nginx inventory, and do not assume it records VPS facts.

Host inventory discovery across the container boundary is an open Stage 6 decision (mechanism, access, permissions and boundaries must be approved). Manual inventory CLI commands remain the supported way to record VPS facts until that mechanism is approved.

## 12. Scheduled execution ownership (notification delivery timer)

Scheduling decisions (2026-12-20): only scheduled Telegram delivery is implemented; sync, assessment and backup scheduling remain open. The unit files live in the repository (`systemd/security-agent-notify.service` and `systemd/security-agent-notify.timer`) and are **not installed on any VPS**; installation is a separate, owner-approved step. Do not describe delivery as scheduled until the units are installed and verified on the VPS.

Unit behavior:

- `security-agent-notify.timer`: `OnCalendar=*:0/5` (every 5 minutes), `AccuracySec=30s`, triggers `security-agent-notify.service`; enabled via `timers.target`. There is no catch-up `Persistent=` setting: the next run picks up whatever is due in the Outbox.
- `security-agent-notify.service`: `Type=oneshot`, `TimeoutStartSec=300`, runs from `/opt/security-agent` as the dedicated no-login system user `security-agent` in the `docker` group (`SupplementaryGroups=docker`), with `RuntimeDirectory=security-agent` and `HOME=/run/security-agent`. `ExecStart` is:
  `flock --nonblock --conflict-exit-code 0 /run/lock/security-agent-notify.lock /usr/bin/env docker compose -f /opt/security-agent/compose.production.yaml run --rm -T --no-deps security-agent notify run`
- The command runs one bounded `notify run` batch (default 10 due messages) through the production Compose file; it never runs sync, assessment, migrations or backups. Exit `0` means the batch completed without terminal failures (including no due messages or retried-only outcomes), exit `1` means at least one message in this run ended `failed_permanent` or `uncertain` (the systemd unit therefore records a failed invocation for terminal Outbox rows; inspect with `notify health`/`notify list`), and exit `2` means invalid configuration, an uninitialized database or a Telegram/database error. Results are logged to journald without tokens or message content. Each unsuccessful attempt emits one safe warning with outbox id, attempt, result, status, error code and next attempt time.
- Overlap protection: `flock --nonblock` makes the service skip the tick with exit `0` when another locked delivery run holds the lock, so timer ticks never stack and the next tick retries. Manual `notify run` invocations must take the same lock (example below); a busy lock then exits nonzero (flock default `1`).
- Host prerequisites (provisioned by the owner with approval): Docker Engine + Compose installed and working as `security-agent` (the `docker` binary must resolve via `/usr/bin/env docker` in systemd's default `PATH`), the pinned image loaded, database migrated, `/etc/security-agent/security-agent.env` containing valid `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID`, and `/opt/security-agent/compose.production.yaml` readable. The dedicated user is created as a no-login system account (example):
  `sudo useradd --system --no-create-home --shell /usr/sbin/nologin --user-group security-agent`
  `sudo usermod --append --groups docker security-agent`
  Membership in the `docker` group grants root-equivalent privileges on the host; this separation of duties limits only the account surface (no login shell, no home directory).

Installation (owner-approved step on the VPS, copying the two unit files from the repository checkout):

```sh
sudo install -m 0644 systemd/security-agent-notify.service /etc/systemd/system/security-agent-notify.service
sudo install -m 0644 systemd/security-agent-notify.timer /etc/systemd/system/security-agent-notify.timer
sudo systemctl daemon-reload
sudo systemctl enable --now security-agent-notify.timer
```

Manual delivery with the same overlap lock (as root or the `security-agent` user):

```sh
sudo flock --nonblock /run/lock/security-agent-notify.lock \
  docker compose -f /opt/security-agent/compose.production.yaml run --rm -T --no-deps security-agent notify run
```

Verification after installation (owner-approved):

```sh
systemctl list-timers security-agent-notify.timer
systemctl status security-agent-notify.service
journalctl -u security-agent-notify.service --since "15 min ago"
docker compose -f /opt/security-agent/compose.production.yaml run --rm -T security-agent notify list
docker compose -f /opt/security-agent/compose.production.yaml run --rm -T security-agent notify health
```

`notify health` exits `0` when healthy, `1` when any `failed_permanent`/`uncertain` row exists or a `sending`/`pending` row is older than the threshold (`--overdue-seconds`, default 900), and `2` on configuration/database errors.

Remaining scheduling work is an open decision: sync, assessment and backup timers, their schedules/overlap protection, and status/health reporting. Until a sync/assessment timer exists, the delivery timer only delivers Outbox records created by manual `sync`/`assess` runs.

## 13. Backup procedure (consistent SQLite backup)

Backups are not scheduled yet; cadence, RPO/RTO and offsite copies remain open. Take a backup before every migration, image upgrade and restore/rollback, and on whatever manual schedule the owner approves.

The supported command creates, verifies and prunes a consistent backup in one run:

```sh
docker compose run --rm -T security-agent backup run
```

Defaults: source `/var/lib/security-agent/security-agent.sqlite3` from `SECURITY_AGENT_DATABASE_PATH`, target directory `/var/lib/security-agent/backups/` (host `runtime-data/backups/`), and retention of the newest 7 backups. `--keep N` changes retention and `--backup-dir PATH` changes the target directory. The command:

- opens the source read-only through a SQLite URI with a bounded timeout and uses the Python standard-library `sqlite3.Connection.backup` API; the live database is never written, renamed, truncated or deleted;
- creates the backup directory `0700` and the backup file `0600`, uses the UTC name `security-agent-<YYYYMMDDTHHMMSSZ>.sqlite3`, refuses to overwrite an existing target, writes to a `.partial` file, verifies it, and publishes it with an atomic link;
- prints the published path, size, SHA-256 and the verification result;
- prunes only after the new backup is verified and published, keeping the newest 7 files that match the exact backup name pattern. Unrelated files, `.partial` files, unparseable names and the source database are never deletion targets.

Exit codes: `0` success, `1` backup/verification/retention failure, `2` configuration or usage error. If retention fails, the new verified backup is preserved and the error is reported (exit `1`). Run the command when no overlapping sync/assessment/notification command is active; the backup API produces a consistent snapshot and handles source changes, but avoiding concurrent writers keeps the backup point-in-time unambiguous. No backup systemd timer, backup overlap lock or offsite copy is implemented.

If the CLI cannot be used, the equivalent manual fallback is the validated `--entrypoint python` procedure below. Never copy the live SQLite database with `cp`, `scp` or `tar` while the application may be writing, and never enable WAL. Because `--entrypoint python` bypasses the entrypoint's `umask 0077`, the fallback sets `os.umask(0o077)` and creates directories `0700` and files `0600`:

```sh
docker compose run --rm -T --entrypoint python security-agent - \
  /var/lib/security-agent/backups/security-agent-<backup-id>.sqlite3 <<'PY'
import os
import sqlite3
import sys
from pathlib import Path

os.umask(0o077)
source = Path("/var/lib/security-agent/security-agent.sqlite3")
destination = Path(sys.argv[1])
if not source.is_file():
    raise SystemExit("source database not found: {}".format(source))
destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
os.chmod(destination.parent, 0o700)
fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
os.close(fd)
try:
    src = sqlite3.connect("file:{}?mode=ro".format(source), uri=True, timeout=30)
    dst = sqlite3.connect(str(destination), timeout=30)
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()
except Exception:
    destination.unlink(missing_ok=True)
    raise
print("Backup written:", destination)
PY
```

The backup file and its directory must remain restricted to the app owner (`0600` file, `0700` directory). If the host layout uses a different mount, stop and update paths consistently; do not write a backup over the live database path.

## 14. Backup verification

Verify every backup before relying on it (and before/after restore). The verifier checks `PRAGMA integrity_check`, `PRAGMA foreign_key_check`, that all 24 expected application tables are present (additional tables are allowed), that exactly one non-empty row exists in `alembic_version`, and `journal_mode=delete`. Keep the expected-table set in sync if a future migration changes the schema; it lists the schema at revision `0019_assessment_state_receipts` (24 tables).

The supported command verifies one published backup read-only:

```sh
docker compose run --rm -T security-agent backup verify \
  /var/lib/security-agent/backups/security-agent-<backup-id>.sqlite3
```

It prints verification status (`Expected tables: present (24)`), the actual Alembic revision value, `journal_mode` and confirmation that integrity and foreign-key checks passed. It does not compare the Alembic revision value against a hardcoded expected revision. Exit codes: `0` verified, `1` verification failure. The command never modifies the backup. Inspect the printed Alembic revision and confirm it matches the image/schema being deployed; the current repository head for release `1.1.5` is `0019_assessment_state_receipts`. The earlier local validation observed `0016_inventory_codename`; that observation is historical and is not validation of the current release. Also confirm file permissions (`0600`) and that the original live database file was not modified by backup/verification.

The equivalent manual fallback is:

```sh
docker compose run --rm -T --entrypoint python security-agent - \
  /var/lib/security-agent/backups/security-agent-<backup-id>.sqlite3 <<'PY'
import sqlite3
import sys
from pathlib import Path

EXPECTED_TABLES = {
    "alembic_version",
    "affected_product_claim",
    "affected_product_extraction",
    "assessment",
    "assessment_evidence",
    "assessment_input",
    "assessment_state_receipt",
    "assessment_state_version",
    "inventory_asset",
    "inventory_component",
    "inventory_snapshot",
    "inventory_snapshot_seal",
    "outbox_message",
    "source",
    "source_record",
    "source_record_revision",
    "source_run",
    "source_sync_state",
    "sync_page_errors",
    "sync_recovery_audit",
    "system_state",
    "vulnerability",
    "vulnerability_identifier",
    "vulnerability_source_record",
}
path = Path(sys.argv[1])
if not path.is_file():
    raise SystemExit("database file not found: {}".format(path))
con = sqlite3.connect("file:{}?mode=ro".format(path), uri=True)
try:
    integrity = con.execute("PRAGMA integrity_check").fetchall()
    if integrity != [("ok",)]:
        raise SystemExit("integrity_check failed: {!r}".format(integrity))
    fk_errors = con.execute("PRAGMA foreign_key_check").fetchall()
    if fk_errors:
        raise SystemExit("foreign_key_check failed: {!r}".format(fk_errors))
    tables = {
        row[0]
        for row in con.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        )
    }
    missing = sorted(EXPECTED_TABLES - tables)
    if missing:
        raise SystemExit("missing expected tables: {}".format(", ".join(missing)))
    versions = con.execute("SELECT version_num FROM alembic_version").fetchall()
    if len(versions) != 1 or not versions[0][0]:
        raise SystemExit("unexpected alembic_version contents: {!r}".format(versions))
    journal_mode = con.execute("PRAGMA journal_mode").fetchone()[0]
    if journal_mode.lower() != "delete":
        raise SystemExit("unexpected journal_mode: {}".format(journal_mode))
    print("verified:", path)
    print("integrity_check: ok")
    print("foreign_key_check: ok")
    print("expected_tables: present ({})".format(len(EXPECTED_TABLES)))
    print("alembic_version:", versions[0][0])
    print("journal_mode:", journal_mode)
finally:
    con.close()
PY
```

## 15. Restore procedure (separate copy, verify, then promote)

Restore must never overwrite the original/live database. Always restore to a separate path, verify the copy, and only then promote it while preserving the prior database file. Use the same Python `sqlite3` backup API and restricted permissions; the restore script refuses the live path explicitly and refuses to overwrite an existing target.

Restore to a new separate path under `/var/lib/security-agent/restore/<restore-id>/security-agent.sqlite3` (host `runtime-data/restore/<restore-id>/`):

```sh
docker compose run --rm -T --entrypoint python security-agent - \
  /var/lib/security-agent/backups/security-agent-<backup-id>.sqlite3 \
  /var/lib/security-agent/restore/<restore-id>/security-agent.sqlite3 <<'PY'
import os
import sqlite3
import sys
from pathlib import Path

os.umask(0o077)
source = Path(sys.argv[1])
destination = Path(sys.argv[2])
if not source.is_file():
    raise SystemExit("backup file not found: {}".format(source))
if destination.resolve() == Path("/var/lib/security-agent/security-agent.sqlite3").resolve():
    raise SystemExit("restore target must be a separate path, never the live database")
destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
os.chmod(destination.parent, 0o700)
fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
os.close(fd)
try:
    src = sqlite3.connect("file:{}?mode=ro".format(source), uri=True, timeout=30)
    dst = sqlite3.connect(str(destination), timeout=30)
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()
except Exception:
    destination.unlink(missing_ok=True)
    raise
print("Restored separate copy:", destination)
PY
```

Verify the restored copy by rerunning the Section 14 verifier command with `/var/lib/security-agent/restore/<restore-id>/security-agent.sqlite3` in place of the backup path argument. It must report `integrity_check: ok`, `foreign_key_check: ok`, all expected tables, the expected single Alembic revision and `journal_mode: delete`. Then confirm the application can open it without writing to the live database:

```sh
docker compose run --rm -T \
  -e SECURITY_AGENT_DATABASE_PATH=/var/lib/security-agent/restore/<restore-id>/security-agent.sqlite3 \
  security-agent inventory show
```

The `inventory show` invocation must succeed and display the expected recorded inventory; it is a read-only application check.

Promotion is a host-side, controlled move after ensuring no application container or scheduled/background run is active. First confirm there are no live SQLite sidecar files next to the live database (`security-agent.sqlite3-journal`, `-wal`, `-shm`); if any exist, stop and investigate instead of deleting them. Choose a new `<pre-restore-id>` and preserve the original rather than overwriting it:

```sh
test ! -e runtime-data/security-agent.sqlite3.pre-restore-<pre-restore-id>
mv runtime-data/security-agent.sqlite3 runtime-data/security-agent.sqlite3.pre-restore-<pre-restore-id>
mv runtime-data/restore/<restore-id>/security-agent.sqlite3 runtime-data/security-agent.sqlite3
```

The original database remains preserved at `runtime-data/security-agent.sqlite3.pre-restore-<pre-restore-id>`. If the second move fails, the original is still available under the pre-restore name; do not delete it. After promotion, verify the live copy read-only using the Section 14 verifier against `/var/lib/security-agent/security-agent.sqlite3` and run `docker compose run --rm -T security-agent inventory show` with the normal Compose environment. Confirm permissions remain `0600` and ownership matches UID/GID `10001:10001`; never overwrite the original with a host copy while the app is writing.

Only promote a restored database whose schema matches the image that will use it. A post-migration rollback restores the pre-deployment backup and runs the previous image (Section 16); do not promote an old backup under a new image schema without an approved migration/verification plan.

## 16. Rollback procedures

Two distinct cases must not be mixed. Alembic downgrade is not a supported production rollback and no downgrade CLI is exposed: never recommend `alembic downgrade`, hand-editing `alembic_version`, or deleting migration history. Keep previous versioned images locally and keep verified pre-deployment backups.

### Image-only rollback (no migration applied / schema compatible)

1. Stop new one-shot runs.
2. Take and verify a backup of the current database.
3. Pin/repoint the Compose deployment to the previous verified versioned image (never `latest`), keeping the current image available for diagnosis.
4. Run `check-config`, `--version` and an application read check (`inventory show`) against the current database with the previous image.
5. If the check fails, treat it as a data/schema incident and use the post-migration rollback with the pre-deployment backup.

### Post-migration rollback (new image ran a migration)

The previous image may not understand the migrated schema. Restore the verified pre-deployment backup and run the previous image:

1. Stop all application runs and do not apply further migrations.
2. Preserve the failed/current database file as a separate copy if investigation is needed (never overwrite the pre-deployment backup).
3. Restore the pre-deployment backup to a separate path, verify it with Section 14, and promote it using Section 15 while preserving the current database under a pre-rollback name.
4. Pin/repoint Compose to the previous verified versioned image.
5. Verify `check-config`, `inventory show` and the expected Alembic revision/schema with the previous image.
6. Only after verification resume any approved operational runs.

Migration failures during deployment should be handled the same way: do not blindly retry; restore the pre-deployment backup + previous image and investigate.

### `1.1.4` upgrade and rollback compatibility notes

- **Expected receipt refresh.** The `1.1.4` semantics identity digest includes the application version and the changed assessment sources (Assessment Policy v3, NVD selection alias), so receipts written by earlier builds are stale under `1.1.4`. In addition, `PRODUCTION_POLICY_VERSION` moved from `assessment-production-v2` to `assessment-production-v3`, which the shared integrity validator classifies as `policy_version_incompatible`. The first successful `1.1.4` run for an affected vulnerability is expected to perform a conservative successor refresh instead of reusing the stored result. Historical receipts and Assessments are never modified or deleted; successor Assessments are expected behavior, not duplicates caused by a failed migration. Mass reassessment is not required for correctness: v2 heads remain valid history and v3 successors are created lazily when a vulnerability is re-assessed.
- **Outbox v1/v2 rollback duplicate-notification risk.** `1.1.4` writes v2 Outbox event keys (`assessment-notification:v2:...`) and suppresses equivalent successor refreshes. The owner-reported `1.1.2` image writes legacy v1 keys (`assessment-notification:v1:...`) and lacks equivalent-refresh suppression; existing v2 rows/history do not suppress the old code's v1 writes. Rolling back to `1.1.2` after any `1.1.4` run can therefore create duplicate notifications when the old code re-emits events. Inspect the Outbox before resuming delivery after rollback and do not blindly delete rows.
- **Prefilter rollback and performance.** `SECURITY_AGENT_ASSESSMENT_PREFILTER_ENABLED=false` explicitly disables the default-on conservative post-sync prefilter and restores Stage 2 shadow validation plus the full Assessment path for every candidate; unsetting the variable does not disable it. No wall-clock performance improvement has been measured for the default-on prefilter, and no speedup is claimed.
- **Image distinction (historical `1.1.4`).** `security-agent:1.1.4` was the target image at that release (built locally for `linux/amd64`, not deployed); the previously verified production image is the retained rollback image. An image rollback does not restore prior Assessment state: v3 successor rows are insert-only, and an older build treats them as incompatible and refreshes in the reverse direction on the next evaluation. The only true state rollback is the Section 15 restore procedure. Local `compose.yaml` remains `security-agent:local` and must not be changed to the production tag.

### `1.1.5` upgrade and rollback compatibility notes

- **Expected one-time receipt refresh.** The `1.1.5` semantics identity digest includes the application version, so receipts written by earlier builds are stale under `1.1.5`. The first successful `1.1.5` run for an affected vulnerability is expected to perform a conservative successor refresh instead of reusing the stored result; no schema migration or data rewrite is required. Historical receipts and Assessments are never modified or deleted. Releases `1.1.4` and `1.1.5` share `assessment-production-v3`; only pre-`1.1.4` state also carries the `assessment-production-v2` → `assessment-production-v3` policy-version incompatibility.
- **Outbox v1/v2 rollback duplicate-notification risk.** `1.1.5` writes v2 Outbox event keys (`assessment-notification:v2:...`) and suppresses equivalent successor refreshes, same as `1.1.4`. The owner-reported `1.1.2` image writes legacy v1 keys and lacks equivalent-refresh suppression; rolling back to it after any `1.1.4`/`1.1.5` run can create duplicate notifications. Inspect the Outbox before resuming delivery after rollback and do not blindly delete rows.
- **Image distinction.** `security-agent:1.1.5` is the current target image (built locally for `linux/amd64`, not deployed); retain `security-agent:1.1.4` and the previously verified production image for rollback. Local `compose.yaml` remains `security-agent:local` and must not be changed to the production tag. Rolling back the image does not restore prior Assessment state; the only true state rollback is the Section 15 restore procedure.

## 17. Pre-deployment and post-deployment checks

Pre-deployment (on the VPS/terminal, with owner permission):

- Confirm Docker Engine and Compose availability and the VPS/image architecture match; never invent the install source.
- Confirm the target directory ownership/permissions and that the secret path is a regular readable `0600` file, not a directory; confirm the live DB exists or is intentionally absent on first install.
- Validate rendered Compose (`docker compose config`) for read-only filesystem, tmpfs 64 MB, 768 MB / 1.0 CPU / 256 PIDs, `restart: "no"`, no ports/privileged/host network/Docker socket, and expected mounts.
- Load and verify the versioned image; confirm keep-previous-image rollback availability.
- Take and verify a backup before migrations/upgrades; confirm the explicit migration command and expected revision.

Post-change checks:

- Verify DB integrity/version/tables/app-openability after migration/restore.
- Run smoke commands (`--version`, `check-config`, `inventory show`) through Compose; inspect logs without secrets.
- Confirm no unintended containers remain running (all invocations one-shot); no WAL sidecars exist; permissions are restricted.
- Confirm no real Telegram/NVD calls or production writes are made as part of validation unless explicitly approved by the owner.

## 18. Open decisions and non-goals

Open decisions (do not silently resolve in docs or code):

- Docker Engine/Compose installation source on the VPS; BeAdmin capabilities for Compose and TAR import (currently unconfirmed).
- Host directory ownership provisioning method and preflight automation (absolute paths are decided; see Section 6).
- Backup schedule/cadence, RPO/RTO and offsite storage; no backup scheduling is implemented. Backup creation/verification/retention defaults (newest 7, `/var/lib/security-agent/backups/`) are implemented in `security-agent backup run`; restore remains the manual Section 15 procedure.
- Systemd timers for sync, assessment and backup: unit names, schedules, overlap protection and host execution user/permissions remain open. The scheduled Telegram delivery timer is decided and implemented in-repo (Section 12: every 5 minutes, dedicated no-login `security-agent` system user in the `docker` group, `flock` lock shared with manual runs) but is not installed on any VPS.
- Host inventory discovery mechanism across the container boundary; containerized `inventory discover` observes the container, not the VPS.
- VPS architecture confirmation for image platform selection.

Decided (2026-12-16) and no longer open: the production image tag convention (`security-agent:<version>`, never `latest`, pinned in `compose.production.yaml`), the production host paths (`/opt/security-agent`, `/var/lib/security-agent`, `/etc/security-agent/security-agent.env`), and the backup CLI surface (`backup run` / `backup verify`, default directory next to the database, UTC filenames, retention of the newest 7). Decided (2026-12-20) for notification delivery only: the `security-agent-notify.service`/`security-agent-notify.timer` units in `systemd/`, schedule `*:0/5`, dedicated no-login system user `security-agent` in the `docker` group, and `flock`-based overlap protection shared by timer and manual `notify run` invocations (Section 12); installation on the VPS is still a separate owner-approved step. Scheduling of sync, assessment and backup, overlap protection beyond delivery, offsite copies and RPO/RTO remain open.

Non-goals of this readiness task: production VPS deployment, SSH/remote changes, firewall/SSH/user/systemd/system package changes, dependency changes, real DB migrations/backups/restores on the owner's local DB, real secret handling, real Telegram/NVD network calls, automatic backup scheduling, a resident scheduler/daemon, WAL mode, and Alembic downgrade as rollback.

## 19. Local validation record

### Historical local validation (2026-12-15 and 2026-12-16)

The following records are retained as historical evidence for earlier repository states. They cover application versions `0.1.0` and `1.0.0`, schema revision `0016_inventory_codename`, a 21-table backup verifier, and the test conditions described at the time. They are not current validation of release `1.1.3`, migration head `0019_assessment_state_receipts`, or the 24-table backup verifier.

Validated on 2026-12-15 (and 2026-12-16 for the backup CLI) on macOS (Docker 29.10.1, Docker Compose v5.8.1, local image test tag `security-agent:0.1.0-test`; `security-agent:local` preserved unchanged):

- Ignore rules: `.dockerignore` now excludes `runtime-data/`, `runtime-test/`, `runtime-secrets/` and SQLite sidecars (`*.db-*`, `*.sqlite-*`, `*.sqlite3-*`); `.gitignore` ignores the same sidecar patterns while keeping `.env.example` tracked and `.env`/`.env.*`/runtime dirs ignored. Verified with `git check-ignore` and build-context checks.
- Image build (before entrypoint hardening): `docker build -t security-agent:0.1.0-test .` succeeded (cached layers); image is `linux/arm64` (do not assume the VPS architecture matches), Python 3.13.18, SQLite 3.46.1, version `0.1.0`, `User=10001:10001`, entrypoint `/usr/local/bin/entrypoint.sh`. Runtime check confirmed read-only root (`touch /app/...` denied), `/tmp` writable, no `.git`, `.venv`, `.env`, `runtime-data`, `runtime-secrets`, DB or other forbidden context paths in `/app`.
- Compose one-shot test with temporary override mounts (empty placeholder secret file and disposable temporary DB): explicit `db upgrade --database /var/lib/security-agent/security-agent.sqlite3 --yes`, `inventory set-os`, `inventory show` succeeded; no real secret or local runtime DB was used.
- Backup/restore on a disposable migrated DB (`0016_inventory_codename`, `journal_mode=delete`): backup via `sqlite3.Connection.backup` verified (`integrity_check ok`, `foreign_key_check ok`, 21 expected tables present, single Alembic row, mode `0600` file in `0700` directory); original SHA-256 remained unchanged. Restore to a separate path succeeded and verified; `inventory show` opened the restored copy read-only; restore targeting the live path failed as intended (exit 1) without modifying the original; promotion simulation preserved the original and promoted copy matched the verified backup.
- Image distribution (before entrypoint hardening): `docker save` produced a 54 MB archive (SHA-256 `7295cbc18037647d070f069181cc924d98da0723fe503d1eff204793244b88a1`), test tag removed and `docker load` restored the same image ID `sha256:59b02450b65f748ca776e3a23702869308bdbf64ec8a6818ada3b9b9646fe9f5`; imported image ran `--version` (0.1.0). `security-agent:local` remained `sha256:14f408a60186bccac1ded191168b320a1ab6a6a7369d70c738757f65b8742372`.
- Entrypoint hardening image build and smoke: rebuilt `security-agent:0.1.0-test` with the hardened entrypoint (`sha256:d1bf42010b6b0e4a69b175dd3dceab1f70ff98600de8edcd0507dc43af282a5d`, `linux/arm64`, `User=10001:10001`, Python 3.13.18, SQLite 3.46.1, version `0.1.0`). With a disposable readable placeholder secret file, one-shot read-only invocations of `--version`, `--help` and `check-config` (with `SECURITY_AGENT_DATABASE_PATH=/tmp/security-agent.sqlite3`) exited 0; literal special-character values and empty optional assignments were accepted for `--help`. Missing mount exited 1 with `required secret file /run/secrets/security-agent.env is missing`; a directory at the secret path exited 1 with a directory diagnostic; malformed content failed at line 2 with `expected KEY=VALUE`; duplicate keys failed at line 3 without printing the key or values; a symlink inside a mounted directory was rejected with `is a symbolic link, not a regular file`. Docker Desktop followed a directly bind-mounted host symlink before the container saw it (macOS host limitation; the mounted-directory symlink test exercises container-side rejection). A mode-000 file in a mounted directory was not exposed/stat-able by Docker Desktop (entrypoint saw it as missing); the direct unit test covers unreadable-file behavior on a real filesystem. Test tag removed after smoke; `security-agent:local` untouched.
- Compose smoke with a temporary Compose file using disposable paths and the rebuilt test image: repository `docker compose config --quiet` passed; `docker compose run --rm --no-deps security-agent --version` and `check-config` exited 0 with the disposable secret file; a missing bind source was created as a host directory by Compose and the entrypoint exited 1 with the directory diagnostic (no silent skip).
- Focused checks: `.venv/bin/pytest -q tests/unit/test_entrypoint.py tests/unit/test_cli.py tests/unit/test_config.py` — `34 passed in 0.95s`; `sh -n docker/entrypoint.sh` passed; `git diff --check` passed.
- Full test suite: `.venv/bin/pytest -q` — `2569 passed in 52.50s` (verified 2026-12-16, including the 33 new backup tests); entrypoint hardening changed no application source code (`src/` unchanged); it changed `docker/entrypoint.sh`, added `tests/unit/test_entrypoint.py` and updated deployment/status/roadmap/security-model docs.
- Backup CLI (2026-12-16, local only): `security_agent.backup` service plus `backup run` / `backup verify` CLI implemented and covered by 33 offline tests over temporary migrated databases (`0016_inventory_codename`): creation with unchanged source content and SHA-256, `0700`/`0600` permissions, UTC filenames, overwrite refusal, corrupted/truncated/incomplete-backup rejection, Alembic-row and WAL checks, retention/decoy handling, source protection, prune failure preserving the new backup, failed backups leaving existing backups untouched, default directory resolution, exit codes `0`/`1`/`2`, and a drift-guard test comparing the expected-table constant with the migrated schema. No VPS, production DB, network or provider access; no image rebuild and no version bump (still `1.0.0`, compose pin unchanged).

### Current release state (repository inspection only)

Repository inspection on 2026-12-22 (this release-preparation documentation update; no Docker build, migration, backup, restore, or deployment execution) confirms the current repository artifacts:

- Application version and production image pin: `1.1.3` in `src/security_agent/__init__.py` and `compose.production.yaml`; local `compose.yaml` remains `security-agent:local`.
- Owner-reported production version: `1.1.2`, not independently verified. `1.1.3` is the prepared target release, not built or deployed. The previous `1.1.2` image is distinct and retained for rollback.
- Production database revision: not verified; do not assume migration `0019_assessment_state_receipts` has been applied to production.
- Migration head in this repository: `0019_assessment_state_receipts`.
- Backup verifier expected tables: 24 tables at schema revision `0019_assessment_state_receipts`, matching `EXPECTED_TABLES` in `src/security_agent/backup/service.py`.
- Production Compose limits: 768 MB memory, 1.0 CPU, 256 PIDs, and `/tmp` tmpfs 64 MB.

This is repository inspection only, not runtime or production verification. The historical results above must not be presented as validation of this release. The expected `1.1.3` one-time stale-receipt refresh and the Outbox v1/v2 rollback duplicate-notification risk are documented in Section 16.

Not verified for the current release: production VPS deployment, real VPS architecture match, BeAdmin Compose/TAR behavior, systemd timers, scheduled backups and offsite copies, real Telegram/NVD requests, production restore, image build of `1.1.3`, production database revision or migration to `0019_assessment_state_receipts`, backup/restore with the 24-table verifier, or live local database backup/restore. These require owner access/approval and separate validation.

### Release `1.1.4` build and verification (2026-12-24, local only)

Repository state: application version bumped `1.1.3` → `1.1.4` in `src/security_agent/__init__.py` (single source of truth; packaging metadata and `security-agent --version` derive from it, guarded by `tests/unit/test_version.py`). The repository `compose.production.yaml` pin was updated to `security-agent:1.1.4` with owner approval (drift-guard requirement); the local `compose.yaml` remains `security-agent:local`; the Compose file on the production VPS was NOT touched. Release contents: Assessment Policy v3 with the selection-only NVD alias `nvd-f5-nginx-open-source` (`f5:nginx_open_source → nginx`, ruleset `selection-aliases-nvd-v1`); NVD stays non-voting `CONTEXTUAL_EVIDENCE`; raw Claim fields preserved; all other F5 NGINX products excluded. No migration (head remains `0019_assessment_state_receipts`) and no dependency change (`constraints.txt` untouched).

Local checks and build (macOS, Docker 29.10.2, buildx desktop-linux):

- Full test suite: `.venv/bin/python -m pytest tests/ -q` — `3047 passed in 88.82s` (2026-12-24; includes the version drift-guard test with the updated pin).
- Image build: `docker build --platform linux/amd64 -t security-agent:1.1.4 .` succeeded; installed wheel `security_agent-1.1.4-py3-none-any.whl`.
- Image identity: `sha256:53adb59563798063c09510fd4c3e866319aad1d2d7d6bbf6855bb15576c1f5bf`, `linux/amd64`, size 56,739,334 bytes, `User=10001:10001`, entrypoint `/usr/local/bin/entrypoint.sh`, created 2026-12-23T23:02:13Z.
- Image content verification (safe one-shot containers with a disposable placeholder secret file, no production volumes, no sync/assessment/notification, no network calls to providers):
  - CLI `--version` inside the image printed `security-agent 1.1.4` (exit 0).
  - `importlib.metadata` version `1.1.4` equals runtime `__version__`; exactly one `security_agent-1.1.4.dist-info` (no stale installed package).
  - `PRODUCTION_POLICY_VERSION == "assessment-production-v3"`, `SELECTION_ALIAS_RULESET_VERSION == "selection-aliases-nvd-v1"`, exactly one alias rule `('nvd-f5-nginx-open-source', 'nvd', 'f5', 'nginx_open_source', 'nginx')`.
  - Packaged migrations end at `0019_assessment_state_receipts`; no `src/` leaked into `/app`; runtime user `uid=10001(security-agent)`.
- Not performed: `docker save`/transfer/`docker load` on any VPS, production Compose pin change, deployment, production DB access, migrations, sync, assessment or notification delivery. The image exists only on the build host.
- Local observations: a `linux/amd64` `security-agent:1.1.3` image (built 2026-12-22T13:18Z) and `security-agent:local` remain present locally; the `1.1.3` image timestamp coincides with the `1.1.3`-engine Assessment rows in the local production DB copy (2026-12-22…23), but the actually deployed production image remains unverified. Cosmetic: `/app` retains a setuptools `build/` metadata directory (no secrets, no DB); a future Dockerfile cleanup could remove it.

### Release `1.1.5` build and verification (2026-12-26, local only)

Repository state: application version bumped `1.1.4` → `1.1.5` in `src/security_agent/__init__.py` (single source of truth; packaging metadata and `security-agent --version` derive from it, guarded by `tests/unit/test_version.py`). The repository `compose.production.yaml` pin was updated to `security-agent:1.1.5` with owner approval; the local `compose.yaml` remains `security-agent:local`; the Compose file on the production VPS was NOT touched. Release contents: read-only `assessments list`, read-only `notify health`, per-message `notify run` results with terminal-failure exit codes, safe dispatcher failure warnings and `httpx`/`httpcore` log suppression in the notify path, on top of the `1.1.4` Assessment Policy v3 contents. No migration (head remains `0019_assessment_state_receipts`) and no dependency change (`constraints.txt` untouched).

Local checks and build (macOS, Docker 29.10.2, buildx desktop-linux):

- Version drift guard: `.venv/bin/python -m pytest tests/unit/test_version.py -q` — `3 passed` (application `__version__` matches the production Compose pin).
- Full test suite: `.venv/bin/python -m pytest tests/ -q` — `3097 passed in 89.77s` (2026-12-26; includes the updated version drift-guard test with the `1.1.5` pin).
- Image build: `docker build --platform linux/amd64 -t security-agent:1.1.5 .` succeeded; installed wheel `security_agent-1.1.5-py3-none-any.whl` (329,410 bytes).
- Image identity: `sha256:72ab5f60715ba1d4f1b20d7797a6483ba01adbb4cfff82dd4ed7adae8485554d`, `linux/amd64`, size 56,778,004 bytes, `User=10001:10001`, entrypoint `/usr/local/bin/entrypoint.sh`, created 2026-12-26T08:58:59.542798834Z.
- Image content verification (safe one-shot containers with a disposable placeholder secret file, no production volumes, no sync/assessment/notification, no network calls to providers):
  - CLI `--version` inside the image printed `security-agent 1.1.5` (exit 0) in a read-only container with a 64 MB `/tmp` tmpfs.
  - `importlib.metadata` version `1.1.5` equals runtime `__version__`; exactly one `security_agent-1.1.5.dist-info` (no stale installed package).
  - `PRODUCTION_POLICY_VERSION == "assessment-production-v3"`, `SELECTION_ALIAS_RULESET_VERSION == "selection-aliases-nvd-v1"`, exactly one alias rule `ClaimSelectionAliasRule(rule_id='nvd-f5-nginx-open-source', source_code='nvd', vendor='f5', product='nginx_open_source', canonical_product='nginx')`.
  - Packaged migrations end at `0019_assessment_state_receipts`; no `src/` leaked into `/app`; runtime user `uid=10001(security-agent)`.
- Not performed: `docker save`/transfer/`docker load` on any VPS, production Compose pin change, deployment, production DB access, migrations, sync, assessment or notification delivery. The image exists only on the build host.
- Local observations: `security-agent:1.1.4` (`sha256:53adb5956379...`, built 2026-12-24) and `security-agent:local` remain present locally as rollback/dev images; the actually deployed production image remains unverified. Cosmetic: `/app` retains a setuptools `build/` metadata directory (no secrets, no DB).

## 20. Remaining risks and operational checklist

- Secret-file validation remains application-value-agnostic: the entrypoint checks file existence/type/readability and restricted syntax, but does not inspect or validate setting values and does not require optional NVD/Telegram values. Verify each deployment's secret file with `check-config` and the invoked command's CLI validation; an owner-only secret file using shell syntax (such as `export`, quotes or expansion) is intentionally rejected.
- The historical local validation image was `linux/arm64`; build for the VPS platform and verify before loading.
- Local development Compose (`compose.yaml`) uses the `security-agent:local` tag; production (`compose.production.yaml` in this repository) pins the current release `security-agent:1.1.5`, distinct from the `1.1.4` image and the previously verified production image retained for rollback. Keep the previous images for rollback and never deploy `latest`; review the Outbox v1/v2 duplicate-notification risk in Section 16 before rolling back after `1.1.4` or `1.1.5` has written v2 events.
- No wall-clock performance improvement has been measured for the default-on prefilter, and no speedup is claimed. The first successful `1.1.5` run is expected to refresh stale receipts once with conservative successor Assessments because the semantics identity digest includes the application version (and for pre-`1.1.4` state, the prior-policy-version heads); historical receipts remain unchanged.
- Containerized `inventory discover` is not host inventory (Section 11); keep manual VPS inventory until the host mechanism is approved.
- Never copy a live SQLite file; use the documented backup API and verify before relying on a backup. Restore only through a separate verified copy and preserve the original.
- Never use systemd status/automation claims until timers actually exist and are verified; no deployment or recovery has yet occurred on production.
- The notification delivery timer units are repository files covered by a static unit-file test; they have not been checked with `systemd-analyze verify` or installed on a VPS. The dedicated `security-agent` user's `docker` group membership is root-equivalent; the no-login account limits only the account surface, not Docker privileges.
