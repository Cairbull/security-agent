# Security Agent

Personal defensive security monitoring application. Security Agent collects
vulnerability advisories from configured official sources, correlates
vulnerability information against a manually maintained inventory of the
owner's servers, assesses applicability to that inventory, and supports
Telegram notifications for assessment findings.

It is a defensive tool only: it monitors published advisories. It does not
perform active vulnerability scanning, exploitation, or any attack against
third-party systems.

## Current implementation status

Version `1.1.2` is prepared in this repository but **has not been deployed**.
Production remains on migration `0016_inventory_codename`.

Implemented in the current source tree:

- Migrations `0017_page_error_full_snapshot` and
  `0018_sync_recovery_audit`.
- The scheduled Ubuntu OVAL page-error lifecycle (retry cooldown and
  `needs_review` escalation) and the operator Recovery CLI
  (`security-agent recovery show/retry/abandon`, restricted to
  `ubuntu_oval_cve_resolute`).
- Consistent SQLite backup and verification
  (`security-agent backup run` / `backup verify`).
- The Ubuntu OVAL sync CLI (`security-agent sync ubuntu_oval`).

Not enabled or not deployed:

- The `ubuntu_oval_cve_resolute` source is registered but **disabled by
  default**; enabling sources is an explicit operator action.
- The `1.1.2` container image has not been built or deployed.
- Backup scheduling/cadence, offsite copies, RPO/RTO decisions and systemd
  timers beyond the in-repo Telegram delivery units remain open.

Authoritative release contents and open decisions: [CHANGELOG.md](CHANGELOG.md)
and [docs/PROJECT_STATUS.md](docs/PROJECT_STATUS.md).

## Requirements

- Python >= 3.11
- SQLite (the application uses `DELETE` journal mode only)
- Runtime dependencies: Alembic, httpx, SQLAlchemy

## Installation

Install from source with the verified dependency closure recorded in
[constraints.txt](constraints.txt):

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -c constraints.txt .
```

This provides the `security-agent` console command. For development and the
offline test suite, install the optional `dev` extra (pytest):

```bash
pip install -c constraints.txt ".[dev]"
```

## Configuration

The application is configured through environment variables; see
[.env.example](.env.example) for the supported variables (no real secrets
belong in the repository):

- `SECURITY_AGENT_DATABASE_PATH` — path to the SQLite database (required for
  normal CLI operation).
- Optional provider credentials (for example `NVD_API_KEY`).
- Optional notification credentials (`TELEGRAM_BOT_TOKEN`,
  `TELEGRAM_CHAT_ID`).
- Sync-policy intervals and overlap settings.

Production loads secrets from an owner-protected file outside the repository;
see [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

## Database initialization

Schema migrations are explicit operator commands; they are never applied
automatically at application startup:

```bash
security-agent db upgrade --database <path> --yes
```

## Basic CLI examples

```bash
security-agent --version
security-agent --help
security-agent check-config
security-agent sources list
security-agent sync nvd            # also: cisa_kev, nginx_security, ubuntu_oval
security-agent inventory show
security-agent assess --cve-id <CVE_ID>
security-agent recovery show ubuntu_oval_cve_resolute
security-agent backup run          # requires SECURITY_AGENT_DATABASE_PATH
security-agent backup verify <path>
security-agent notify run
```

`sync` accepts `--until-complete` and `--max-runs N`; `assess` requires either
`--vulnerability-id` or `--cve-id`; `notify run` accepts `--dry-run` and
`--limit N`.

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — data model, assessment and
  notification architecture.
- [docs/SYNC_ENGINE.md](docs/SYNC_ENGINE.md) — scheduler and sync engine,
  sessions, checkpoints, page errors and recovery.
- [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) — deployment runbook: image
  build/save/load, backup/restore and rollback.
- [docs/PROJECT_STATUS.md](docs/PROJECT_STATUS.md) — current state, open
  decisions and next tasks.
- [docs/PROJECT_CONTEXT.md](docs/PROJECT_CONTEXT.md) — scope, stack and the
  documentation map.
- [CHANGELOG.md](CHANGELOG.md) — release contents per version.