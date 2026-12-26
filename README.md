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

Version `1.1.5` is the current release: it adds operator inspection
(`assessments list`, read-only `notify health`) and safe notification
diagnostics to the `1.1.4` contents (Assessment Policy v3 with the NVD
selection alias `f5:nginx_open_source → nginx`; see
[CHANGELOG.md](CHANGELOG.md)). Its image `security-agent:1.1.5` was built
locally for `linux/amd64` and verified, but it **has not been deployed**: the
production Compose file on the VPS is not updated by this repository change.
The owner reports that production currently runs `1.1.2`; that report is not
independently verified (a local production DB copy shows Assessment rows
written by `1.1.3` code on 2026-12-22…23), and the production database
revision is not verified — do not assume `0019_assessment_state_receipts` has
been applied. The repository `compose.production.yaml` pins
`security-agent:1.1.5`, while the local `compose.yaml` remains
`security-agent:local`. Keep the previous verified images for rollback if
needed, noting the Outbox v1/v2 duplicate-notification rollback risk described
in [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

Implemented in the current source tree:

- Migrations `0017_page_error_full_snapshot`,
  `0018_sync_recovery_audit` and `0019_assessment_state_receipts`.
- The scheduled Ubuntu OVAL page-error lifecycle (retry cooldown and
  `needs_review` escalation) and the operator Recovery CLI
  (`security-agent recovery show/retry/abandon`, restricted to
  `ubuntu_oval_cve_resolute`).
- Assessment state tracking, the conservative post-sync prefilter, the
  receipt-aware reuse/renewal gate and Outbox notification identity v2. The
  prefilter is enabled by default since Stage 5; explicit
  `SECURITY_AGENT_ASSESSMENT_PREFILTER_ENABLED=false` restores Stage 2 shadow
  validation and the full Assessment path. The first successful run of a new
  build is expected to refresh stale receipts once with successor
  Assessments.
- Assessment Policy v3: the NVD selection alias `f5:nginx_open_source →
  nginx` (selection-only, raw Claim fields preserved, NVD stays
  non-voting contextual evidence); see [CHANGELOG.md](CHANGELOG.md).
- Consistent SQLite backup and verification
  (`security-agent backup run` / `backup verify`).
- The Ubuntu OVAL sync CLI (`security-agent sync ubuntu_oval`).
- Read-only `assessments list` inspection and read-only Outbox
  `notify health`; `notify run` per-message results with safe failure
  warnings and terminal-failure exit codes.

Not enabled or not deployed:

- The `ubuntu_oval_cve_resolute` source is registered but **disabled by
  default**; enabling sources is an explicit operator action.
- The `1.1.5` container image has been built locally (`linux/amd64`) and
  verified but **has not been deployed**; the production VPS Compose pin is
  not updated by this repository change.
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