# Changelog

Notable changes to Security Agent. This file records release contents, not
deployment status: whether anything has been deployed, and which operations
decisions are still open, stays in [docs/PROJECT_STATUS.md](docs/PROJECT_STATUS.md)
and [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

## [1.0.0] — release preparation, not yet released

Prepared 2026-12-16. This entry describes what the repository contains at
version `1.0.0`; no production deployment has occurred.

### Versioning and packaging

- `src/security_agent/__init__.py` is the single source of truth for the
  application version (`__version__ = "1.0.0"`).
- `pyproject.toml` derives the package version from that value
  (`dynamic = ["version"]` with `[tool.setuptools.dynamic] version = {attr =
  "security_agent.__version__"}`), so installed package metadata and
  `security-agent --version` cannot diverge.
- Production image tag convention: `security-agent:<version>`, currently
  `security-agent:1.0.0`. `latest` is never used. The local development tag
  `security-agent:local` in `compose.yaml` is unchanged.
- `compose.production.yaml` added as a standalone production Compose file with
  the approved host paths (`/opt/security-agent`, `/var/lib/security-agent`,
  `/etc/security-agent/security-agent.env`), read-only root filesystem,
  768 MB / 1.5 CPU / 256 PID limits, no restart and no published ports.

### Included capabilities

Verified against `docs/PROJECT_STATUS.md` and the CLI on 2026-12-16:

- **CLI** (`security-agent`): `--version`, `check-config`,
  `sources {list,show,enable,disable,status,history}`,
  `sync {nvd,cisa_kev,nginx_security}`, `inventory
  {set-os,set-nginx,discover,show,history}`, `assess`, `db upgrade`,
  `notify {run,list,show,retry}`.
- **Storage**: SQLite with Alembic migrations `0001`–`0016`; append-only source
  records and revisions with provenance; inventory snapshots and sealing; sync
  leases and sessions; outbox.
- **Collectors**: NVD (initial, incremental and reconciliation sessions), CISA
  KEV and NGINX Security Advisories (full snapshots), Ubuntu OVAL for Ubuntu
  26.04 (resolute).
- **Vulnerability intelligence**: correlation of source records to
  `Vulnerability` identifiers and affected product claims, including dpkg
  version ranges and NVD CPE claims carried as contextual evidence.
- **Assessment**: Ubuntu-scope policy v2 pipeline — claim selection (with
  ecosystem scoping), condition/product/version evaluation, aggregation,
  negative guard, fingerprint skip gate, evidence and persistence; available
  through `assess` and the post-sync phase after terminal source syncs.
- **Notifications**: assessment event generation, versioned payloads,
  plain-text formatting, outbox persistence, and Telegram delivery with
  bounded retries/backoff and stale-claim recovery via `notify run`.
- **Inventory discovery**: allowlisted, timeout-bounded read-only command
  runner with 64 KiB stream caps; os-release and status-aware nginx parsers;
  `inventory discover` persisting provenance; nullable OS codename schema
  (migration `0016`).
- **Deployment**: container image running as UID/GID `10001:10001` with a
  read-only root filesystem; entrypoint that requires a readable regular
  `/run/secrets/security-agent.env`, parses restricted `KEY=VALUE` lines
  without shell evaluation, and fails closed on malformed input; local
  build/validation record, image save/load, SQLite backup/verify/restore and
  rollback runbook in [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

### Known limitations at this release

- Stage 4 remains active: KEV/NGINX runtime assessment wiring, scheduler-driven
  assessment runs, and NVD alias rules, the CPE interpretation rule and
  comparator, and NVD condition-tree evaluation are not complete.
- No `security-agent sync ubuntu-oval` subcommand; Ubuntu OVAL sync runs only
  through the scheduler/engine paths.
- Stage 6 is partial: no approved VPS access mechanism and no automated or
  scheduled discovery runs; containerized `inventory discover` observes the
  container, not the host.
- Stage 7 is partial: systemd timers, status/health summary, recovery CLI,
  backup scheduling/retention/offsite and RPO/RTO are not implemented.
- No production backup, restore, migration or deployment has been performed.

### Not confirmed

These are open and must not be assumed from this changelog:

- VPS architecture/platform match with any built image.
- Docker Engine/Compose installation source on the VPS and BeAdmin capability
  for Compose or TAR image import.
- Host directory ownership provisioning method and preflight automation.
- Real Telegram/NVD requests, real secret handling and production restore
  procedures.
