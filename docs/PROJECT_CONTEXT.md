# Project Context

Personal defensive tool: monitors official vulnerability sources, correlates them with a manually maintained inventory of the owner's VPS, assesses potential applicability, notifies via Telegram. Not for exploitation, scanning third-party systems or bypassing protections.

## MVP scope

- Limited set of official sources ([SOURCES.md](SOURCES.md)).
- Manual inventory via CLI. Required: OS (distribution, release/version, package/kernel facts if needed) and Nginx (installed package version and its source; upstream version separately when known). Other components only after approval.
- Explainable assessment with evidence and explicit uncertainty.
- Telegram delivery with retries (at-least-once).

Out of MVP: automated inventory (Stage 6), full Nginx config audit (possible future scope), exploitation/PoC, scanning, automatic remediation or VPS config changes, microservices/brokers/k8s, mandatory Docker for local development/tests, web panel. Docker Engine + Compose is the approved VPS deployment path (see [DEPLOYMENT.md](DEPLOYMENT.md)). Any scope expansion needs a separate decision.

## Stack

Modular monolith · Python >= 3.11 · `httpx` · SQLAlchemy 2 + Alembic · SQLite (`DELETE` journal mode) · Pydantic (planned, not a dependency yet) · CLI · Docker Engine + Compose one-shot containers (approved VPS deployment path; no daemon) · Systemd Timer (Telegram delivery timer units in `systemd/`, not installed on any VPS; other scheduling not implemented) · Telegram Bot API (`notify run`, settings via env) · pytest.

Local development and tests run directly in the Python environment; Docker is not required for local tests. Deployment architecture and runbook: [DEPLOYMENT.md](DEPLOYMENT.md).

## Testing policy

The default test suite is deterministic and offline: no real LLM provider calls and no paid model tokens. Unit and integration tests mock, fake or stub LLM interactions; default `pytest` and CI need no provider keys. Real-provider LLM evaluation is a separate, manual opt-in target with explicit provider configuration; it never runs automatically in CI or default commands and can consume paid tokens. Mandatory rules: [AGENTS.md](../AGENTS.md).

## Flow

Scheduled CLI → collectors → source records/revisions with provenance → Vulnerability Intelligence (vulnerabilities + Affected Product claims) → Assessment against manual inventory (incl. distro advisories/backports) → events + Outbox → Telegram delivery (`notify run`; optional host systemd timer units in `systemd/`).

## Modules

| Module | Responsibility |
|---|---|
| `collectors` | Fetch one page from one source. Stateless: no DB, `SourceRun` or scheduling. |
| `sources` | Registry, append-only records/revisions, run/status history. |
| `sync` | `SyncScheduler`, `SyncEngine`, lease/fencing, sessions, windows, checkpoints, page errors, operator recovery (`recovery` CLI with audit). |
| `vulnerability` | Correlation to vulnerabilities; Affected Product claim extraction. |
| `assessment` | Claim selection, product/version matching, evaluation, evidence, persistence. |
| `inventory` | Manual inventory and snapshots. |
| `application` | Composition root for source runs. |
| `config` | Settings and `SyncPolicy` from env vars. |
| `backup` | Consistent SQLite backup via the Online Backup API: read-only source, `.partial` + verified atomic publish, UTC names, `0600`/`0700` permissions, SHA-256, newest-7 retention scoped to the exact filename pattern. Restore remains manual. |
| `cli` | Sync, inventory, sources, config validation, DB migrations, backups. |
| `outbox` | Outbox storage: idempotent append per `(event_key, channel)`, claim of due messages, delivery-state transitions, read helpers, stale-claim recovery. |
| `assessment notification integration` | Application-level service connecting Assessment persistence, notification event generation, payload serialization and Outbox append inside one caller-owned transaction; wired into the `assess` CLI (Ubuntu-scope runner), not into Sync Engine. |
| `events` | Notification event generation from Assessment results: one event per `affected`/`needs_review` Assessment, versioned key. No persistence. |
| `notifications` | Strict versioned payload encoding, plain-text formatting (4096-character limit, missing values explicit), Telegram Bot API notifier with conservative error classification, bounded dispatcher with retry/backoff/jitter and stale-claim recovery. Triggered by `notify run` (one-shot; optional host systemd delivery timer units in `systemd/`); no daemon. |

## Doc map

| Need | Read |
|---|---|
| Current state, next task, open decisions | [PROJECT_STATUS.md](PROJECT_STATUS.md) |
| Release contents and notable changes per version | [CHANGELOG.md](../CHANGELOG.md) |
| Data model, applicability rules, events, Outbox architecture | [ARCHITECTURE.md](ARCHITECTURE.md) |
| Deployment, image build/save/load, backup/restore, rollback | [DEPLOYMENT.md](DEPLOYMENT.md) |
| A specific source, record storage, provenance | [SOURCES.md](SOURCES.md) |
| Scheduler/Engine, sessions, checkpoints, sync errors | [SYNC_ENGINE.md](SYNC_ENGINE.md) |
| Network, secrets, logging, untrusted data | [SECURITY_MODEL.md](SECURITY_MODEL.md) |
| Stage goals and completion criteria | [ROADMAP.md](ROADMAP.md) |
