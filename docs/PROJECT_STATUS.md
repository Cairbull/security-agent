# Project Status

Verified against the working tree on 2026-12-11. Single home for implementation status and open decisions. Stage definitions: [ROADMAP.md](ROADMAP.md).

## Stages

| Stage | Status | Note |
|---|---|---|
| 0. Research | Partial | NVD, CISA KEV, NGINX decided; distro source and target distro open. |
| 1. Core, SQLite, inventory CLI | Implemented, not marked complete | Migrations `0001`–`0004`, inventory models/store, `inventory` CLI. |
| 2. Collectors | Implemented, not marked complete | NVD, KEV, NGINX collectors; record/revision storage; mocked tests. |
| 3. Vulnerability Intelligence | Completed | Correlation and claims wired into sync. |
| 4. Assessment & Evidence | **Active**, in progress | Domain modules, persistence, migration `0013` exist; not wired into CLI or Sync Engine; no runtime verdicts. |
| 5. Telegram & Outbox | **Started**, in progress | Outbox storage, event generation, formatting, Assessment-to-Outbox integration, Telegram delivery with retry/backoff/stale recovery and `notify` CLI implemented; integration is not connected to Sync Engine or CLI. |
| 6. Automated inventory | Not started | Access mechanism undecided. |
| 7. Operations | Not started | No Systemd, recovery CLI, backup/restore. |

**Next task:** integrate existing assessment modules into runtime and meet Stage 4 criteria. Needs an explicit implementation decision; this file does not authorize it.

## Established policies

- LLM testing (established 2026-12-12): default tests and CI never call real LLM providers or spend paid tokens; unit and integration tests mock, fake or stub LLM interactions. LLM evaluation tests are separate, manual opt-in only, require explicit provider configuration and can consume paid tokens. Mandatory rules: [AGENTS.md](../AGENTS.md); concise policy: [PROJECT_CONTEXT.md](PROJECT_CONTEXT.md); testing boundary: [ARCHITECTURE.md](ARCHITECTURE.md).

## Implemented facts

- Migrations `0001`–`0014` present (presence ≠ applied to every DB).
- Registry seeds `nvd`, `cisa_kev`, `nginx_security` disabled, `never_run`.
- NVD sessions: initial/incremental/reconciliation; KEV and NGINX: full snapshots.
- Page-error identity, retry and `needs_review` enforcement exist; operator recovery CLI does not.
- Assessment modules: claim selection, claim context, NVD condition input, product evaluation input, condition/product/version evaluation, aggregation, policy, evidence DTOs, read transactions, persistence. The Assessment-to-Outbox integration imports Assessment persistence and DTOs; event generation imports `AssessmentData`.
- `AffectedProductClaim` rows are source statements, not verdicts.
- Outbox storage: migration `0014_outbox` (`outbox_message`), `OutboxMessage` model and `OutboxStore` with `append`, `get_by_id`, `claim_due`, `mark_delivered`, `schedule_retry`, `mark_permanent`, `mark_uncertain`, `requeue`. States: `pending`, `sending`, `delivered`, `failed_permanent`, `uncertain`; writes require a caller-owned physical SQLite transaction. Covered by `tests/integration/test_outbox_migration.py` and `test_outbox_store.py` (71 tests).
- Notification events: `events` module builds one immutable `NotificationEvent` per Assessment, only for `affected` and `needs_review`. Event key is versioned: `assessment-notification:v1:<vulnerability_id>:<snapshot_id>:<status>:<input_fingerprint>`. CVE ID, source and Inventory Snapshot time are optional because the Assessment contract does not carry them. Global vulnerability events are deferred.
- Notification formatting: `notifications/formatting.py` renders plain text only, includes CVE, status, reason, summary, source, snapshot time and evaluation time, shows missing optional values as `unknown`, accepts exactly 4096 characters and rejects longer messages without truncation.
- Outbox payload contract: `notifications/payload.py` serializes/deserializes `NotificationEvent` as Outbox `payload_json` under `PAYLOAD_SCHEMA_VERSION = 1`; encoding and decoding validate required/unknown keys strictly, so an unreadable payload is a permanent delivery failure, not a crash.
- Telegram delivery: `notifications/telegram.py` (`TelegramNotifier`) calls Bot API `sendMessage` through the existing `httpx`, with explicit connect/read/write/pool timeouts, `disable_web_page_preview`, and stores `message_id` as `external_id`. It classifies 429 (retryable, honours `retry_after`), 5xx (retryable), connect/pool failure (retryable), read/write timeout or post-connect transport failure (uncertain), 4xx (permanent) and malformed/unexpected 2xx bodies (uncertain). The bot token is part of the URL, so token, URL and `httpx` exception text are never logged or printed.
- Notification dispatcher: `notifications/dispatcher.py` (`NotificationDispatcher.run_once`, `DispatchPolicy`) recovers stale `sending` claims, claims one due batch, renders/HTTP outside DB transactions and records each result in its own short `BEGIN IMMEDIATE` transaction. Defaults: batch 10, max 5 attempts, 30s base delay, 30min cap, 900s claim timeout. Retry delay is `min(30 * 2^(attempts-1), 1800)` plus up to 10% additive jitter, or `retry_after` from Telegram. Exhausted retries and unexpected notifier exceptions park as `uncertain`; `failed_permanent` and `uncertain` are never retried automatically.
- Assessment-to-Outbox integration: `assessment_notification_integration.py` (`AssessmentNotificationIntegration.persist`) persists an `AssessmentDraft`, generates the existing `NotificationEvent` from the persisted input fingerprint, serializes it with payload schema v1 and appends it to the same caller-owned physical SQLite transaction. `affected` and `needs_review` create an Outbox record; `not_affected` and `unknown` do not. Optional CVE, source and Inventory Snapshot time are passed through unchanged. The service is not connected to Sync Engine or CLI and is not a runtime Orchestrator.
- Stale claims: `OutboxStore.recover_expired_sending` parks `sending` rows whose `claimed_at` is older than the claim timeout as `uncertain` with `claim_expired`. Expired claims are never blindly resent; recovery is the explicit `notify retry`.
- Notification CLI: `notify run` (deliver one batch), `notify run --dry-run` (list and format due messages without HTTP or DB mutation; works without Telegram settings), `notify list [--status] [--limit]`, `notify show <id>`, `notify retry <id>` (manual `requeue` from `uncertain`/`failed_permanent`). `notify run` returns `2` when Telegram settings are absent or invalid.
- Telegram settings: `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` read from env by `Settings.from_env`; empty values are treated as unset and the token is never echoed.
- Test suite: `1854 passed`. Stage 5.3–5.4 coverage uses `httpx.MockTransport`, a fake clock/notifier, a fake `TelegramNotifier`, temporary migrated SQLite databases and an injected failing Outbox stub; no real Telegram or network calls.

Not implemented: runtime assessment integration (Stage 4); global `NEW_VULNERABILITY`/`VULNERABILITY_UPDATED` event generation and significance rules; priority-based Outbox selection; background sender/daemon and Systemd Timer wiring; automated inventory; recovery CLI and full page-error lifecycle; distro advisory collector; backup/restore; passing NVD `totalResults` to Notification Service. `.env.example` does not list the Telegram variables yet. The Assessment-to-Outbox integration is implemented but intentionally not connected to Sync Engine or CLI.

## Open decisions

- Assessment/scope: target Linux distribution; inventory components beyond OS/Nginx; sources beyond NVD/KEV/NGINX (distro, Joomla, PHP, MySQL, MariaDB).
- Sync: NVD boundary inclusivity/precision (experiment: both inclusive; not officially confirmed); reconciliation frequency; NVD rate limits, API-key policy, safe pace; whether NVD has stable ordering/snapshot pagination; `session_id`/audit fields in `SourceRun` (MVP reads them from `active_sync_session`); how recovery identifies a page that can't produce a next cursor without silently resetting its counter.
- Ops/security: deployment layout (OS, user, dirs, units); backup retention, RPO/RTO; secret delivery; IP/private-network policy; read-only least-privilege access for automated inventory.

## Known contradictions (recorded, not resolved)

1. Stage 4: ROADMAP not complete and ARCHITECTURE says not implemented, yet substantial assessment code exists unintegrated. Accurate: "building blocks exist; no production pipeline".
2. `.env.example` says `SyncPolicy` changes "do not yet alter the current Engine", but `Settings.from_env()` builds it and `application.py` passes it to Scheduler and `run_source_sync()`. Comment looks stale.
3. Stages 1–2 implemented but lack an explicit completion mark in ROADMAP.
4. Page-error lifecycle: partial (see Implemented facts).
