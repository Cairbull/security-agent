# Roadmap

Preparation, then seven sequential stages; advance only after completion criteria are met. Current status: [PROJECT_STATUS.md](PROJECT_STATUS.md). Out of scope: [PROJECT_CONTEXT.md](PROJECT_CONTEXT.md).

## Phase 0 — Research and MVP decisions

Fill Source Registry (NVD, KEV, NGINX, distro advisories): formats, IDs, updates, history, rate limits, attribution, affected-version quality. Inventory: OS + Nginx required, others only after approval. Select Linux distro for package advisories. Define inventory fields, provenance, evidence, statuses, upstream/vendor conflict rules. Fix HTTP/security limits and Outbox/SQLite/backup scenarios.

**Done when:** each MVP source has a confirmed official interface and stable ID or is deferred; distro choice recorded; unknowns not presented as facts.

## Stage 1 — Core, SQLite, manual inventory CLI

Skeleton, config, safe logging; schema for Source, records/revisions, Advisory, Vulnerability, claims, provenance, Asset, InventorySnapshot, Component; inventory add/view/update CLI; migrations; no secrets in Git.

**Done when:** repeated input creates no duplicates; package and upstream versions stored separately; snapshot shows time and completeness; migrations pass on a temp DB.

## Stage 2 — Collectors and normalization

Collectors only for approved sources (NVD, KEV, NGINX on the shared Sync Engine); validate responses, timeouts, redirects, size, rate limits, pagination; store record/revision with source dates and fetch time; checkpoint only after a full segment; normalize Advisory/Vulnerability and claims.

**Done when:** reruns create no duplicates; failures don't advance checkpoint; record changes detected; tests use fixtures/mock HTTP.

## Stage 3 — Vulnerability Intelligence — completed

NVD, KEV, NGINX sources; correlation to confirmed IDs; Affected Products extraction for supported formats; persistence tied to revision; integration in Sync Engine. Claims are source statements, not applicability.

## Stage 4 — Vulnerability Assessment & Evidence

Product/version matching per source, platform, version format; Evidence and basis for all four statuses; distro advisories and backports for Nginx/OS; events for new/changed vulnerabilities and affected components; change-significance rules.

**Done when:** unknown version, incomplete inventory or unresolved conflict never yields `not_affected`; fixtures cover range boundaries, package versions, backport uncertainty.

## Stage 5 — Telegram and Outbox

Safe escaping; notifier; transactional Outbox; bounded retries, backoff, jitter, permanent errors, idempotency keys; mock/dry-run.

Completed (Stage 5.1–5.4): Outbox storage — migration `0014_outbox` (`outbox_message`), `OutboxMessage` model, `OutboxStore` (`append`, `claim_due`, delivery-state transitions, manual `requeue`, read helpers and stale-claim recovery), caller-owned transaction contract, tests. Notification events — one immutable event per Assessment, only `affected`/`needs_review`, versioned key from vulnerability, snapshot, status and input fingerprint. Formatting — plain text, required content, explicit missing values, 4096-character limit with rejection instead of truncation. Assessment-to-Outbox integration — `AssessmentNotificationIntegration.persist` persists an Assessment, generates the existing event, serializes payload schema v1 and appends the Outbox record in the same caller-owned physical SQLite transaction; wired into the `assess` CLI (Ubuntu-scope runner), not into Sync Engine. Delivery — `TelegramNotifier` via Bot API `sendMessage` (explicit timeouts, validated responses, `message_id` as external ID, token-safe error codes); strict versioned payload encoding; `NotificationDispatcher.run_once` batch loop (HTTP outside transactions, short result transactions, 5 attempts, 30s→30min exponential backoff with additive jitter, `retry_after` honoured, exhausted retries park as `uncertain`); expired `sending` claims recovered to `uncertain`, never resent; `notify run|list|show|retry` CLI with `--dry-run`; Telegram settings from `TELEGRAM_BOT_TOKEN`/`TELEGRAM_CHAT_ID` env vars.

Open: global `NEW_VULNERABILITY`/`VULNERABILITY_UPDATED` events and significance rules; priority-based selection; background scheduling (Systemd Timer wiring); safe escaping (plain-text formatting is currently used); wiring the Assessment-to-Outbox integration into Sync Engine runtime workflows.

**Done when:** tests show recovery after transient error and possible repeat after uncertain result (verified for delivery); reruns create no duplicate local messages (verified); no real Telegram messages in tests (verified); generated Assessment events persist into the Outbox in the same caller-owned transaction (verified). Runtime workflow wiring is separate and remains pending.

## Stage 6 — Automated VPS inventory

Approve mechanism, VPS, permissions, boundaries first; read-only least-privilege package/OS facts; snapshot time, completeness, source; rerun Assessment on inventory change.

**Done when:** incomplete/stale snapshot visible; collection changes nothing; uncertain versions/backports stay `unknown`/`needs_review`.

## Stage 7 — Operations and recovery (started)

Systemd Timer with overlap protection; status/health summary (collectors, inventory, assessments, Outbox); SQLite backup/restore, permissions, retention, RPO/RTO; ops instructions.

Started — local deployment readiness (2026-12-15, not production deployment): Docker Engine + Compose one-shot deployment path approved and validated locally (image build, rendered Compose limits/isolation, `docker save`/`load`, CLI smoke); consistent SQLite backup/verification/restore/promotion procedure and image vs post-migration rollback documented in [DEPLOYMENT.md](DEPLOYMENT.md); entrypoint hardening implemented and tested — fail-fast checks for missing/unreadable/directory/symlink/non-regular secret paths and a restricted `KEY=VALUE` parser without shell sourcing, with redacted diagnostics and focused/full/Docker smoke validation. Backup CLI implemented (2026-12-16): `backup run` performs a read-only consistent backup, verifies it and prunes to the newest 7; `backup verify` runs the documented checks; restore remains manual. Remaining: sync/assessment/backup systemd timers (the Telegram delivery units `security-agent-notify.service`/`.timer` are implemented in-repo with a 5-minute schedule, a dedicated no-login system user in the `docker` group and a `flock` overlap lock shared with manual runs, but are not installed on any VPS), status/health summary, page-error recording and recovery for sources other than `ubuntu_oval_cve_resolute` (the Ubuntu OVAL page-error lifecycle and the `recovery show/retry/abandon` CLI with audit are implemented), scheduled/offsite backups and RPO/RTO, production image tag convention, host layout/provisioning, host inventory discovery mechanism, VPS production verification.

**Done when:** parallel runs don't corrupt state; backup restored and verified on a separate copy; errors and stale data detectable.
