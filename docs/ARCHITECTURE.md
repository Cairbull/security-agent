# Architecture

Canonical for data model, applicability rules, events, Outbox and deployment. Stack and modules: [PROJECT_CONTEXT.md](PROJECT_CONTEXT.md). Sync: [SYNC_ENGINE.md](SYNC_ENGINE.md). Record storage rules: [SOURCES.md](SOURCES.md). Status: [PROJECT_STATUS.md](PROJECT_STATUS.md).

## Events and notifications

Domain events (generation implemented only for `INFRASTRUCTURE_AFFECTED`; global events deferred):
- `NEW_VULNERABILITY` — new normalized vulnerability.
- `VULNERABILITY_UPDATED` — significant change to a vulnerability or its source claims.
- `INFRASTRUCTURE_AFFECTED` — Assessment found potential applicability to an inventory component.

Notification categories are chosen by notification policy, not event type; both share the CLI/Outbox/Telegram flow, no extra services:
- **Global Intelligence** — significant global changes (first two events), regardless of inventory. Deferred: the MVP does not notify on global vulnerability changes.
- **Infrastructure Alerts** — from `INFRASTRUCTURE_AFFECTED`; planned higher delivery/display priority, picked first from Outbox. Priority doesn't change event storage order or durability.

Agreed MVP notification scope (generation, formatting, Assessment-to-Outbox persistence and delivery implemented; runtime wiring pending): one notification per Assessment; only Assessments with status `affected` or `needs_review` notify.

Dedup by event key. A notification shows source, component, assessment basis and inventory time without over-exposing infrastructure.

## Logical data model

Concepts may share tables/relations if auditability and integrity hold.

- `Source` — owner, official address, format, limits.
- `SourceRecord` / `SourceRecordRevision` — record identity and append-only revision history (rules in SOURCES.md).
- `Advisory` — publication; many-to-many with Vulnerability.
- `Vulnerability` — CVE preferred as stable ID; advisories without CVE allowed.
- `AffectedProductClaim` — source statement on product, platform/distro, affected/fixed versions, referencing source and revision.
- `Asset` — authorized VPS.
- `InventorySnapshot` — manual snapshot: time, input method, completeness; OS and Nginx required.
- `Component` — OS, package or app in a snapshot. Package: name/ID, distro and version, installed package version, upstream version if known. Nginx values are never collapsed into one number.
- `Assessment` — Vulnerability × Component, status, computed time.
- `Evidence` — claims and inventory used, rule/comparison, explanation; conflicts retained.
- `CollectionRun` — source cycle result: completeness, checkpoint, time, classified error.
- `Event` / `OutboxMessage` — domain event and per-channel delivery state. `OutboxMessage` storage exists as `outbox_message`; event storage does not.

Claim history must show which source revision an Assessment used and why it changed. Full payload retention depends on source terms and audit needs; unknown limits are not assumed.

## Applicability and versions

- `affected` — reliable claims and inventory place the version/package in the affected range.
- `not_affected` — sufficient positive evidence; no match or missing data is not enough.
- `unknown` — version, platform, range or source quality prevents a conclusion.
- `needs_review` — conflicting sources, ambiguous package/backport, manual review needed.

Store basis and Evidence, not just status. Compare versions per product/source format; never lexical comparison or one parser for all.

For Nginx and OS packages use upstream and applicable distro advisories: distros backport fixes without changing upstream version. Without reliable data tying package ID and installed package version to vulnerable/fixed state → `unknown`/`needs_review`, never a verdict from the upstream number. Target distro is a Phase 0 decision.

## Idempotency and dedup

- Source record: source + stable ID; hash detects change.
- Vulnerability: CVE or other stable ID, keeping source advisory IDs.
- Claims and Assessments versioned so reruns create no false changes.
- Event key: `assessment-notification:v1:<vulnerability_id>:<inventory_snapshot_id>:<status>:<input_fingerprint>`; global event significance rules remain open.
- Reruns resume safely; checkpoint advances only after a batch is fully read and persisted.

## SQLite, scheduling, Outbox

SQLite fits a single-user MVP with limited concurrency. Timer/CLI prevent overlapping identical jobs; writes serialized; no network inside long transactions. Journal mode, lock timeout and process lock are verified on the target run model. Changing storage requires proven high concurrent writes.

Implemented: `AssessmentNotificationIntegration` saves the Assessment and, when the event generator returns an event, its Outbox row in one caller-owned physical SQLite transaction. There is still no separate Event table. The Outbox storage layer enforces the caller-owned transaction. Delivery is implemented as a bounded loop (`notify run`): transient errors retry with exponential backoff plus jitter; permanent errors stay visible. At-least-once: a repeat is possible if Telegram accepted a request before local ack; exactly-once is not promised.

### Outbox storage (implemented)

Migration `0014_outbox` adds one table, `outbox_message`:

- Identity: `event_key` + `channel`, unique together. A repeated append is ignored, so reruns create no duplicate local messages.
- Fields: `event_type`, `priority`, `payload_json` (JSON), `attempts`, `next_attempt_at`, `claimed_at`, `last_error_code`, `delivered_at`, `external_id`, `created_at`.
- Delivery states: `pending`, `sending`, `delivered`, `failed_permanent`, `uncertain`.
- Constraints: non-empty `event_key`/`channel`, `attempts >= 0`, canonical UTC timestamps; index `(status, next_attempt_at, id)` supports due-message lookup.

`OutboxStore` provides `append` (idempotent per `(event_key, channel)`, returns the stored row), `get_by_id`, `claim_due(now, limit)`, `mark_delivered`, `schedule_retry`, `mark_permanent`, `mark_uncertain`, manual `requeue`, read helpers `list_messages`/`list_due` and stale-claim recovery `recover_expired_sending`.

Transaction contract: every write requires a caller-owned physical SQLite transaction (`BEGIN IMMEDIATE`); the store never opens, commits or rolls back a transaction. `claim_due` moves eligible `pending` rows (`next_attempt_at <= now`) to `sending` and increments `attempts` in the same transaction. Other transitions start only from `sending`, except explicit manual `requeue` from `uncertain` or `failed_permanent`.

Not implemented at the storage layer: significance rules for global events and priority-based selection. Persistence of generated Assessment events is performed by the application-level integration below, not by a separate Event store.

### Event generation and formatting (implemented)

`events` builds one immutable `NotificationEvent` per Assessment without reading the database or rerunning evaluation:

- Only `affected` and `needs_review` produce an event; `not_affected` and `unknown` produce `None`.
- Event type: `INFRASTRUCTURE_AFFECTED`. Global `NEW_VULNERABILITY` and `VULNERABILITY_UPDATED` events are deferred.
- Event key: `assessment-notification:v1:<vulnerability_id>:<inventory_snapshot_id>:<status>:<input_fingerprint>`. The fingerprint is the existing persisted Assessment input fingerprint; it is validated, not recomputed.
- Required payload from `AssessmentData`: vulnerability ID, Inventory Snapshot ID, status, reason code, summary and evaluation time. CVE ID, source and Inventory Snapshot time are optional because the Assessment contract does not carry them.

`notifications.formatting.format_notification` renders plain text with no HTML or Markdown escaping, labels every field and renders missing optional values as `unknown`. Messages of exactly 4096 characters are accepted; longer messages raise `NotificationMessageTooLongError` and are never truncated.

### Assessment-to-Outbox integration (implemented)

`AssessmentNotificationIntegration.persist` accepts a caller-owned physical SQLite `Connection`, an `AssessmentDraft`, an explicit channel and optional CVE ID, source and Inventory Snapshot time. It persists the Assessment with `AssessmentPersistenceService`, uses the returned input fingerprint to call `generate_notification_event`, serializes a generated event with payload schema v1 and appends it with `OutboxStore.append` on the same Connection.

The service does not open, commit or roll back transactions; failures are propagated for the caller to roll back the outer transaction. `affected` and `needs_review` create an Outbox record; `not_affected` and `unknown` persist only the Assessment. Optional values are passed through unchanged and missing values remain missing. The integration does not query the database to infer optional values, change the event key, connect Sync Engine or CLI, or act as a runtime Orchestrator.

### Telegram delivery (implemented)

The Outbox payload is the strict versioned serialization of `NotificationEvent` (`notifications/payload.py`, schema v1): encoding and decoding validate required and unknown keys strictly, so a corrupt payload becomes a permanent delivery failure instead of a crash.

`TelegramNotifier` (`notifications/telegram.py`) sends one message through Bot API `sendMessage` on an `httpx.Client` borrowed from the composition root, with explicit connect/read/write/pool timeouts and `disable_web_page_preview`. On success it returns the Telegram `message_id` as the Outbox `external_id`. Because the bot token is part of the request URL, neither the URL nor any `httpx` exception text is ever logged or printed; results carry only stable error codes.

Failure classification:

- 429 — retryable, with `retry_after` honoured when Telegram provides it (JSON body or `Retry-After` header).
- 5xx — retryable.
- Connect/Pool timeout or connect error before transmission — retryable.
- Read/write timeout or other transport failure after transmission may have started — uncertain (a blind retry could duplicate).
- 400/401/403/404 — permanent; other 4xx — permanent.
- Unexpected non-2xx status, malformed body, missing `ok: true`, or missing/non-positive `message_id` — uncertain.

`NotificationDispatcher.run_once` (`notifications/dispatcher.py`) performs one bounded batch per invocation, without starting a daemon:

1. Recover stale claims: `sending` rows whose `claimed_at` predates the claim timeout (default 900s) become `uncertain` with `claim_expired`; they are never blindly resent.
2. Claim up to `batch_size` (default 10) due `pending` rows in one short `BEGIN IMMEDIATE` transaction.
3. Render the payload and perform HTTP entirely outside DB transactions; record each result in its own short transaction.
4. Retry policy: at most 5 attempts (`claim_due` increments `attempts`); delay is `min(30 * 2^(attempts-1), 1800)` seconds plus up to 10% additive jitter (jitter never drops below the exponential base nor exceeds the cap); Telegram `retry_after` overrides the computed delay. When attempts are exhausted the row parks as `uncertain` with `retry_exhausted`.
5. An unexpected notifier exception parks the row as `uncertain` rather than resending blindly.

`failed_permanent` and `uncertain` rows are never retried automatically; recovery requires the explicit manual `requeue` (`notify retry`). Delivery is triggered by `notify run`, which processes one batch and exits.

## Testing boundary: deterministic default vs LLM evaluation

The default test suite is deterministic and offline. It must not call real LLM providers or consume paid model tokens: unit tests mock, fake or stub LLM interactions, integration tests mock external LLM providers, and default `pytest` and CI must pass without provider keys or paid access.

Optional LLM evaluation is separate and manually opted in with explicit provider configuration. It is never part of the default suite or CI, and opted-in runs may consume paid tokens. No LLM provider integration or evaluation harness exists in the codebase yet; this boundary governs any future addition.

## Backup, restore, deployment

Document consistent SQLite backup (safe snapshot mechanism or stopped state), location/permissions, schedule, and restore verified on a separate copy (integrity + data access). Retention and RPO/RTO are open.

One VPS, Python environment, Systemd Timer; Docker not required. OS, process user, directories defined separately. Never connect to or change a real VPS without permission.
