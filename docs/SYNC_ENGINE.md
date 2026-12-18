# Sync Engine

Approved Session Lifecycle architecture. §10 lists what is implemented; target behavior elsewhere is not a runtime guarantee. NVD request details (params, rounding, empty pages, HTTP codes): [SOURCES.md](SOURCES.md). Open questions: [PROJECT_STATUS.md](PROJECT_STATUS.md).

## 1. Components

| Component | Responsibility |
|---|---|
| Settings → SyncPolicy | `.env → Settings → SyncPolicy`: immutable, validated on build, injected; Scheduler/Engine never read env. Values other than §8 are not approved defaults. |
| SyncScheduler | Picks source, mode and time from SyncPolicy and checkpoints. Never fetches pages or changes data. |
| SyncEngine | SourceRun, SyncSession, lease/fencing, transactions, cursor, checkpoints, watermark, bounded retries, finalization. |
| Collector | Stateless: fetch + validate one page → `CollectorPage`/`RawSourceRecord`. No mode/window choice, DB, SourceRun, SourceSyncState, Storage. |
| Source Registry | Source identity, `enabled`, SourceRun history, SourceSyncState. |
| Notification Service | Independent; channel failure never changes sync result or loses checkpoints. |

NVD uses session lifecycle; KEV and NGINX use `full_snapshot` on the same Engine. Correlation + Affected Products extraction for all three where CVE is confirmed. Network outside DB transactions. NVD HTTP timeout ≤ 30 s. Lease 5 min, renewed after each persisted page.

## 2. Collector contract

```python
SyncMode = Literal["initial", "incremental", "reconciliation"]
SyncPhase = Literal["initial_history", "initial_catchup", "incremental", "reconciliation"]

@dataclass(frozen=True)
class SyncContext:
    mode: SyncMode
    phase: SyncPhase
    session_id: str
    window_index: int
    window_start: datetime
    window_end: datetime
    historical_start: datetime | None = None
    initial_session_started_at: datetime | None = None

def fetch_page(cursor: str | None = None, context: SyncContext | None = None) -> CollectorPage: ...
```

- Scheduled: positional cursor + context built from stored `ActiveSyncSession`. Before Fetch a fenced transaction checks lease, enabled, `needs_review`, session, expected cursor.
- Legacy (no ScheduleDecision): `fetch_page(cursor)` only, no session, no synthetic context.
- Datetimes tz-aware UTC; intervals `[start, end)`. Context = fixed window bounds only; no DB objects, SourceRun, SourceSyncState, secrets. Collector never caches context or keeps state.
- Cursor = versioned Collector position (NVD `startIndex`); window bounds not duplicated in it.
- `CollectorPage.has_more` / `SyncResult.more_pages`: next page exists **in current window**; requires `next_cursor`. `SyncResult.session_pending`: SyncSession unfinished (bounded stop or windows/phases left); doesn't replace the cursor rule.
- `SyncResult.vulnerability_ids`: unique `Vulnerability` IDs correlated during the run, ascending; includes unchanged records and reused source-record links; empty when no identifiers were processed. Collection never adds queries or changes correlation semantics.
- Initial: `created_at` is the fixed session start, copied to `initial_session_started_at`; invariant `catchup_start == created_at`. Context always built from the stored session, not run time.

## 3. State

`SourceRun` = one technical run with lease and result. `SyncSession` = logical sync spanning SourceRuns, stored in nullable `SourceSyncState.active_sync_session` (`NULL` = none). No session tables.

| SourceSyncState field | Purpose |
|---|---|
| `data_watermark` | Upper bound of completed main stream; incremental scheduling. |
| `last_reconciliation_upper_bound` | Upper bound of last completed reconciliation; reconciliation scheduling. |
| `active_sync_session` | Versioned immutable plan of the unfinished session + current phase/window. |
| `cursor` | Collector-owned page position in current window. |

Checkpoints aren't interchangeable. `last_success_at` = successful SourceRun time, not a watermark.

`active_sync_session` JSON: `version`, `session_id`, `mode`, `phase`, `window_index`, `window_start`, `window_end`, `created_at`, plus plan params `historical_start`, `history_upper_bound`, `catchup_start`, `catchup_upper_bound`, `target_watermark`, `incremental_start`, `incremental_overlap_days`, `reconciliation_start`, `reconciliation_upper_bound`, `reconciliation_overlap_days`. Irrelevant fields are `null` (catch-up fields set on entering `initial_catchup`). Resume uses stored values, never current settings.

## 4. Watermarks

`data_watermark` = fixed NVD `lastModified` upper bound up to which all windows/phases of a session are fully processed; not `last_success_at`, `finished_at` or HTTP time.

Checkpoints advance only on full successful finalization of their session:
- initial: `data_watermark` stays `NULL` until history and catch-up finish;
- incremental: advances `data_watermark`;
- reconciliation: advances only `last_reconciliation_upper_bound`.

Bounded/failed runs, page errors, lease loss, partial sessions never advance checkpoints.

## 5. NVD sessions

Engine fixes windows before the first Fetch, within the NVD API range limit, `[start, end)`. API docs: <https://nvd.nist.gov/developers/vulnerabilities>.

**Initial** (no watermark, no active session):
1. Fix history start `1999-01-01T00:00:00Z` (domain bound, not a claim of NVD completeness) and `history_upper_bound`.
2. `initial_history`: windows by publication date.
3. `initial_catchup`: `catchup_start = created_at`, fix `catchup_upper_bound`; windows by `lastModified`. Catches CVEs changed during a long history load; can't find a historical CVE skipped by offset shift and unchanged during catch-up.
4. Finalize in one fenced transaction: watermark, clear cursor and session, finish SourceRun, release lease.

**Incremental** (from `data_watermark = W`): fix `target_watermark = U`, `incremental_start = W − overlap` (provisional 7 days, configurable) and applied overlap; `lastModified` windows up to U; on finalization `data_watermark = U`. Overlap repeats are deduped by Storage.

**Reconciliation**: `lastModified` within a lookback (provisional 30 days; frequency open). First: start = `U − L`. Later: `min(C − O, U − L)` (C = previous checkpoint, U = new upper bound, L = lookback, O = overlap), so missed schedules are covered; expanded range split into windows. Finalize: `last_reconciliation_upper_bound = U`; `data_watermark` untouched. Not a full historical comparison.

## 6. Offset pagination completeness

NVD offset pagination has no established snapshot isolation or stable offsets: changes can cause duplicates or gaps. Fixed windows, upper bounds, cursor resume, overlap, reconciliation, re-reading `totalResults` and dedup reduce risk but never guarantee zero gaps; never claim exactly-once.

`totalResults` isn't stored (`SyncContext`, `ActiveSyncSession`, `CollectorPage` lack it). Possible future extension: per-window baseline in session, expected value passed to Collector, observed value + mismatch flag returned.

## 7. Scheduling and execution

**Work selection.** Active session always continues first. Else initial if no watermark. Incremental and reconciliation due computed separately from their checkpoints; if both due, incremental first, reconciliation next run.

**SourceRun acquisition** (`BEGIN IMMEDIATE`):
1. Find enabled Source, verify ownership.
2. Valid lease → reject parallel run.
3. Expired lease → close old running SourceRun as `RUN_INTERRUPTED`, count failure once, keep committed cursor/session/checkpoint.
4. Create SourceRun + lease; read checkpoints and session.
5. Continue valid session unchanged, or create Scheduler's mode; new plan persisted before Fetch.
6. Build `SyncContext`, call Collector.

No watermark changes without verifying current `active_run_id`, running SourceRun and valid lease.

**Windows.** Computed by Engine or a pure domain function, never Collector/cursor parser. Before first Fetch persist `window_index=0`, window and phase bounds. After a window is paginated, atomically persist next window/phase + initial cursor; after the last, next phase or finalize. Resume never recomputes bounds.

**Transactions.** Check enabled, lease, fencing before Fetch and before persistence. Page transaction: records, correlation, Affected Products, page cursor/checkpoint, SourceRun counters, lease renewal. Terminal transaction adds: clear cursor/session, advance checkpoint, finish SourceRun/SourceSyncState, release lease.

**Bounded runs.** `max_pages` caps persisted pages per SourceRun; at the cap SourceRun succeeds, lease released, session and cursor kept, `session_pending=True`; next SourceRun continues. `max_run_duration_seconds` is the second bounded-stop condition: when the monotonic run budget is exhausted, the SourceRun finalizes as succeeded with `pagination_complete=False`, releases its lease, keeps committed cursor/session and `session_pending=True`, leaves `last_success_at` and watermarks unchanged, and does not increment failure counters; the next SourceRun resumes.

**Failures.**
- Error before page commit rolls back that page's data and checkpoint; page retried.
- Crash after commit leaves records and cursor consistent.
- Later error keeps committed pages, cursor, session; watermark unchanged.
- Lease expires during Fetch: old owner's response dropped at fencing; new owner resumes from committed state.
- Invalid cursor, session JSON or inconsistent checkpoint → fail closed, never auto-reset.

## 8. Errors and notifications

**Network.** 3 HTTP calls total (incl. first), delays 10 s and 30 s; 60 s = max backoff for future sequences; SourceRun limit 5 min. All configurable. When exhausted, session/checkpoint wait for the next scheduled run. Reaching the run budget is a bounded successful stop (§7), not a failure. A genuine `CollectorTimeoutError` within the run budget still fails with `COLLECTOR_TIMEOUT_ERROR`. The `--until-complete` CLI keeps totals for completed runs only and reports a failed pass's persisted SourceRun counters separately on stdout; the synchronization failure still exits 2.

**Parsing and `needs_review`.** Counted per problem page within a SyncSession, persisted across SourceRuns:

```text
cursor_fingerprint = SHA256("cursor:null")                 # cursor is null
cursor_fingerprint = SHA256("cursor:text:" + UTF8(cursor)) # cursor is text
page_error_key = SHA256(UTF8(JSON([session_id, phase, window_index, cursor_fingerprint])))
```

Compact JSON, `ensure_ascii=False`; lowercase hex; raw cursor not stored. Different phase/window → different key. Counter not reset by normal SourceRun completion. `needs_review` is a boolean in SourceSyncState; blocks scheduled sessions until recovery (§9).

**Page-error lifecycle (implemented for scheduled Ubuntu OVAL sessions).** Only `COLLECTOR_PARSING_ERROR`, `INVALID_COLLECTOR_PAGE` and `SOURCE_RECORD_INVALID` qualify; network, rate-limit, response, cursor, database, extraction, lease, configuration and internal errors never count. First qualifying failure: after the page transaction rolls back, the engine records the page error in a separate fenced transaction (lease, running state, session and cursor verified) with `next_retry_at = failure_time + 15 min` from `clock.now()`, preserving session and cursor. The recording is committed before failure finalization, so it survives a finalization failure, and a recording failure never replaces the primary error. Before `next_retry_at` the Scheduler returns `NOT_DUE` (no run acquisition, HTTP or page processing); at/after it, `RETRY_PAGE` retries the exact same page. A second failure on the same page atomically sets `needs_review = 1` and leaves the existing `next_retry_at` unchanged. A successful retry deletes only the matching page-error row transactionally with the page persistence. An existing row for a different page (or a malformed row) fails closed: recording is refused without mutating the row. Automatic recording for the other sources remains unimplemented; their scheduler-side `NOT_DUE`/`RETRY_PAGE` enforcement is unchanged.

**Codes.** Collector: `COLLECTOR_NETWORK_ERROR`, `COLLECTOR_TIMEOUT_ERROR`, `COLLECTOR_RATE_LIMIT_ERROR`, `COLLECTOR_RESPONSE_ERROR`, `COLLECTOR_PARSING_ERROR`, `COLLECTOR_CURSOR_ERROR`. Other: `INVALID_COLLECTOR_PAGE`, `SOURCE_RECORD_INVALID`, `NVD_EXTRACTION_ERROR`, `NGINX_EXTRACTION_ERROR`, `CISA_EXTRACTION_ERROR`, `DATABASE_ERROR` (SQLAlchemy), `CURSOR_CYCLE`, `SYNC_INTERNAL_ERROR`.

**Notifications.** Transient errors grouped with cooldown; parsing and persistence errors notify; integrity/checkpoint errors notify immediately.

## 9. Recovery (implemented for the Ubuntu OVAL page-error lifecycle)

A legacy cursor without a valid session is not a checkpoint → fail closed. Same path required to leave `needs_review`. Automatic reset of state or counters is forbidden.

The operator recovery CLI (`security-agent recovery`) is operator-confirmed, transactional, and audited:

- `recovery show <source>` — read-only diagnostics for any registered source: session id, mode/phase, cursor fingerprint (the raw cursor is never displayed), page-error state, `needs_review`, active run and lease expiry, the Scheduler next-action preview, the five most recent audit events, and detected inconsistencies (reported, never repaired). It exits 0 even when findings are reported.
- `recovery retry <source> --reason TEXT [--yes]` — clears `needs_review` so the next normal sync retries the exact same page through the regular Scheduler/Engine `RETRY_PAGE` path; session, cursor, page-error identity, committed records and historical runs are preserved. State-only: recovery never invokes the engine, the Scheduler or the network; retry due-ness is re-derived from persisted state at sync time, so no guard is bypassed and the cursor cannot silently advance.
- `recovery abandon <source> --reason TEXT [--yes]` — gives up a failed session for good: clears the active session, cursor, `needs_review` and the matching page-error state; finalizes an expired orphaned run exactly like the engine's lease-expiry handling (`RUN_INTERRUPTED`, one counted failure); refuses unexpired leases. It never deletes source records, revisions, correlations, claims, assessments, Outbox entries, success timestamps or historical runs, never marks an incomplete snapshot successful, does not enable the source and starts no new sync.

`retry`/`abandon` are restricted to `ubuntu_oval_cve_resolute` (the only source with the implemented page-error lifecycle); other sources fail closed. Preconditions are re-validated inside the action's transaction: `needs_review=1`, valid active session, cursor matching the page-error identity (recomputed `page_error_key` matches the stored key), no unexpired lease. Confirmation follows the `db upgrade` precedent: `--yes` for non-interactive execution or an interactive `[y/N]` prompt on a tty; cancel exits 1, a refused precondition exits 1, usage/config errors exit 2.

Every mutating action commits its state mutation together with one `sync_recovery_audit` event (old session id, phase, window index, cursor fingerprint, failure count, action, relevant run id, operator reason, UTC timestamp) in a single `BEGIN IMMEDIATE` transaction. The audit table is append-only (never updated or deleted) and its downgrade refuses while rows exist.

## 10. Implementation

**Implemented:** SourceRun, SourceSyncState, SQLite lease/fencing, transactional page + cursor persistence, `SyncContext`, versioned `ActiveSyncSession` codec, `SyncPolicy`, Clock/Sleeper, SyncScheduler, `SqliteSchedulerRepository`, `run_scheduled_sync()`, `SyncStaleDecisionError`, page-error identity/retry/`needs_review` enforcement, the scheduled Ubuntu OVAL page-error recording lifecycle of §8 (qualifying-code allowlist, 15-minute cooldown, `NOT_DUE`/`RETRY_PAGE` cycle, second-failure `needs_review`, transactional retry cleanup, fail-closed mismatch refusal), and the operator recovery CLI of §9 (`recovery show/retry/abandon` with atomic `sync_recovery_audit` events). Initial/Incremental/Reconciliation lifecycle per §3–5, §7: plan created atomically with lease acquisition; resume validates JSON/version/session ID; per-Fetch fenced checks; terminal finalization (incremental also writes `last_incremental_completed_at`, reconciliation `last_reconciliation_completed_at`). Legacy `run_source_sync` without ScheduleDecision keeps old behavior and never records page errors.

**Migrations** (never edit existing; present ≠ applied):
- `0006_source_sync_session_state` — nullable `data_watermark`, `active_sync_session`, `last_reconciliation_upper_bound`; doesn't backfill, touch cursor or `last_success_at`, or assert prior completeness. Old cursor without session needs explicit recovery.
- `0007_scheduler_state` — `SyncPageError` (page identity, retry metadata).
- `0008_source_run_diagnostic_context` — safe SourceRun diagnostic context.
- `0017_page_error_full_snapshot` — widens `ck_sync_page_errors_phase` to include `full_snapshot` via table reconstruction that preserves all rows and the other constraints; downgrade restores the original CHECK and refuses while `full_snapshot` page errors exist.
- `0018_sync_recovery_audit` — adds the append-only `sync_recovery_audit` table (one durable event per confirmed recovery action, committed with the state mutation in one transaction); stores the cursor fingerprint, never the raw cursor; downgrade refuses while audit events exist.

Statuses: `SourceRun` `running|succeeded|failed`; `SourceSyncState` also `never_run`. No `partial`.

**Not implemented:** recovery for legacy cursors without a valid session (the §9 resume/reset target); page-error recording for sources other than scheduled Ubuntu OVAL sessions; recovery CLI for sources other than `ubuntu_oval_cve_resolute`; `totalResults` hand-off to Notification Service.

**Limit:** the run deadline is checked before Fetch, after pre-fetch validation, after Fetch returns (a response at/after the deadline is discarded as a bounded stop), after page persistence, and before each retry sleep (including a retryable error that finishes at/after the deadline). It can't interrupt a blocking `fetch_page()`. Budget exhaustion finalizes a bounded success (succeeded SourceRun, lease released, session/cursor preserved) rather than a failure; if pages remain, the next SourceRun resumes from the saved cursor. When a pass fails, `--until-complete` prints that failed SourceRun's persisted counters separately from completed-run totals.
