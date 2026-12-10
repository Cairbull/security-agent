# Sync Engine Runtime

Status: approved target architecture for Session Lifecycle. It separates existing functionality from target behavior; describing target behavior does not mean it is implemented.

## 1. Purpose and boundaries

Synchronization is split into planning and execution. `SyncScheduler` selects the source, sync mode and start time from `SyncPolicy` and checkpoint state. `SyncEngine` executes the selected run: lease/fencing, `SourceRun`, logical session, `SyncContext`, pages, transactions and checkpoints. The Scheduler does not fetch pages or change source data; a Collector does not choose a mode or window and does not touch the database.

| Component | Responsibility |
|---|---|
| Settings and SyncPolicy | Settings loads configuration; an immutable `SyncPolicy` is built explicitly from Settings and passed to Scheduler/Engine. Flow: `.env → Settings → SyncPolicy`. |
| SyncScheduler | Decides which sync mode is due from schedule and separate incremental/reconciliation checkpoints; passes the selected work to Engine. |
| SyncEngine | Executes SourceRun and SyncSession, lease/fencing, transactions, cursor and session checkpoint, watermark, bounded retries and controlled finalization. |
| Collector | Fetches one page, validates the source response and returns `CollectorPage`/`RawSourceRecord`; stateless, with no DB, SourceRun, SourceSyncState or Storage. |
| Source Registry | Stores source identity, `enabled`, SourceRun history and SourceSyncState. |
| Source Record Storage | Stores source record identity, canonicalization, hash, revisions and size checks. |
| Notification Service | Delivers notifications independently. Channel failure, including Telegram, does not change sync result. |

Session Lifecycle and a specialized Collector support NVD; the shared Sync Engine also runs full snapshots for CISA KEV and NGINX Security. NVD, CISA KEV and NGINX have source-specific correlation and Affected Products extraction where a CVE is confirmed. Network calls run outside DB transactions. For NVD, HTTP timeout must not exceed 30 seconds. A lease lasts 5 minutes and is renewed after each successfully persisted page.

## 2. Configuration and contracts

Configuration is built explicitly: `.env → Settings → SyncPolicy`. Scheduler and Engine receive `SyncPolicy` as a dependency and do not read the environment directly. All policy parameters are validated when Settings/Policy are built. Parameter values not explicitly fixed in section 9 are not approved defaults.

The target Collector receives an immutable context for the current request:

```python
from dataclasses import dataclass
from datetime import datetime
from typing import Literal

SyncMode = Literal["initial", "incremental", "reconciliation"]
SyncPhase = Literal[
    "initial_history",
    "initial_catchup",
    "incremental",
    "reconciliation",
]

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
```

Collector contract: `fetch_page(cursor: str | None = None, context: SyncContext | None = None) -> CollectorPage`. Scheduled execution always calls it with a positional cursor and a non-empty context built from the stored `ActiveSyncSession`; before Fetch, Engine checks lease, enabled, `needs_review`, session and cursor in a fenced transaction. Legacy execution without a session calls the old one-argument `fetch_page(cursor)` and creates no synthetic context. All context datetimes are timezone-aware UTC. Internal intervals are always half-open: `[start, end)`. The context describes fixed bounds of the current window and contains no Engine/DB objects, SourceRun, SourceSyncState or secrets. The cursor stores only a versioned Collector position, including NVD `startIndex`; window bounds are not duplicated in the cursor.

To compare NVD `totalResults`, the Collector must receive the fixed value for the current window on every Fetch. The current `SyncContext` has no such field, and `CollectorPage` does not describe returning `totalResults`. A future contract must pass the expected value to the Collector and return the observed value plus a mismatch flag (or equivalent data through an explicitly defined mechanism). This is a future-contract requirement, not a description of existing fields.

`CollectorPage.has_more` and `SyncResult.more_pages` mean a next page exists **in the current context and window**. `more_pages=False` ends pagination for that window; it does not by itself end the logical session. `SyncResult.session_pending` means SyncSession remains unfinished after this SourceRun. For example, a bounded stop leaves it pending; after the last page of a window it may still be pending if another window/phase exists. Cursor/`next_cursor` is required when `more_pages=True`; `session_pending` does not replace this rule.

For an initial session, `created_at` is the fixed start time. Engine copies it to `initial_session_started_at`; during catch-up the invariant `catchup_start == created_at` holds. Engine builds every `SyncContext` from the stored session, not from the latest run time. The Collector neither caches context nor keeps state between calls.

## 3. SourceRun, SyncSession and checkpoint

`SourceRun` is one technical Engine run with its own lease and result. `SyncSession` is a complete logical synchronization that can span several SourceRuns. No separate SyncSession table is needed: the active session is stored in nullable `SourceSyncState.active_sync_session`; `NULL` means no active session. No separate session status table is created.

`SourceSyncState` stores source state, cursor, lease, errors and checkpoints. Schedule checkpoints are separate:

| Field | Purpose |
|---|---|
| `data_watermark` | Upper bound of the completed main stream, used for incremental scheduling. |
| `last_reconciliation_upper_bound` | Upper bound of the last completed reconciliation session, used separately for reconciliation scheduling. |
| `active_sync_session` | Versioned immutable plan of the unfinished session and its current phase/window. |
| `cursor` | Collector-owned page position in the current window. |

Checkpoints are not interchangeable. `last_success_at` remains the time of a successful SourceRun, not a data watermark. Scheduler decides due separately for incremental and reconciliation from their checkpoints and schedule policy.

`active_sync_session` contains at least format version, `session_id`, mode/phase, `window_index`, `window_start`, `window_end`, `created_at`, and fixed bounds/parameters of the relevant plan. Fields unrelated to the mode may be `null`. Initial history example:

```json
{
  "version": 1,
  "session_id": "opaque-stable-id",
  "mode": "initial",
  "phase": "initial_history",
  "window_index": 0,
  "window_start": "1999-01-01T00:00:00Z",
  "window_end": "1999-04-30T00:00:00Z",
  "created_at": "2026-01-01T00:00:00Z",
  "historical_start": "1999-01-01T00:00:00Z",
  "history_upper_bound": "2026-01-01T00:00:00Z",
  "catchup_start": null,
  "catchup_upper_bound": null,
  "target_watermark": null,
  "incremental_start": null,
  "incremental_overlap_days": null,
  "reconciliation_upper_bound": null,
  "reconciliation_start": null,
  "reconciliation_overlap_days": null
}
```

The example shows the `initial_history` state: catch-up fields stay `null` until the session reaches that phase. On transition to `initial_catchup`, Engine sets `catchup_start == created_at` and fixes `catchup_upper_bound`. The example illustrates the `ActiveSyncSession` format in the current tree, not a guarantee that Engine already stores or executes it. For incremental, the plan stores computed `incremental_start`, `target_watermark` and the applied overlap. For reconciliation, it stores `reconciliation_start`, `reconciliation_upper_bound`, the window and the applied overlap. Resume uses stored values and does not recompute bounds from current settings.

Extending the active session with a `totalResults` baseline and a reconciliation window marker remains a possible future extension. The current NVD Collector re-reads `totalResults` on every response, stores no baseline, and needs no contract/state change.

## 4. Watermark and finalization

`data_watermark` is the fixed NVD `lastModified` upper bound up to which the main stream and all planned windows/phases of the session are fully processed. It is not `last_success_at`, `SourceRun.finished_at`, HTTP request time or response receipt time.

A checkpoint watermark advances only after full successful finalization of the corresponding logical session. For initial sync, `data_watermark` remains `NULL` until history and catch-up finish. An incremental session updates the main `data_watermark`; reconciliation updates only `last_reconciliation_upper_bound` and does not change the main watermark. Bounded/failed runs, page errors, lease loss or a partial session do not advance the checkpoint.

Scheduled reconciliation is limited to a lookback range and does not prove all earlier dates were processed. If a schedule is missed, its range may expand from a separate checkpoint under section 6.3 rules.

## 5. NVD session flows

NVD CVE API 2.0 uses offset pagination `startIndex`/`resultsPerPage`, date filters and a request-range limit. Engine fixes windows before the first Fetch; internal bounds are half-open `[start, end)`. External API date semantics must be verified before boundary adaptation is implemented. See the [official NVD CVE API documentation](https://nvd.nist.gov/developers/vulnerabilities).

### 5.1 Initial historical load

1. If `data_watermark IS NULL` and no session is active, Scheduler selects initial sync and Engine creates an initial session.
2. On creation, fix the start of history and the phase `history_upper_bound`.
3. `initial_history` requests CVEs over consecutive publication windows no longer than the NVD API limit.
4. On transition to `initial_catchup`, Engine sets `catchup_start` to the initial session creation time (`created_at`) and fixes `catchup_upper_bound`. It uses `lastModified` and splits the range into windows.
5. After all catch-up windows, Engine uses one fenced transaction to fix the watermark, clear cursor and `active_sync_session`, finish SourceRun and release the lease.

Catch-up collects CVEs changed during a long history load. It does not guarantee detection of a historical CVE missed because of offset changes in a publication window and unchanged during catch-up. Reconciliation reduces this risk only for its covered range.

### 5.2 Incremental session

1. After the initial session, Scheduler uses `data_watermark = W` and the incremental schedule policy.
2. On session creation, Engine fixes `target_watermark = U`, `incremental_start = W - overlap_days` and the applied overlap. The preliminary initial overlap is 7 days and is configurable.
3. The phase requests `lastModified` in consecutive windows up to `target_watermark`.
4. Only full session finalization sets `data_watermark = U`.

The first incremental run after initial sync intentionally repeats data through the overlap; Storage deduplicates identical revisions.

### 5.3 Reconciliation session

Reconciliation is a separate `lastModified` session limited to a lookback range. The preliminary first lookback is 30 days; the exact run frequency remains open. For the first session, when `last_reconciliation_upper_bound IS NULL`, start is the fixed upper bound minus lookback. For later sessions, let `C` be the previous completed reconciliation checkpoint, `U` the new fixed upper bound, `L` the lookback and `O` the configurable overlap. Start at `min(C - O, U - L)` so missed schedules and overlap are covered. An expanded range is split into consecutive windows.

After all windows, write `last_reconciliation_upper_bound = U`; a bounded/failed run keeps the old checkpoint and current session. Reconciliation does not change `data_watermark`.

## 6. NVD pagination, intervals and completeness

### 6.1 Interval boundaries

Engine intervals have `[start, end)` semantics and are stored unchanged. The NVD Collector sends ISO 8601 UTC with milliseconds: start rounds down, end rounds up. The request representation therefore does not narrow the source range; exact millisecond boundaries remain unchanged. In the verified experiment, NVD included both boundaries, so adjacent API requests can overlap at a shared boundary point. CVE duplicates are safe to store because of deduplication by CVE ID and source payload hash; a changed payload creates a new revision. This overlap must not be treated as a change to internal window semantics.

If NVD returns an empty page while `startIndex < totalResults`, the Collector raises a parsing error instead of ending the window. An empty page is accepted as last when `startIndex >= totalResults`. HTTP 500, 502, 503 and 504 map to `CollectorNetworkError` and may use existing bounded Sync Engine retries; 404 remains `CollectorResponseError`.

### 6.2 `totalResults` per window

The current NVD Collector uses the response `totalResults` to decide whether another page exists and re-reads it on every request; the value is not stored in `active_sync_session`. Because the result set can change, the comparison is not a snapshot guarantee. Shifting offset positions can skip or repeat records.

`SyncContext`, `ActiveSyncSession` and `CollectorPage` contain no `totalResults` baseline and need no shared-contract change for current behavior.

### 6.3 Completeness limits

Offset pagination has no established snapshot-isolation or stable-offset guarantee between requests here. A changing result set can cause duplicates or gaps; the architecture does not claim lossless offset pagination.

Fixed windows, upper bounds, cursor resume, incremental overlap, reconciliation, re-reading `totalResults` and deduplication reduce individual risks but do not guarantee zero gaps. Reconciliation is bounded and is not a full historical comparison. Do not claim exactly-once or zero gaps.

## 7. Scheduling and SourceRun execution

### 7.1 Scheduler work selection

Scheduler computes due separately for incremental and reconciliation from `SyncPolicy` and their checkpoints. Initial is selected when the main watermark is absent and no session is active. An active session takes priority and continues regardless of other schedules becoming due. If incremental and reconciliation are both due, incremental is selected first; reconciliation may be selected on the next run if still due. This selection rule does not move scheduling responsibility into Engine.

### 7.2 SourceRun creation and resume

Engine performs a short SQLite `BEGIN IMMEDIATE` transaction:

1. Find an enabled Source and verify active ownership.
2. Reject a parallel run while a valid lease exists.
3. For an expired lease, close the previous running SourceRun as `RUN_INTERRUPTED`, count the failure once and keep previously committed cursor/session/checkpoint.
4. Create a new SourceRun and lease; read checkpoint and active session.
5. If a valid active session exists, continue its unchanged plan; otherwise create the mode selected by Scheduler.
6. Build `SyncContext` and call the Collector.

No watermark changes outside verification of the current `active_run_id`, running SourceRun and valid lease.

### 7.3 Window and page planning

Engine or its pure domain function computes windows, not the Collector or cursor parser. Before the first Fetch, Engine stores `window_index=0`, `window_start`, `window_end` and the fixed bounds of the whole phase in `active_sync_session`. Maximum NVD date-filter window length is set by the API limit. After fully paginating a window, Engine atomically stores the next window/phase and initial cursor. After the last window, Engine moves to the next phase or finishes the logical session.

On resume, Engine loads stored bounds and does not recompute them. For a new page in the same window it passes the stored cursor; for a new window the Collector receives the initial position. `more_pages` reflects only a page in this window; `session_pending` reflects an unfinished full SyncSession.

### 7.4 Transactions and bounded runs

HTTP runs outside a transaction. Before Fetch and before persistence, Engine checks enabled, lease and fencing. One transaction stores page records, correlation, Affected Products extraction/persistence results, page cursor/checkpoint, SourceRun counters and lease renewal.

The final page of a full session, its records, cursor/session clearing, the corresponding watermark/checkpoint advance, successful SourceRun/SourceSyncState completion and lease release are committed atomically.

`max_pages` limits persisted pages per SourceRun. At the limit, SourceRun succeeds, the lease is released, and the active session and continuation checkpoint are kept. The result has `session_pending=True`; `more_pages` reflects whether the current window has another page. The next SourceRun continues the same session with a new lease. Partial progress is not session completion.

### 7.5 Errors, crash and takeover

- An error before page commit rolls back that page's data and checkpoint; the next run repeats it from the last persisted position.
- A crash after page commit leaves records and cursor consistent.
- An error after several committed pages keeps that data, cursor and active session; the watermark does not advance.
- If the lease expires during Fetch, the old owner discards the response during fencing; the new owner continues from the last committed state.
- A late failure does not advance the watermark until all windows and phases of the session finish.
- An invalid cursor, session JSON or contradictory checkpoint fails closed; automatic state reset is forbidden.

## 8. Recovery and integrity errors

A legacy cursor without a valid matching active session is not interpreted as a checkpoint for the new model. Engine fails closed and does not reset cursor/session automatically.

Recovery CLI gives the operator an explicit, confirmed choice:

- **resume** — continue an existing valid session without changing fixed bounds;
- **reset** — controllably close the old session and create a new one at the initial position of the selected mode.

Recovery runs transactionally with lease/fencing checks. For `needs_review`, recovery also requires explicit operator confirmation. Normal SourceRun completion does not reset the page parsing error counter. On malformed session JSON or an inconsistent checkpoint, Engine stops without attempting automatic repair.

## 9. Error and notification policy

### 9.1 Network errors and SourceRun limit

Transient network errors get bounded retries within SourceRun, then wait for the next scheduled run. Initial configurable values: 3 HTTP calls total including the first; delays between the three attempts are 10 and 30 seconds; 60 seconds is the configurable maximum backoff for future retry sequences, not the third delay here. The total SourceRun time limit is configurable at 5 minutes. After retries are exhausted, session/checkpoint are kept for continuation on schedule.

### 9.2 Parsing errors and `needs_review`

Parsing errors are counted per problematic page within one SyncSession and persist across SourceRuns. Page identity:

```text
cursor_fingerprint = SHA256("cursor:null")                         # cursor is null
cursor_fingerprint = SHA256("cursor:text:" + UTF8(cursor))          # cursor is text
page_error_key = SHA256(UTF8(JSON([session_id, phase, window_index, cursor_fingerprint])))
```

JSON is serialized compactly, without spaces and with `ensure_ascii=False`; final hashes are lowercase hex. `cursor_fingerprint` is a cryptographic hash of the current cursor; the raw cursor is not stored as the error identifier. The distinct `null` prefix separates the initial page from an empty text string. The counter applies to one page in one SyncSession; another phase or window produces another key. The key and page must be recognized across SourceRuns.

The first error schedules a retry in 15 minutes. A second error on the same page moves NVD to `needs_review`. The counter is not reset by normal SourceRun completion.

Model and migration `0007_scheduler_state` define `SyncPageError` for page identity and retry metadata; `0008_source_run_diagnostic_context` adds safe diagnostic context to SourceRun. The full page-error counter lifecycle and operator recovery remain unfinished.

`needs_review` is stored in SourceSyncState and blocks new NVD sessions; other sources keep running. Leaving `needs_review` requires explicit operator confirmation through recovery CLI: confirmed resume of the existing session or a controlled reset with a new session. No automatic counter reset is assumed.

### 9.3 Controlled errors and notifications

Collector error classes map to controlled codes: `COLLECTOR_NETWORK_ERROR`, `COLLECTOR_TIMEOUT_ERROR`, `COLLECTOR_RATE_LIMIT_ERROR`, `COLLECTOR_RESPONSE_ERROR`, `COLLECTOR_PARSING_ERROR`, `COLLECTOR_CURSOR_ERROR`. Invalid DTO is `INVALID_COLLECTOR_PAGE`; invalid payload is `SOURCE_RECORD_INVALID`. Affected Products extraction/persistence errors get source-specific `NVD_EXTRACTION_ERROR`, `NGINX_EXTRACTION_ERROR` and `CISA_EXTRACTION_ERROR`; SQLAlchemy errors are `DATABASE_ERROR`. Cursor cycle is `CURSOR_CYCLE`; unknown exceptions are `SYNC_INTERNAL_ERROR`.

Notification Service is separate from SyncEngine. Transient errors are grouped with cooldown; parsing and persistence errors notify; critical integrity and checkpoint errors notify immediately. Telegram or another transport being unavailable does not change the sync result and must not lose checkpoint state.

## 10. Schema, migrations and compatibility

Existing migrations are not edited. The current working tree already contains migration `0006_source_sync_session_state`, which adds nullable `data_watermark`, `active_sync_session` and `last_reconciliation_upper_bound` to `source_sync_state`; the `SourceSyncState` model has the corresponding fields. Files in the working tree do not mean the migration is applied to any existing database.

Migration 0006 leaves new fields of existing sources empty and does not change the cursor automatically, recompute `last_success_at` or assert completeness of prior collections. Before using the new NVD session lifecycle, an old cursor without a valid session requires explicit recovery; automatic reset is forbidden.

`SourceRun.status` remains `running`, `succeeded` or `failed`; no separate `partial` status or SyncSession table is added. `SourceSyncState.status` is limited to `never_run`, `running`, `succeeded`, `failed`; `needs_review` is a separate boolean state flag.

The `SyncPageError` schema is introduced by migration `0007_scheduler_state`; migration `0008_source_run_diagnostic_context` adds diagnostic context to SourceRun. The full page-error counter lifecycle and recovery are not implemented. NVD `totalResults` baseline and reconciliation window flag are not stored: the Collector re-reads `totalResults` on every response, and offset-pagination completeness is limited as described above. Source Record Storage was not changed for this.

## 11. Open questions

Not resolved by this specification:

1. Confirmed NVD API inclusivity/precision of boundaries needed to map `[start, end)` without gaps. The agent's initial-history start is fixed at `1999-01-01T00:00:00Z`; this is not a claim that NVD is complete from that date.
2. Exact reconciliation run frequency; the range-coverage formula for delayed or missed schedules is defined in section 5.3.
3. Whether `session_id` and additional session audit fields are needed in SourceRun; in MVP they can be read from `active_sync_session`.
4. Official actual NVD rate limits, API key policy and safe request pace; verify before the NVD Collector is finalized.
5. Whether the NVD API supports stable ordering or a snapshot for a query; snapshot pagination is not established here.
6. How recovery CLI identifies the specific problem page for resume after a parsing error when the Collector cannot produce the next cursor. Implementation must follow the approved per-page counter and must not silently reset it.

## 12. Current implementation and target boundaries

The current tree contains SourceRun, SourceSyncState, SQLite lease/fencing, transactional page and cursor persistence, `SyncContext` DTO, versioned `ActiveSyncSession` JSON codec, `SyncPolicy`, Clock/Sleeper, SyncScheduler, `SqliteSchedulerRepository`, `run_scheduled_sync()` and `SyncStaleDecisionError`. Migrations 0006–0008 add session/checkpoint and page-error diagnostics; their presence does not mean they are applied to every database.

For scheduled `run_source_sync`, creating a new ActiveSyncSession and restoring an existing one happen while acquiring the lease. Decision validation, SourceRun/lease creation and new session plan persistence are atomic; the plan is stored before Fetch. Initial History uses the fixed lower bound `1999-01-01T00:00:00Z`. On resume, Engine validates JSON/version and session ID, keeps plan bounds and cursor; a cursor without a session fails closed. Before every scheduled Fetch, Engine rechecks lease/fencing, enabled, `needs_review`, the stored plan and expected cursor in a fenced transaction, then builds SyncContext from the read plan. Direct legacy `run_source_sync` without ScheduleDecision keeps prior behavior, creates no SyncSession and calls the Collector with cursor only. `SyncResult.session_pending` reflects an unfinished logical session independently of `more_pages`, which applies to the current window.

Session Lifecycle is implemented for Initial, Incremental and Reconciliation. Incremental terminal finalization atomically advances `data_watermark` and `last_incremental_completed_at`; reconciliation finalization updates `last_reconciliation_upper_bound` and `last_reconciliation_completed_at` without changing the main watermark. The terminal transaction persists the final page, clears session and cursor, finishes SourceRun/SourceSyncState and releases the lease. Afterwards `session_pending=False`; a bounded stop before that keeps the session and continuation checkpoint for resume.

Current phase limits: deadline is checked after Fetch returns and after page persistence; if pages remain after persistence, SourceRun ends with the saved cursor until the next Fetch. Deadline cannot interrupt an already blocking `Collector.fetch_page()`. Recovery CLI and the full parsing-counter lifecycle are not implemented; NVD `totalResults` transfer between Fetch and Notification Service is also absent. `SyncContext` and `ActiveSyncSession` do not store `totalResults`.

This document defines approved target behavior and separately marks implemented components; the existence of a target contract does not mean it is available at runtime.
