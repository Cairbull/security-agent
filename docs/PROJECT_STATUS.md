# Security Agent — Project Status

Verified against the working tree on 2026-12-11. See [ROADMAP.md](ROADMAP.md) for stage definitions and completion criteria.

## Stage status

| Stage | Status | Evidence / note |
|---|---|---|
| 0. Research and MVP decisions | Partial | Source decisions exist for NVD, CISA KEV and NGINX. Linux distribution source and target distribution remain open. |
| 1. Core, SQLite, manual inventory CLI | Implemented, not marked complete | Migrations `0001`–`0004`, inventory models/store, `inventory` CLI. ROADMAP has no completion status. |
| 2. Collectors and normalization | Implemented, not marked complete | NVD, CISA KEV and NGINX collectors; source record/revision storage; mocked tests. ROADMAP has no completion status. |
| 3. Vulnerability Intelligence | Completed | Marked completed in ROADMAP. Correlation and Affected Product claims are wired into sync for supported sources. |
| 4. Vulnerability Assessment & Evidence | In progress, not complete | Assessment domain modules, persistence and migration `0013` exist. They are not wired into the CLI or Sync Engine. No assessment runtime verdicts are produced. |
| 5. Telegram and Outbox | Not started | No notification, Outbox or event modules in the package. |
| 6. Automated VPS inventory | Not started | Manual inventory only. Read-only access mechanism is undecided. |
| 7. Operations and recovery | Not started | No Systemd integration, recovery CLI or backup/restore implementation. |

## Active stage and next task

Active stage: **Stage 4 — Vulnerability Assessment & Evidence**.

Next task: complete Stage 4 by integrating the existing assessment modules into the runtime and satisfying the ROADMAP completion criteria. This requires an explicit implementation decision; this document does not authorize it.

## Implemented facts

- Source Registry seeds `nvd`, `cisa_kev` and `nginx_security` as disabled with `never_run` state.
- Sync Engine session lifecycle is implemented for NVD initial, incremental and reconciliation runs; CISA KEV and NGINX use full snapshots.
- Page-error identity helpers, retry handling and `needs_review` enforcement exist in the Sync Engine; an operator recovery CLI does not.
- Assessment modules include claim selection, claim context preparation, NVD condition input, condition/product/version evaluation, aggregation, policy, evidence DTOs, read transactions and persistence.
- No module outside `src/security_agent/assessment/` imports the assessment package.
- `AffectedProductClaim` rows remain source statements, not applicability verdicts.

## Open decisions

Architecture and assessment:

- Target Linux distribution for packaged advisories; until decided, the target OS stays open.
- Whether inventory components beyond OS and Nginx are in MVP scope.
- Which sources beyond NVD, CISA KEV and NGINX are included (distribution advisories, Joomla, PHP, MySQL, MariaDB).
- Exact recovery behavior for a page that cannot produce a next cursor.
- Whether `session_id` and additional session audit fields belong in `SourceRun`.

NVD and synchronization:

- Confirmed inclusivity and precision of NVD date boundaries needed to map `[start, end)` without gaps.
- Reconciliation run frequency; the range-coverage formula is defined, the schedule is not.
- Actual NVD rate limits, API key policy and safe request pace.
- Whether the NVD API guarantees stable ordering or a snapshot for paginated queries.

Operations and security:

- Deployment layout: OS, process user, directories, Systemd units.
- Backup retention, RPO and RTO.
- Secret delivery mechanism for deployment.
- IP/private-network policy for future integrations.
- Read-only access mechanism and least-privilege boundary for automated inventory.

## Contradictions and documentation gaps

These are recorded, not resolved:

1. **Stage 4 status.** ROADMAP does not mark Stage 4 complete and ARCHITECTURE describes Assessment as not implemented. The repository contains substantial Assessment modules, persistence, migration `0013` and tests, but they are not integrated into runtime. The accurate reading is "domain building blocks exist; no production assessment pipeline".
2. **`.env.example` comment.** It states that changing `SyncPolicy` values "does not yet alter the current Engine". `Settings.from_env()` builds `SyncPolicy`, and `application.py` passes it to `SyncScheduler` and `run_source_sync()`. The comment appears stale.
3. **Stage 1 and 2 status.** Both are implemented in code but have no explicit completion status in ROADMAP, unlike Stage 3. This is a status gap, not evidence of missing code.
4. **Page-error lifecycle.** SYNC_ENGINE describes the full lifecycle as unfinished. Code contains page-error identity, retry and `needs_review` enforcement, but no operator recovery CLI. "Partial" is the accurate status.
