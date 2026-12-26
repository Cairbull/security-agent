# Changelog

Notable changes to Security Agent. This file records release contents, not
deployment status: whether anything has been deployed, and which operations
decisions are still open, stays in [docs/PROJECT_STATUS.md](docs/PROJECT_STATUS.md)
and [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

## [1.1.5] — operator inspection and notification diagnostics

Prepared 2026-12-26. Version metadata reports `1.1.5`
(`src/security_agent/__init__.py`, the single source of truth; packaging
metadata and `security-agent --version` derive from it). The
`compose.production.yaml` image pin is updated to `security-agent:1.1.5` in
this repository; the file on the production VPS is not updated by this change
and no deployment has occurred. The image `security-agent:1.1.5` was built
locally for `linux/amd64` and verified; it has not been transferred to or run
on any VPS. No migration or dependency change: the schema head remains
`0019_assessment_state_receipts`. This release includes all `1.1.4` contents
(Assessment Policy v3 with the NVD selection alias) plus the following.

### Added

- Read-only `assessments list` (`assessment/listing.py`): lists chain-head
  Assessments for one sealed Inventory snapshot (default latest sealed),
  default `--status affected`, optional `--snapshot`, `--cve-id`,
  `--reason-code` and `--limit` (default 100), with snapshot header and
  filtered/displayed counts. No writes, no network, no schema change.
- `notify health`: read-only Outbox status counts and attention rows
  (`failed_permanent`/`uncertain`, stale `sending`, overdue `pending`;
  `--overdue-seconds` default 900, `--limit` default 20). Exits `0` healthy,
  `1` attention, `2` configuration/database error.

### Changed

- `notify run` prints one per-message result line (id, result, status,
  attempts, error code, next attempt, external id) and preserves the aggregate
  summary; it exits `1` when any message in the run ends `failed_permanent`
  or `uncertain` (`0` for no terminal failure including retried-only, `2` for
  configuration/database/Telegram errors). Dry-run is unchanged.
- `NotificationDispatcher` exposes per-message `DispatchMessageResult` values
  and logs one safe warning per unsuccessful attempt/outcome (outbox id,
  attempt, result, status, error code, next attempt) without payload,
  message text, chat id, URLs, tokens or exception text. `httpx`/`httpcore`
  loggers are pinned to `WARNING` in the notify path so request URLs cannot
  leak the Telegram bot token.

## [1.1.4] — Assessment Policy v3 with the NVD selection alias

Prepared 2026-12-24. Version metadata reports `1.1.4`
(`src/security_agent/__init__.py`, the single source of truth; packaging
metadata and `security-agent --version` derive from it). The
`compose.production.yaml` image pin is updated to `security-agent:1.1.4` in
this repository; the file on the production VPS is not updated by this change
and no deployment has occurred. The image `security-agent:1.1.4` was built
locally for `linux/amd64` and verified (version, policy constants, alias
rules); it has not been transferred to or run on any VPS. No migration or
dependency change: the schema head remains `0019_assessment_state_receipts`.

### Added

- **Assessment Policy v3** (`assessment/production_policy.py`):
  `PRODUCTION_POLICY_VERSION = "assessment-production-v3"`. The policy bump
  changes NVD Claim applicability semantics, so `StoredResultIntegrityValidator`
  rejects prior-v2 chain heads as `policy_version_incompatible` and the first
  run for an affected vulnerability persists a conservative successor
  Assessment instead of reusing the old result; historical Assessments and
  receipts are never modified (insert-only behind their triggers).
- **NVD selection alias** (`assessment/claim_selection.py`,
  `assessment/production_policy.py`): `ClaimSelectionAliasRule` widens the
  Claim Selection product scope for one explicit rule
  `nvd-f5-nginx-open-source` — source `nvd`, raw vendor `f5`, raw product
  `nginx_open_source`, canonical product `nginx` — and only when the
  canonical product is already in the active scope and the record's exact
  source code matches. Raw Claim fields (vendor, product, `cpe_2_3`,
  ecosystem, version fields) are never rewritten. Every other F5 NGINX
  product (`nginx_plus`, `nginx_ingress_controller`, `nginx_gateway_fabric`,
  `nginx_instance_manager`, `nginx_modsecurity_waf`) and prefix/partial
  matches stay excluded. NVD remains `CONTEXTUAL_EVIDENCE`: selected NVD
  Claims enter Assessment as non-voting contextual evidence; no NVD
  ProductMatcher alias exists, so Claim identity stays ambiguous.
- **Selection alias trace/versioning**: `SELECTION_ALIAS_RULESET_VERSION =
  "selection-aliases-nvd-v1"`; the draft decision trace records
  `scope.selection_alias_ruleset_version` and `scope.selection_alias_rule_ids`
  (`assessment/assessment_draft_builder.py`, backward-compatible optional
  fields on `UbuntuAssessmentScope`).

### Notes

- The version bump and the changed assessment sources change the runtime
  semantics identity digest, so the first successful run after deployment is
  expected to perform a conservative one-time successor refresh of stale
  receipts (same mechanism as the documented `1.1.3` refresh).
- Mass reassessment is not required for correctness: v2 heads remain valid
  history and v3 successors are created lazily when a vulnerability is
  re-assessed (post-sync phase or manual `assess`).
- Outbox behaviour is unchanged: `unknown`/`not_affected` produce no events;
  successors with notification-equivalent content are suppressed.

## [1.1.3] — release preparation, not yet deployed

Prepared 2026-12-22. This entry describes Stage 1–5 Assessment state
tracking, conservative prefiltering, performance optimization and default-on
enablement prepared in this repository. Version metadata now reports `1.1.3`
(`src/security_agent/__init__.py` and the `compose.production.yaml` image pin);
no `1.1.3` image has been built and no `1.1.3` deployment has occurred. The
owner reports production currently runs `1.1.2`; that report is not
independently verified, and the production database revision is not verified.
The local `compose.yaml` remains `security-agent:local`.

### Added

- **Assessment state tracking, Stage 1** (migration `0019_assessment_state_receipts`):
  storage and triggers for future Assessment prefiltering. No evaluation
  logic changed: no prefiltering, no candidate skipping — every candidate
  still receives a full Assessment, and the existing fingerprint skip gate is
  untouched.
  - `assessment_state_version`: one monotonic version token per logical state
    owner (`inventory_asset`, `inventory_snapshot`, `vulnerability`, `source`,
    `source_record`), maintained by AFTER triggers. Owner inserts create
    version 1, updates increment, deletes remove the token (a reused row id
    can never inherit history); child events bump the parent owner; ownership
    changes bump old and new owners; missing parent/version rows abort the
    statement (fail closed). The migration backfills initial version rows for
    every owner that exists at `0018`.
  - `assessment_state_receipt`: one immutable, trigger-guarded receipt per
    persisted Assessment (unique `assessment_id`, scope validated against the
    referenced Assessment), written inside the same caller-owned transaction
    as the Assessment. Records the schema version (`assessment-state-v1`),
    the runtime semantics/build identity digest, the canonical state manifest
    over every owner in scope (including unselected Claims/Extractions of
    correlated records) and the manifest digest.
  - `assessment/semantics_identity.py`: SHA-256 semantics/build identity over
    the full `assessment` package source, `application.py`,
    `vulnerability/ubuntu_oval_affected_products.py`, the production policy
    version, hash scheme, package and Python versions; cached per process,
    fail-closed on missing sources.
  - `assessment/state_receipts.py`: receipt construction and validation
    (manifest-digest self-consistency, per-owner version match over the full
    correlated scope, current runtime semantics identity). Stage 1 records
    receipts only; nothing consumes them to skip work yet.
  - Backup expected-table set updated to 24 tables at `0019`.
  - Opt-in, temporary-database-only overhead benchmark
    `scripts/benchmark_state_version_overhead.py` (sync-write and
    assessment-phase A/B with version triggers enabled versus dropped, plus
    direct receipt-cost measurement). Not collected by pytest; never touches
    production databases.
  - Downgrade of `0019` refuses while receipts exist.

- **Conservative Assessment prefilter and receipt-renewal gate, Stage 3**:
  two separate mechanisms with separate contracts, gated by the new
  `SECURITY_AGENT_ASSESSMENT_PREFILTER_ENABLED` flag (strict `true`/`false`
  parsing; default off in Stage 3, enabled by default in Stage 5). No schema
  migration, no dependency change.
  - Canonical strict chain resolver (`assessment/chain.py`): one resolver
    for the full runner, the prefilter and the Stage 2 shadow; a valid graph
    must be exactly one covering linear path; malformed ids, duplicates,
    self-links, missing predecessors, missing/multiple roots, branches,
    cycles and disconnected components are rejected with closed reason
    codes; iterative traversal, permutation-independent.
  - Shared stored-result/receipt integrity validator
    (`assessment/stored_result_integrity.py`): one validator for prefilter
    eligibility and the reuse gate; verdicts (invalid stored result/receipt)
    are distinct from operational failures (`StoredResultIntegrityError`),
    which roll back and fail the candidate instead of masking infrastructure
    problems as state changes.
  - Post-sync prefilter (`assessment/prefilter.py`, flag on): eligibility
    from persisted state only (chain, receipt, integrity, semantics,
    dependency state, sealed snapshot currency, distribution guard); a
    successful skip is read-only (explicit rollback, no draft, no fingerprint
    recomputation, no writes); every defect fails closed to ineligible; the
    manual `assess` command never uses the prefilter. Explicit flag off
    preserves Stage 2 shadow validation and full Assessment for every
    candidate.
  - Full-runner reuse/renewal gate (flag-independent, manual and post-sync):
    reuse only on a valid current receipt, valid stored result, unchanged
    dependency state, matching fingerprint and matching fresh decision
    content; otherwise a successor Assessment plus a new receipt is persisted
    in the same caller-owned transaction — a missing, stale or invalid
    receipt persists a successor even with a matching fingerprint; historical
    receipts are never modified.
  - Outbox notification identity v2: new writes use
    `assessment-notification:v2:<vulnerability_id>:<inventory_snapshot_id>:<content_digest>`
    (digest over every notification-equivalence field); `OutboxStore.append`
    verifies existing-key content (equal content is an idempotent repeat with
    delivery state preserved; different content raises
    `OutboxContentConflictError` and rolls back); v1 rows remain readable and
    deliverable and are never rewritten; equivalent successor refreshes
    suppress the Outbox append (no duplicate notifications, no recreation of
    absent rows, no history repair); pending events are never cancelled.
  - New `prefilter_skipped_assessments` counter on the post-sync summary;
    reconciliation `considered = persisted + unchanged + skipped +
    prefilter_skipped + failed`.
  - Opt-in, temporary-database-only benchmark
    `scripts/benchmark_prefilter.py` (same build for both arms, 2 warm-up +
    7 measured runs, median whole-phase wall time, corpora 2,000/23,000 and
    14,956/172,960, persistence-equivalence, zero-write and stale-semantics
    proof gates, per-scenario performance gates). Not collected by pytest;
    never touches production databases.
  - Semantics transition: the new modules change the semantics identity
    digest, so the first run after deployment refreshes every stale receipt
    with a successor Assessment (expected one-time behavior).

- **Assessment performance optimization, Stage 4**: removes redundant
  Assessment queries while preserving Assessment semantics, receipt
  immutability, fail-closed prefilter behavior, caller-owned transactions,
  atomic Assessment + receipt + Outbox writes, Outbox v1/v2 compatibility,
  manual `assess` behavior and prefilter flag behavior (kept default-off in
  Stage 4; enabled by default in Stage 5). No schema migration or dependency
  change. P4 (predecessor row reuse) and P5 (batch evidence inserts) are
  deferred.
  - Permanent SQL-statement query-count regression tests
    (`tests/integration/test_assessment_query_counts.py`,
    `tests/integration/_query_counter.py`) use upper bounds and repeated
    read-template detection instead of exact totals or timing assertions,
    covering post-sync fresh/unchanged/successor/prefilter-skip/fallback,
    manual fresh/unchanged, hasher scaling, prepared persistence, receipt
    validation and shadow validation.
  - Skip input fingerprint computation and reuse-gate work when no chain head
    exists (P3a); persistence computes the fingerprint itself in that case.
  - Deduplicate validator/receipt state loading (P1): shared manifest parsing
    with lazy single digest evaluation, owner coercion, per-pass snapshot
    asset cache, and one disjunctive owner-version query instead of one query
    per owner type; custom receipt services keep the two-argument validation
    contract; shadow outcomes, reasons, diagnostics and multi-defect
    classification order are unchanged.
  - Batch `InputContentHasher` projection loading (P2) with fixed query counts
    (500-id chunks) while preserving per-input projection, validation order,
    canonicalization and byte-identical fingerprints; custom hashers fall back
    to per-item `hash_input`.
  - Optional `PreparedInputFingerprint` reuse during persistence (P3b):
    `prepare_for_draft` binds draft scope, hashed inputs, aggregate
    fingerprint, connection identity, active transaction identity and
    `total_changes` marker; `persist(..., prepared_fingerprint=...)` validates
    query-free and fails closed before the savepoint or any writes on any
    mismatch/tamper/state change (wrong type → input validation error,
    binding/integrity failures → integrity error) without silent
    recomputation. Existing callers omit it and keep computing inside
    persistence; prepared reuse never commits, rolls back or takes ownership of
    the caller transaction and preserves nested savepoint behavior.
  - Semantics transition: the first run after deployment refreshes stale
    receipts with successor Assessments.

### Changed

- **Assessment prefilter enabled by default, Stage 5**: enables the Stage 3
  conservative post-sync prefilter by default. No schema migration, dependency
  or additional configuration mechanism.
  - `Settings.assessment_prefilter_enabled`, the `Settings.from_env` fallback
    and the direct `_run_post_sync_ubuntu_assessment` helper default are
    `True`. Strict boolean parsing is unchanged: only `true`/`false`
    (case-insensitive, surrounding whitespace trimmed) are accepted; blank or
    other values raise `ConfigurationError`.
  - Rollback requires explicitly setting
    `SECURITY_AGENT_ASSESSMENT_PREFILTER_ENABLED=false`, which restores
    Stage 2 shadow validation and the full Assessment path for every
    candidate. Unsetting the variable does not disable the prefilter.
  - Ineligible `validation_unavailable` candidates fall back to the full
    Assessment path, which may persist a successor if that path succeeds.
    Eligible skips remain read-only with an explicit rollback and zero writes.
  - No wall-clock performance improvement has been measured and no speedup is
    claimed.
  - Semantics transition: the `application.py` edit changes the semantics
    identity digest, so stale receipts from earlier builds receive the
    expected conservative one-time successor refresh; historical receipts are
    never modified or deleted.
  - Tests and docs updated: config default/explicit-false/strict-parsing
    coverage; shadow-mode tests explicitly set `prefilter_enabled=False`;
    post-sync rerun expects a prefilter skip by default plus a new
    explicit-false end-to-end shadow + full-Assessment test; direct benchmark
    script callers are pinned to `prefilter_enabled=False`; `.env.example`
    and the architecture/status docs reflect default-on behavior.
  - Release transition: the first successful `1.1.3` run refreshes stale
    receipts with conservative one-time successor Assessments; historical
    receipts are never modified or deleted.
  - Rollback compatibility risk: rolling back from `1.1.3` to the
    owner-reported `1.1.2` image after `1.1.3` has written v2 Outbox events
    can create duplicate notifications. The `1.1.2` baseline writes legacy
    `assessment-notification:v1:...` keys and has no equivalent-refresh
    suppression, and existing v2 rows/history do not suppress the old code's
    v1 writes. Inspect the Outbox before resuming delivery after rollback.
  - No wall-clock performance improvement has been measured for the
    Stage 3–5 work and no speedup is claimed. The opt-in benchmark scripts
    were not run as part of release preparation.

## [1.1.0] — release preparation, not yet released

Prepared 2026-12-16. This entry describes backup work that is not part of the
released `1.0.0` image. Version metadata now reports `1.1.0`
(`src/security_agent/__init__.py` and the `compose.production.yaml` image pin);
no 1.1.0 image has been built, and no production deployment or backup has
occurred.

### Added

- **Backup service** (`security_agent.backup`): `create_backup`,
  `verify_backup`, `list_backups` and `prune_backups`.
  - The source database is opened read-only through a SQLite URI with a
    bounded timeout and copied with the standard-library
    `sqlite3.Connection.backup` API. The live database is never written,
    renamed, truncated or deleted.
  - Backups are written as `security-agent-<YYYYMMDDTHHMMSSZ>.sqlite3` (UTC),
    refuse to overwrite an existing file, are created first as `.partial`
    with mode `0600` in a `0700` directory, verified, and only then published
    with an atomic link. A failure removes only that operation's `.partial`
    file and leaves existing backups untouched.
  - Successful output includes the published path, size and SHA-256.
  - Verification runs `PRAGMA integrity_check`, `PRAGMA foreign_key_check`,
    requires all expected tables from the migrated schema (extra tables
    allowed; 22 tables as of revision `0018_sync_recovery_audit`), requires
    exactly one non-empty `alembic_version` row, and requires
    `journal_mode=delete`. It does not enforce a specific Alembic revision
    value; the actual value is reported for manual comparison. A drift-guard
    test keeps the table constant aligned with the migrated schema.
  - Retention keeps the newest 7 backups by default and prunes only after the
    new backup is verified and published. Only files matching the exact
    backup name pattern with valid timestamps are candidates; unrelated files,
    `.partial` files, unparseable names and the source database are never
    deleted. A prune failure preserves the new backup and reports the error.
- **CLI**: `security-agent backup run [--keep N] [--backup-dir PATH]` and
  `security-agent backup verify PATH`. The default directory is
  `<parent of SECURITY_AGENT_DATABASE_PATH>/backups/`
  (`/var/lib/security-agent/backups/` in production). Exit codes: `0` success,
  `1` backup/verification/retention failure, `2` configuration or usage error.
  No new environment variables, dependencies, or `backup list` command.
- **Ubuntu OVAL sync CLI**: `security-agent sync ubuntu_oval [--until-complete]
  [--max-runs N]` (alias `ubuntu-oval`, default `--max-runs 1000`), reusing
  `application.run_ubuntu_oval_sync`, the Scheduler and Sync Engine. Single-run
  output includes run ID, counts, session status and the post-sync assessment
  summary; Scheduler skips exit 0, sync/configuration/usage errors exit 2 and
  interrupt exits 130. Does not enable the source or change scheduling.
- **Tests**: offline service and CLI tests over temporary migrated databases
  covering successful creation, unchanged source (content and SHA-256),
  permissions, corrupted/truncated/incomplete backups, missing or multiple
  Alembic rows, WAL rejection, overwrite refusal, retention and decoy files,
  source protection, prune failure, failed-backup no-prune, default directory
  and CLI exit codes. No network, provider, VPS or production database access.
- **Tests**: Ubuntu OVAL CLI unit and integration coverage over mocked HTTP and
  temporary SQLite; no real API or provider calls.
- **Page-error lifecycle for scheduled Ubuntu OVAL sessions**: migration
  `0017_page_error_full_snapshot` widens `ck_sync_page_errors_phase` to include
  `full_snapshot` (table reconstruction preserves all rows and constraints;
  downgrade restores the original CHECK and refuses `full_snapshot` rows).
  Qualifying failures (`COLLECTOR_PARSING_ERROR`, `INVALID_COLLECTOR_PAGE`,
  `SOURCE_RECORD_INVALID`) of scheduled Ubuntu OVAL runs are recorded in a
  separate fenced transaction before failure finalization: first failure sets
  a 15-minute retry cooldown preserving session/cursor; the Scheduler returns
  `NOT_DUE` until due and `RETRY_PAGE` for the exact page afterwards; a second
  failure on the same page atomically sets `needs_review` while the retry
  timestamp stays; a successful retry deletes the row with the page
  persistence; mismatched rows fail closed. Network/rate-limit/response/
  cursor/database/extraction/lease/config/internal errors and other sources
  never record page errors. No production database was touched.
- **Operator recovery CLI for Ubuntu OVAL page errors**: migration
  `0018_sync_recovery_audit` adds the append-only `sync_recovery_audit` table
  (one durable event per confirmed action, committed with the state mutation
  in one `BEGIN IMMEDIATE` transaction; stores the cursor fingerprint, never
  the raw cursor; downgrade refuses while audit events exist).
  `security-agent recovery show <source>` is read-only diagnostics for any
  registered source (session, mode/phase, cursor fingerprint, page-error
  state, `needs_review`, active run/lease, Scheduler next-action preview, five
  most recent audit events, and detected inconsistencies reported but never
  repaired; exits 0 even with findings). `recovery retry` and `recovery
  abandon` are restricted to `ubuntu_oval_cve_resolute`, require `--reason`
  and operator confirmation (`--yes` or interactive `[y/N]`, following the
  `db upgrade` precedent), and re-validate preconditions inside the mutating
  transaction. `retry` is state-only: it clears `needs_review` so the next
  normal `sync ubuntu_oval` retries the exact same page through the regular
  Scheduler/Engine `RETRY_PAGE` path, preserving session/cursor/page-error
  identity/committed records/historical runs; recovery never invokes the
  engine or the network. `abandon` clears the session/cursor/`needs_review`/
  matching page-error, finalizes an expired orphaned run like the engine's
  lease-expiry handling (`RUN_INTERRUPTED`, one counted failure), refuses
  unexpired leases, and never deletes records/revisions/correlations/claims/
  assessments/outbox/success timestamps/historical runs, never marks an
  incomplete snapshot successful, does not enable the source and starts no new
  sync. No production database was touched.

### Documentation

- [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) sections 13, 14 and 18 now make the
  CLI the primary backup/verification procedure and keep the manual
  `--entrypoint python` procedures as fallbacks; restore remains the manual
  section 15 procedure.
- [docs/PROJECT_STATUS.md](docs/PROJECT_STATUS.md),
  [docs/ROADMAP.md](docs/ROADMAP.md),
  [docs/PROJECT_CONTEXT.md](docs/PROJECT_CONTEXT.md) and
  [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) record the implemented backup
  surface and what remains open.
- [docs/SYNC_ENGINE.md](docs/SYNC_ENGINE.md) §9–§10 record the implemented
  recovery CLI and migration `0018_sync_recovery_audit`;
  [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) §14 lists the 22-table expected
  set at revision `0018`.

### Not included

- No image build or publish, no systemd timer, no overlap lock, no offsite
  copy, no backup schedule/cadence, no RPO/RTO decision, and no restore CLI.
  Restore is still the manual documented procedure.
- Release work still required for 1.1.0: build and validate the 1.1.0 image,
  repeat the local deployment smoke checks and record validation.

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
