# Architecture

Canonical for data model, applicability rules, events and Outbox. Deployment, backup/restore and rollback runbook: [DEPLOYMENT.md](DEPLOYMENT.md). Stack and modules: [PROJECT_CONTEXT.md](PROJECT_CONTEXT.md). Sync: [SYNC_ENGINE.md](SYNC_ENGINE.md). Record storage rules: [SOURCES.md](SOURCES.md). Status: [PROJECT_STATUS.md](PROJECT_STATUS.md).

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
- `InventorySnapshot` — snapshot: time, input method, completeness; OS and Nginx required. Component provenance is `source_type` `manual_cli` (CLI) or `discovery` (automated discovery, described below).
- `Component` — OS, package or app in a snapshot. Package: name/ID, distro and version, installed package version, upstream version if known. OS components may carry an optional distribution codename (e.g. `resolute` for Ubuntu 26.04, migration `0016`); it is provenance only — nginx rows never carry one (enforced by the store builders, not by a rebuilt CHECK), and Assessment never reads it. Nginx values are never collapsed into one number.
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

### Condition structure declaration

Every `AssessmentPolicy` rule carries a `condition_structure` declaration, strict `source_tree` by default. `source_tree` means condition evaluation runs through a leaf-based configuration tree (e.g. the NVD builder `NvdConditionInputBuilder` → `ConditionEvaluator`, which hard-requires the exact `nvd`/`nvd-cpe`/`1` pair). `condition_free` is reachable only through an explicit policy declaration: sources without configuration trees (e.g. distro OVAL package claims) can then reach a verdict without a condition leaf.

The declaration is bound end to end and fails closed:

- `AssessmentPolicy` issues one `ConditionDeclaration` per validated rule; `declaration_for(triple)` returns it, bound to the exact rule object.
- `ConditionContextProducer` holds one policy instance and re-verifies the exact rule for the Claim's triple on every call (rule identity against the live policy, policy version match); it refuses `source_tree` triples — those must use the condition tree path. Condition-free contexts are minted only for declared pairs via `build_condition_free_context`.
- `ClaimConditionContextResult.structure` is required: `source_tree` contexts keep the leaf-based invariants and carry no declaration; `condition_free` contexts are pinned (no leaf, no configuration index, all condition truths TRUE, complete) and must carry their declaration.
- `ClaimEvaluationInput` requires the `ClaimSourceContext` for the evaluated Claim and validates the declaration triple against it, so a condition-free context can never be paired with a Claim from a different source/extractor/version triple.
- `ClaimEvaluator` relaxes the missing-leaf gate only for `condition_free` contexts; an undeclared or forged leaf-less context still yields `unknown` (`claim_condition_leaf_missing`). The `vulnerable` guards are unchanged.

Condition contexts are in-memory evaluation types: no fingerprint, persistence, or migration impact. The production policy (`assessment/production_policy.py`) declares `condition_free` for the Ubuntu OVAL pair; every other policy pair stays strict `source_tree`.

### Ubuntu-scope assessment assembly (implemented)

`assessment/production_policy.py` freezes the approved Ubuntu-scope configuration as policy `assessment-production-v2`:

- Role matrix: NVD `nvd-cpe` APPLICABLE + CONTEXTUAL_EVIDENCE (`source_tree`); NGINX and CISA KEV APPLICABLE + CONTEXTUAL_EVIDENCE; Ubuntu OVAL `ubuntu-oval-affected-products` APPLICABLE + PRODUCT_VERSION_APPLICABILITY_ASSERTION + CONDITION_FREE — the only condition-free declaration.
- Selection scoping: the Ubuntu pair is ecosystem-scoped to `ubuntu:26.04` and product-scoped to `nginx`; NVD is selected without an ecosystem filter (its Claims carry none) but product-scoped to `nginx`. NGINX/KEV pairs keep ecosystem-only scoping and stay empty.
- Version interpretation: one rule for the Ubuntu pair, RANGE / PACKAGE / dpkg (fixed EVR values are exclusive upper bounds). Unfixed Ubuntu Claims carry no version assertion and evaluate UNKNOWN by construction. NVD has no interpretation rule and no `cpe-2.3` comparator: a CPE rule belongs to the deferred CPE-comparison decision.
- NVD Claims are CONTEXTUAL_EVIDENCE: they never cast a verdict vote, so CPE-only evidence cannot downgrade or override the Ubuntu OVAL assertion. Without an NVD alias rule their product identity stays ambiguous (`product_identity_ambiguous`), and their condition tree is deliberately not evaluated: the runner mints a leaf-less `source_tree` context with reason `condition_tree_evaluation_not_performed`, which fails closed (`claim_condition_leaf_missing`) if applicability ever becomes TRUE.
- Inventory version schemes: `("nginx", "package_version") → dpkg` is the only registered comparator; `("nginx", "upstream_version") → nginx-upstream` and `("operating_system", "distribution_version") → ubuntu-release` are fail-closed placeholders with no comparator.
- Alias rules: inventory side keyed strictly on `component_type="nginx"` + `package_name="nginx"`; claim side on `vendor="Canonical"` + `product="nginx"` + `ecosystem="ubuntu:26.04"`. Variant packages (nginx-full, nginx-core, njs, lua-nginx-*) are separate sources or packages with independent versions and are never aliased; they stay UNKNOWN pending an explicit extension. No NVD alias rule exists yet.
- The production comparator registry registers dpkg only, and `PRODUCTION_VERSION_SCOPE_COMPATIBILITY_REGISTRY` is deliberately empty: no cross-domain (CPE/dpkg) compatibility rules.

`application.run_ubuntu_assessment` (CLI: `security-agent assess --vulnerability-id | --cve-id [--inventory-snapshot-id]`) assembles one verdict per run inside one caller-owned `BEGIN IMMEDIATE` transaction:

1. Resolve the target (exactly one of vulnerability id / CVE id) and the Inventory snapshot (explicit id or the latest sealed one).
2. Materialize policy expectations for the vulnerability's correlated records; select Claims per applicable extractor pair. The Ubuntu pair is scoped to `ecosystem="ubuntu:26.04"` and product name `nginx`; NVD is selected without an ecosystem filter and product-scoped to `nginx`; other pairs keep ecosystem-only scoping.
3. Load the snapshot; a run whose OS component is not Ubuntu 26.04 skips with `inventory_distribution_not_supported` (no persistence).
4. Prepare claim contexts against the nginx component only (PACKAGE version source for Ubuntu Claims, no version source for NVD Claims). Evaluate Ubuntu CONDITION_FREE contexts via `ConditionContextProducer`/`ClaimEvaluator`; NVD Claims get the deferred leaf-less `source_tree` context described above. Then run product evaluation and aggregation with the empty compatibility registry.
5. Build the draft (`assessment/assessment_draft_builder.py`): inputs, evidence and a frozen decision trace with scope, aggregation and guard sections. Negative guard: an aggregate `NOT_AFFECTED` carrying ≥1 product-scoped Ubuntu exclusion persists as `unknown` (`product_scope_excluded_claims`) — a negative verdict is only as strong as the exclusion evidence behind it. `affected`, `needs_review` and `unknown` pass through untouched.
6. Reuse/renewal gate (Stage 3): the input manifest covers vulnerability, snapshot, policy version and hashed inputs only (no status, trace or evaluation time). When a chain head exists, the gate validates the head's receipt and stored result through the shared integrity validator and compares the fresh fingerprint and decision content with the stored result. Reuse (`unchanged_input_fingerprint`, no new rows) requires a valid current receipt, unchanged dependency state and a matching fresh draft. A missing, stale or invalid receipt, an integrity failure or a differing draft persists a successor linked by `supersedes_assessment_id` = chain head plus a new receipt in the same transaction; a matching fingerprint alone never authorizes reuse. Persistence raises if the head moved in the meantime. The gate is flag-independent and also applies to manual runs.
7. Persist through `AssessmentNotificationIntegration` (Assessment plus optional Outbox row in the same transaction).

Correlation evidence resolves per source record's latest revision (the correlation stage stores one evidence row per revision; the materializer and selection pick the max revision). Reruns of identical inputs are no-ops; a new source revision or a newer sealed snapshot produces a successor Assessment.

### Post-sync Ubuntu Assessment phase (implemented)

`application._run_source_sync` triggers the Ubuntu Assessment phase after every successful sync whose `SyncResult.session_pending` is `False` (a terminal pass of the session; bounded passes leave the summary `None`). The phase is best-effort with respect to the sync: it never changes the sync status or decision.

Candidate derivation, per batch:

1. Capture the pre-run `active_sync_session` before the Sync Engine can finish it (terminal finalization clears it).
2. Candidates = terminal `SyncResult.vulnerability_ids` ∪ vulnerabilities correlated by the current source during the session (`vulnerability_source_record.created_at >= session.created_at`, scoped to the current source; the exact session processed-ID set is not persisted, so the timestamp derivation is a subset and earlier-pass unchanged inputs are fingerprint no-ops).
3. Intersect with Ubuntu OVAL-correlated vulnerabilities (`ubuntu_oval_cve_resolute` correlations); non-Ubuntu candidates are never assessed.
4. Pin the latest sealed Inventory snapshot once per batch; no sealed snapshot skips the phase once with `inventory_snapshot_missing`.

Each candidate runs `_assess_ubuntu_vulnerability` inside its own `BEGIN IMMEDIATE` transaction: one failure rolls back only that vulnerability and the loop continues (`failed_assessments`); an unchanged input fingerprint is a no-op (`unchanged_assessments`). Unexpected phase-level errors are reported as `assessment_phase_failed` without failing the sync. The outcome is exposed as `PostSyncAssessmentSummary` on the `*SyncResult` DTOs and rendered by the `sync nvd|cisa_kev|nginx_security|ubuntu_oval` CLI commands (`ubuntu-oval` is an alias for `ubuntu_oval`; single run and `--until-complete`). There is no durable retry queue for failed Assessments; the next terminal sync of the same source re-derives and re-assesses them (fingerprint idempotency makes unchanged reruns no-ops).

### Assessment state tracking (implemented, Stage 1)

Migration `0019_assessment_state_receipts` adds the storage and triggers for future Assessment prefiltering. Stage 1 never prefilters or skips: every candidate still receives a full Assessment; only receipts and version bookkeeping are added.

- `assessment_state_version` — one monotonically increasing version token per logical state owner: `inventory_asset`, `inventory_snapshot`, `vulnerability`, `source`, `source_record` (primary key `owner_type` + `owner_id`). AFTER triggers maintain the table: owner inserts create version 1, owner updates increment, owner deletes remove the token (a reused row id can never inherit history), and child events bump their parent owner — snapshots/components/seals bump their `inventory_asset`/`inventory_snapshot`, source records bump their `source`, revisions/extractions/claims bump their `source_record`, identifiers/correlations bump their `vulnerability`. An ownership change bumps the old and the new owner. Missing parent or version rows abort the statement (`RAISE(ABORT, ...)`): state tracking fails closed instead of silently losing invalidation signal. Application code only reads the table.
- `assessment_state_receipt` — one immutable receipt per persisted Assessment (unique `assessment_id`, trigger-guarded against update/delete, scope validated against the referenced Assessment): schema version (`assessment-state-v1`), the runtime semantics/build identity digest, the canonical state manifest (every owner in scope — the Vulnerability, the sealed InventorySnapshot and its InventoryAsset, plus every correlated source record and its Source, including records whose Claims were not selected into the draft) and the manifest digest, plus UTC creation time. The receipt is inserted inside the same caller-owned transaction as the Assessment, so persistence and receipt are atomic.
- Semantics/build identity (`assessment/semantics_identity.py`) — SHA-256 digest over every Python source file of the `assessment` package, `application.py`, `vulnerability/ubuntu_oval_affected_products.py`, the explicit production policy version, the hashing scheme, the application package version and the Python version. Computed once per process and cached; a missing source fails closed with `AssessmentSemanticsError`.
- Receipt validation (`assessment/state_receipts.py`) compares a stored receipt with the current state: manifest-digest self-consistency, per-owner version match for the full correlated scope, and the current runtime semantics identity. Stage 1 exposes this only; nothing consumes it to skip work yet.
- Downgrade refuses while receipts exist (they document which Assessment saw which state and must be exported deliberately). Synchronization-overhead benchmarking is the opt-in temporary-database script `scripts/benchmark_state_version_overhead.py` (sync-write A/B with triggers on vs dropped, assessment-phase A/B and direct receipt-cost measurement); it is never collected by pytest and never touches production databases.

### Shadow receipt validation (implemented, Stage 2)

`assessment/shadow_validation.py` adds read-only shadow validation: for each post-sync candidate it predicts whether the chain-head Assessment's receipt proves the dependency state unchanged. The prediction is diagnostic only — Stage 2 never skips, prefilters or shortens an Assessment. Every candidate still executes the complete existing Assessment path, and no shadow decision can suppress Assessment or Outbox persistence.

- Integration boundary: shadow validation runs only inside `_run_post_sync_ubuntu_assessment`, inside each candidate's existing caller-owned `BEGIN IMMEDIATE` transaction, before the full Assessment. The `assess` CLI path (`run_ubuntu_assessment`, `_assess_ubuntu_vulnerability`), the fingerprint logic and all evaluation code are untouched. Stage 2 therefore observes only post-sync Assessment candidates; broader coverage is to be reconsidered separately before Stage 3.
- Validator: `ShadowAssessmentValidator.validate` uses only the caller-provided connection, performs read-only queries, never opens a transaction and never raises — every unexpected error fails closed to `WOULD_ASSESS_VALIDATION_ERROR`. It resolves the chain head, locates the head's receipt, checks receipt schema version, scope columns and manifest payload, manifest scheme, digest self-consistency and owners structure, then delegates the state comparison to the Stage 1 `validate_receipt`. Missing, malformed, inconsistent, incomplete or uncertain state never produces `WOULD_SKIP_UNCHANGED`.
- Decisions: `WOULD_SKIP_UNCHANGED`, `WOULD_ASSESS_NO_RECEIPT`, `WOULD_ASSESS_INVALID_RECEIPT`, `WOULD_ASSESS_SEMANTICS_CHANGED`, `WOULD_ASSESS_DEPENDENCIES_CHANGED`, `WOULD_ASSESS_INCOMPLETE_STATE`, `WOULD_ASSESS_CHAIN_INVALID`, `WOULD_ASSESS_VALIDATION_ERROR`.
- Comparison outcomes (`classify_shadow_outcome`, pure): `correct_skip` (skip prediction + fingerprint no-op), `correct_assessment` (reassessment prediction + persisted successor), `conservative_miss` (reassessment prediction + fingerprint no-op — a performance opportunity, not an error), `false_skip` (skip prediction + persisted Assessment — critical), `false_skip_inconsistent` (skip prediction + distribution guard skip contradicting the validated receipt — critical), `assessment_error_after_would_skip` (skip prediction + full-Assessment failure — a review finding; the failure alone does not prove the shadow was incorrect), `guard_not_comparable`, `assessment_failed`.
- Diagnostics stay in memory: per-candidate `ShadowCandidateDiagnostics` (identifiers and digests only), eight `shadow_*` counters on `PostSyncAssessmentSummary`, one CLI summary line, and `logger.warning` for the critical and review findings only. No diagnostics table, no Outbox messages, no Telegram notifications.
- Chain traversal delegates to the canonical strict resolver (`assessment/chain.py`), shared with the full runner and the Stage 3 prefilter; the shadow adapter maps its outcomes into the Stage 2 decision vocabulary (root problems map to the legacy `chain_root_missing_or_ambiguous` reason, branches to `chain_branch`, other canonical reasons pass through). The Stage 2 duplication debt is resolved; differential tests pin the equivalence (including DB-unreachable invalid states reconstructed on disposable test databases with the blocking guards dropped).
- Flag interaction: with the Stage 3 assessment prefilter flag (`SECURITY_AGENT_ASSESSMENT_PREFILTER_ENABLED`) enabled, the prefilter replaces shadow validation for every candidate and the shadow is not run; with the flag disabled (the default), shadow validation behaves exactly as in Stage 2.
- Semantics transition: adding Stage 2/3 code changes the semantics identity digest, so receipts written by an earlier build temporarily yield `WOULD_ASSESS_SEMANTICS_CHANGED` (shadow) or a stale receipt verdict (prefilter/reuse gate) until an Assessment is re-persisted under the current build. This is expected conservative behavior: a stale identity can never produce a skip, and the reuse gate persists a successor with a fresh receipt on the first run after the transition.
- Shadow-overhead benchmarking is the opt-in temporary-database script `scripts/benchmark_shadow_validation.py` (identical-state A/B pairs across `fresh`/`unchanged`/`changed` configurations, per-call shadow validation timing and exact SQL-query attribution, decision distribution, false-skip assertion and Assessment/receipt/Outbox persistence-equivalence verification); it is never collected by pytest and never touches production databases.

### Conservative Assessment prefilter and reuse gate (implemented, Stage 3)

Stage 3 introduces two separate mechanisms with separate eligibility/reuse contracts. They never run for the same candidate and never mix decisions.

**Prefilter contract (post-sync loop only, flag ON).** The conservative prefilter (`assessment/prefilter.py`) decides, from persisted state alone, whether the chain-head Assessment can be reused without recomputation. Eligibility checks, in order: canonical chain integrity (one covering linear path); receipt presence and uniqueness; stored-result and receipt integrity via the shared validator; semantics identity; dependency-state equality (rebuilt manifest equals the recorded manifest); sealed snapshot and per-asset currency (the receipt's snapshot must be the latest sealed snapshot for its Inventory asset, resolved inside the candidate's transaction); and the distribution guard. On success the caller reports a skip (`skip_reason = assessment_state_unchanged`) carrying the stored chain-head result. The prefilter never constructs a draft, never recomputes the Assessment or its input fingerprint, and never writes Assessment, receipt or Outbox data: a successful skip performs reads only, followed by an explicit rollback of the read-only transaction. Any failure, malformed state or unexpected error fails closed to ineligible; rollback or transaction-release errors never become successful skips (the candidate counts as failed). A guard-rejected snapshot is ineligible — the full runner applies the guard and persists nothing. The manual `assess` command never uses the prefilter.

**Full-runner reuse gate contract (every invocation, flag-independent).** `_assess_ubuntu_vulnerability` computes normally first (unchanged pipeline, including the distribution guard whose rejection behavior is preserved). Afterwards the gate compares the fresh draft with the stored chain-head result and receipt state. Reuse (skip, no new rows) requires all of: receipt present and structurally valid; stored-result integrity valid; semantics identity current; dependency state unchanged; fresh fingerprint equal to the stored fingerprint; fresh decision content (status, reason code, summary, canonical decision-trace projection) equal to the stored result. Otherwise the runner persists a successor Assessment (supersedes the chain head) plus a new receipt in the same caller-owned transaction; historical receipts are never modified and the new receipt carries the current semantics identity. A missing, stale or invalid receipt persists a successor even when the fingerprint and decision content match, because a receipt under the current identity requires a new immutable row. This gate applies to manual Assessment and every post-sync candidate, regardless of the prefilter flag.

**Verdicts versus operational failures.** The shared integrity validator (`assessment/stored_result_integrity.py`, used by both mechanisms) classifies outcomes into verdicts (valid/invalid with closed reason codes — content defects such as missing/stale/invalid receipts, illegal status/reason pairs, guard-trace inconsistencies, provenance gaps, unsealed or non-current snapshots, rejected distribution guards) and operational failures (`StoredResultIntegrityError` — database errors, inactive transactions, states that prevent establishing the scope). Verdict-invalid leads to a successor (gate) or ineligibility (prefilter); operational failures lead to rollback and a failed candidate (gate) or ineligible plus warning log (prefilter) — never a successor, so infrastructure problems are never masked as state changes.

**Canonical chain resolver.** `assessment/chain.py` is the single strict resolver for Assessment chains, used by the full runner, the prefilter and the Stage 2 shadow. A valid graph forms exactly one covering linear path; malformed ids, duplicate ids, self-links, missing predecessors, missing/multiple roots, branches, reachable cycles, unreachable cycles and disconnected components are rejected with closed reason codes. Traversal is iterative (no recursion-limit dependence) and the result is permutation-independent. Adapters map rejections as they see fit: the runner raises (transaction rolls back), the prefilter and the shadow stay ineligible. Production constraints already forbid most malformed graphs; the resolver stays strict regardless and constraint-forbidden states are tested on isolated disposable databases.

**Feature flag.** `SECURITY_AGENT_ASSESSMENT_PREFILTER_ENABLED` (strict boolean parsing: only `true`/`false`, case-insensitive; invalid values raise `ConfigurationError` at startup). Flag OFF (default): Stage 2 shadow validation and the full Assessment for every candidate, exactly as before. Flag ON: the prefilter replaces the shadow for every candidate; eligible candidates skip, ineligible candidates continue through the normal full path; the shadow never runs in that mode.

**Counters and diagnostics.** `PostSyncAssessmentSummary.prefilter_skipped_assessments` is distinct from persisted/unchanged/skipped/failed and from the shadow outcomes; the reconciliation equation is `considered = persisted + unchanged + skipped + prefilter_skipped + failed`. There is no separate prefilter audit record; structured logs carry identifiers and digests only, never Assessment payload content.

**Outbox v2 identity and refresh scenarios.** New notification writes use the v2 event identity (`events/notification_identity.py`): `assessment-notification:v2:<vulnerability_id>:<inventory_snapshot_id>:<content_digest>`, where the digest is SHA-256 over canonical JSON of a domain/scheme identifier plus every notification-equivalence field (event type, vulnerability ID, inventory snapshot ID, status, reason code, summary, input fingerprint, CVE ID/source/inventory snapshot timestamp including absence). Excluded from identity: `evaluated_at`, Assessment ID and chain position, receipt fields, delivery state. `OutboxStore.append` verifies an existing `(event_key, channel)` row's event type and canonical identity content: equal content returns the existing row unchanged (idempotent repeat, delivery state preserved); different content raises `OutboxContentConflictError` and the caller rolls back. Existing v1 rows remain readable and deliverable and are never rewritten. For successors, `AssessmentNotificationIntegration` suppresses the append when the successor's notification identity equals its predecessor's (equivalent refresh): no duplicate notification, no recreation of a delivered notification whose row is absent, no repair of historically missing notifications. Changed content always produces its own v2 event; previous pending events are never cancelled or mutated. The Outbox reflects events as they existed at their creation time — a delivered notification may not correspond to the latest Assessment (for example an `affected` → `unknown` transition creates no event and leaves the existing pending event deliverable). Retention assumptions: delivered and failed rows are retained, no deletion/pruning, no automatic cancellation/retraction, no durable notification ledger.

**Prefilter benchmarking** is the opt-in temporary-database script `scripts/benchmark_prefilter.py` (same Stage 3 build for both arms, 2 warm-up + 7 measured runs, median whole-phase wall time, corpora 2,000/23,000 and 14,956/172,960, correctness gates including persistence equivalence and zero-write skips, per-scenario performance gates); it is never collected by pytest and never touches production databases.

### Assessment performance optimization (implemented, Stage 4)

Stage 4 reduces Assessment query counts without changing Assessment semantics, receipt immutability, the fail-closed prefilter, caller-owned transaction ownership, atomic Assessment + receipt + Outbox writes, Outbox v1/v2 identity semantics, manual `assess` behavior or the default-off prefilter flag. No schema migration or dependency was added.

- **T0 query-count baseline.** `tests/integration/test_assessment_query_counts.py` and `tests/integration/_query_counter.py` count SQL statements through a SQLAlchemy event listener (transaction control excluded). The permanent tests assert upper bounds on post-sync fresh/unchanged/successor/prefilter-skip/prefilter-fallback runs, manual fresh/unchanged runs, hasher scaling and mixed input types, prepared persistence, receipt validation and shadow validation, plus repeated-template limits (`max_read_template_repeats()` for read paths; write inserts intentionally repeat because batched evidence inserts are deferred). They detect N+1 and duplicate-load regressions without asserting exact totals; no microbenchmark or timing assertions are used.
- **T1 (P3a) skip fingerprint when no chain head.** `_assess_ubuntu_vulnerability` computes/prepares the input fingerprint and runs the reuse gate only when a chain head exists. With no chain head, persistence computes the fingerprint itself inside its existing savepoint path. The reuse gate remains flag-independent and unchanged in contract.
- **T2 (P1) shared state loading.** `assessment/state_receipts.py` shares manifest parsing (`ParsedReceiptManifest` / `parse_receipt_manifest`, lazy single canonical digest), owner-entry coercion (`coerce_recorded_owner`) and a single-pass state cache (`ReceiptStateCache` for snapshot asset lookups) across receipt validation, stored-result integrity and shadow validation. Owner version rows are fetched with one disjunctive query per validation instead of one query per owner type. Public contracts gain optional keyword-only `state` / `parsed_manifest` parameters (`build_manifest`, `validate_receipt`) and `validate_receipt_with_state` falls back to the original two-argument `validate_receipt(connection, receipt)` for custom receipt services that do not accept the cache keywords. Shadow outcomes, reason classifications, fail-closed behavior, diagnostics semantics and validation ordering affecting multi-defect classification are unchanged.
- **T3 (P2) batched input hashing.** `InputContentHasher.hash_inputs(connection, drafts, assessment)` prefetches the persisted projections for all draft inputs with a fixed number of queries (chunked `IN` lists of at most 500 ids), then projects, validates and digests each draft in the original input order. `AssessmentFingerprintService.compute_for_draft` uses the batch path only when `type(content_hasher) is InputContentHasher`; any custom hasher falls back to per-item `hash_input`. Fingerprint bytes, canonical JSON ordering, per-input error order and in-transaction validation semantics are unchanged.
- **T4 (P3b) prepared fingerprint reuse with fail-closed validation.** `PreparedInputFingerprint` (frozen, exported from `security_agent.assessment`) carries the aggregate fingerprint, hashed inputs, scheme, vulnerability/snapshot scope, and private connection/transaction-change bindings. `AssessmentFingerprintService.prepare_for_draft` requires an active physical caller-owned SQLite transaction (otherwise `AssessmentTransactionError`) and captures the root transaction identity and DBAPI `total_changes` marker. `AssessmentPersistenceService.persist(..., *, prepared_fingerprint=None)` and `AssessmentNotificationIntegration.persist` accept the optional prepared object. Existing callers omit it and keep computing inside persistence; application wiring prepares only when a chain head exists, reuses the prepared fingerprint for the reuse gate, and passes it to persistence after the gate rejects reuse. `validate_prepared` is query-free and fails closed before the savepoint, scope checks or any writes: a wrong type raises `AssessmentInputValidationError`; scheme/scope/input-list alignment, recomputed aggregate fingerprint, connection identity, transaction identity/activity or unchanged-state (`total_changes`) failures raise `AssessmentIntegrityError`. An invalid prepared object is never silently recomputed; failure writes no Assessment/input/evidence/receipt/Outbox rows. Persistence never commits, rolls back or takes ownership of the caller's outer transaction and preserves its nested savepoint behavior. P4 (predecessor row reuse) and P5 (batch evidence inserts) remain deferred.
- Semantics transition: the Stage 4 code changes the semantics identity digest, so the first run after deployment refreshes stale receipts with successor Assessments exactly like earlier stage transitions.

## Idempotency and dedup

- Source record: source + stable ID; hash detects change.
- Vulnerability: CVE or other stable ID, keeping source advisory IDs.
- Claims and Assessments versioned so reruns create no false changes.
- Event key: new writes use `assessment-notification:v2:<vulnerability_id>:<inventory_snapshot_id>:<content_digest>` (content digest over the notification-equivalence fields; see the Stage 3 section); legacy `assessment-notification:v1:<vulnerability_id>:<inventory_snapshot_id>:<status>:<input_fingerprint>` rows remain readable and deliverable and are never rewritten; global event significance rules remain open.
- Reruns resume safely; checkpoint advances only after a batch is fully read and persisted.

## SQLite, scheduling, Outbox

SQLite fits a single-user MVP with limited concurrency. Timer/CLI prevent overlapping identical jobs; the Telegram delivery timer and documented manual `notify run` invocations share a host `flock` lock. Writes serialized; no network inside long transactions. Journal mode, lock timeout and process lock are verified on the target run model. Changing storage requires proven high concurrent writes.

Implemented: `AssessmentNotificationIntegration` saves the Assessment and, when the event generator returns an event, its Outbox row in one caller-owned physical SQLite transaction. There is still no separate Event table. The Outbox storage layer enforces the caller-owned transaction. Delivery is implemented as a bounded loop (`notify run`): transient errors retry with exponential backoff plus jitter; permanent errors stay visible. At-least-once: a repeat is possible if Telegram accepted a request before local ack; exactly-once is not promised.

### Outbox storage (implemented)

Migration `0014_outbox` adds one table, `outbox_message`:

- Identity: `event_key` + `channel`, unique together. A repeated append verifies the existing row's event type and canonical identity content: equal content returns the stored row unchanged (so reruns create no duplicate local messages), different content raises `OutboxContentConflictError` for the caller to roll back — an existing event with different content is never silently returned.
- Fields: `event_type`, `priority`, `payload_json` (JSON), `attempts`, `next_attempt_at`, `claimed_at`, `last_error_code`, `delivered_at`, `external_id`, `created_at`.
- Delivery states: `pending`, `sending`, `delivered`, `failed_permanent`, `uncertain`.
- Constraints: non-empty `event_key`/`channel`, `attempts >= 0`, canonical UTC timestamps; index `(status, next_attempt_at, id)` supports due-message lookup.

`OutboxStore` provides `append` (idempotent per `(event_key, channel)` with conflict verification, returns the stored row), `get_by_id`, `claim_due(now, limit)`, `mark_delivered`, `schedule_retry`, `mark_permanent`, `mark_uncertain`, manual `requeue`, read helpers `list_messages`/`list_due` and stale-claim recovery `recover_expired_sending`.

Transaction contract: every write requires a caller-owned physical SQLite transaction (`BEGIN IMMEDIATE`); the store never opens, commits or rolls back a transaction. `claim_due` moves eligible `pending` rows (`next_attempt_at <= now`) to `sending` and increments `attempts` in the same transaction. Other transitions start only from `sending`, except explicit manual `requeue` from `uncertain` or `failed_permanent`.

Not implemented at the storage layer: significance rules for global events and priority-based selection. Persistence of generated Assessment events is performed by the application-level integration below, not by a separate Event store.

### Event generation and formatting (implemented)

`events` builds one immutable `NotificationEvent` per Assessment without reading the database or rerunning evaluation:

- Only `affected` and `needs_review` produce an event; `not_affected` and `unknown` produce `None`.
- Event type: `INFRASTRUCTURE_AFFECTED`. Global `NEW_VULNERABILITY` and `VULNERABILITY_UPDATED` events are deferred.
- Event key: new writes use the v2 identity `assessment-notification:v2:<vulnerability_id>:<inventory_snapshot_id>:<content_digest>`, where the digest covers every notification-equivalence field (status, reason code, summary, fingerprint, optional context); the legacy v1 key `assessment-notification:v1:<vulnerability_id>:<inventory_snapshot_id>:<status>:<input_fingerprint>` remains readable. The fingerprint is the existing persisted Assessment input fingerprint; it is validated, not recomputed.
- Required payload from `AssessmentData`: vulnerability ID, Inventory Snapshot ID, status, reason code, summary and evaluation time. CVE ID, source and Inventory Snapshot time are optional because the Assessment contract does not carry them.

`notifications.formatting.format_notification` renders plain text with no HTML or Markdown escaping, labels every field and renders missing optional values as `unknown`. Messages of exactly 4096 characters are accepted; longer messages raise `NotificationMessageTooLongError` and are never truncated.

### Assessment-to-Outbox integration (implemented)

`AssessmentNotificationIntegration.persist` accepts a caller-owned physical SQLite `Connection`, an `AssessmentDraft`, an explicit channel and optional CVE ID, source and Inventory Snapshot time. It persists the Assessment with `AssessmentPersistenceService`, uses the returned input fingerprint to call `generate_notification_event` (v2 identity for new writes), serializes a generated event with payload schema v1 and appends it with `OutboxStore.append` on the same Connection. For a successor whose notification identity equals its predecessor's (equivalent refresh), the append is suppressed: no Outbox row is created, a delivered notification is not recreated when its row is absent, and missing history is not repaired. Changed content always appends its own event; previous pending events are never cancelled or mutated.

The service does not open, commit or roll back transactions; failures are propagated for the caller to roll back the outer transaction. `affected` and `needs_review` create an Outbox record; `not_affected` and `unknown` persist only the Assessment. Optional values are passed through unchanged and missing values remain missing. The integration does not query the database to infer optional values, change the event key, or act as a runtime Orchestrator; it is called by the application layer (the `assess` CLI runner and the post-sync phase described above), never by the Sync Engine itself.

### Automated inventory discovery (implemented)

`inventory/discovery/service.py` (`DiscoveryService`) is the only automated Inventory writer. It is reachable exclusively through the explicit `inventory discover` CLI command — never at startup, during sync, or from Assessment/post-sync workflows. Execution is phased: all required probes run first (`SubprocessCommandRunner` fixed allowlisted argv; no database access and no open transaction), every `CommandResult` is then verified (`SUCCESS` and untruncated stdout) and parsed, the latest sealed snapshot is inspected via `get_current_inventory`, and only then are writes made through the existing `set_os`/`set_nginx` short transactions — no outer transaction and no batch API.

The `INSTALLED_PACKAGES` probe is scoped to the exact `nginx` package (`dpkg-query -W -f=${Package}\t${Status}\t${Version}\n nginx`, Stage 6.6.3): it returns the `nginx` database entry in any dpkg state instead of the full package listing (the verified VPS listing was 76 KB, above the 64 KiB capture cap). A package never present in the dpkg database makes dpkg-query exit non-zero with no record; that result is a probe failure, so nginx is recorded `unknown`, never `absent` — absence requires an explicit `deinstall`/`purge`/`remove` record, and `unknown ok not-installed` remains UNKNOWN.

Outcome statuses: `APPLIED` (all required facts obtained and written), `NO_CHANGE` (no effective values changed; effective-value comparison excludes provenance, so equal manual values keep their original `source_type` and create no revision), `PARTIAL` (initial Inventory incomplete or absent and at least one component's facts were unavailable; the component is recorded `unknown`), `FAILED` (existing complete Inventory plus a probe failure blocks all writes with both components `blocked`, or a persistence operation failed). UNKNOWN evidence is never mapped to Inventory `absent`. Components whose `source_type` is not `discovery` are protected manual/external data unless `--allow-manual-overwrite` is given. Discovery writes record `source_type="discovery"` with `source_reference="discovery:v1:os_release"` or `"discovery:v1:installed_packages"`, and nginx `installation_source="dpkg"`.

Limitation: Store writes are per-component, so a two-component update creates two consecutive sealed revisions; if the second write fails, the first committed write remains and the outcome reports `FAILED` with the actual latest revision. Multi-component persistence is never atomic. A pre-existing unsealed draft fails the run with `inventory_draft_exists` and leaves no partial data.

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

Approved deployment path: one VPS, Docker Engine + Docker Compose running one-shot application containers (`python:3.13-slim`, UID/GID `10001:10001`, read-only root filesystem, `/tmp` tmpfs 64 MB, resource limits, no published ports, privileged mode, host namespaces or Docker socket). Systemd timers own scheduled one-shot execution: the Telegram delivery timer units (`systemd/security-agent-notify.service`, `systemd/security-agent-notify.timer`) are implemented in-repo with a 5-minute schedule, a dedicated no-login `security-agent` user in the `docker` group and a host `flock` overlap lock shared with manual runs, but are not installed on any VPS; sync/assessment/backup timers remain open. There is no resident daemon. SQLite uses `DELETE` journal mode only; never enable WAL. Migrations are explicit operator commands, never automatic at container start. Containerized `inventory discover` observes the container, not the Ubuntu host VPS.

Runtime layout: SQLite at `/var/lib/security-agent/security-agent.sqlite3` bind-mounted from host runtime data; secrets mounted read-only at `/run/secrets/security-agent.env`. Production is configured to run from `/opt/security-agent` with the image tag `security-agent:<version>` pinned in `compose.production.yaml`, where `<version>` is `security_agent.__version__` (currently `1.1.2`; never `latest`); the 1.1.2 release has not yet been deployed. The `backup` package and the `backup run` / `backup verify` CLI implement the documented consistent backup (read-only source, `.partial` + verified atomic publish) and verification checks; restore remains the manual runbook procedure. Host ownership provisioning, backup schedule/offsite/RPO/RTO, sync/assessment/backup systemd timers (the Telegram delivery timer is decided in-repo and not installed) and host inventory discovery remain open. Canonical runbook including image build/save/load, consistent SQLite backup via `sqlite3.Connection.backup`, verification, restore/promotion preserving the original and rollback rules: [DEPLOYMENT.md](DEPLOYMENT.md). Alembic downgrade is not a production rollback. Never connect to or change a real VPS without permission.
