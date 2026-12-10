# Roadmap

Preparation precedes seven implementation stages. Stages run sequentially; move on only after checking completion criteria. MVP includes global monitoring and potential-applicability assessment against a manually specified inventory of the owner's VPS. Automated VPS collection is deferred to Stage 6.

## Preparation — research and MVP decisions (outside the seven stages)

**Goal:** close required architecture and source decisions before implementation.

**Tasks:**
- Fill the Source Registry for NVD, CISA KEV, NGINX Security and candidate official Linux distribution advisories.
- Research formats, IDs, updates, historical data, rate limits, attribution and affected-version data quality.
- Define MVP inventory components: OS and Nginx required; additional components only after separate approval.
- Select the Linux distribution for package advisory assessment; until then the target OS remains open.
- Define manual inventory fields, provenance, evidence, assessment statuses and upstream/vendor conflict rules.
- Fix minimum HTTP/security limits and Outbox/SQLite/backup scenarios.

**Result:** MVP specification, populated source registry with decisions, and a list of explicitly open questions.

**Completion criteria:** for every MVP source, the official interface and stable ID are confirmed or the source is deferred; the Linux distribution choice is recorded as a decision of this phase; unknown characteristics are not presented as facts.

**Dependencies:** none.

## Stage 1 — Core, SQLite and manual inventory CLI

**Goal:** create a minimal local foundation and let the operator describe required VPS components.

**Tasks:**
- Create the Python modular-monolith skeleton, configuration and safe logging.
- Define/create schema for Source, source records/revisions, Advisory, Vulnerability, claims and provenance.
- Add Asset, InventorySnapshot and Component for OS/distribution and Nginx.
- Implement CLI commands to add, view and update inventory manually.
- Prepare SQLite migrations and local settings without secrets in Git.

**Result:** reproducible local database with manual inventory and traceable source records.

**Completion criteria:** repeated input creates no duplicates; package and upstream versions are stored separately; the snapshot shows time and completeness; migrations work on a temporary test database.

**Dependencies:** preparation.

## Stage 2 — Collectors and normalization

**Goal:** collect selected official sources while preserving provenance and changes.

**Tasks:**
- Implement collectors only for sources approved in Phase 0 (NVD, CISA KEV and NGINX Security use the shared Sync Engine with source-specific lifecycle).
- Validate responses and respect timeouts, redirects, size, rate limits and pagination.
- Store source record/revision, source dates and fetch time; update checkpoint only after a fully successful segment.
- Normalize Advisory/Vulnerability links and affected-product statements.

**Result:** idempotent local source updates without losing origin context.

**Completion criteria:** repeated collection creates no duplicates; a failure/incomplete response does not advance the checkpoint; source record changes are detected; normal checks use fixtures/mock HTTP, not real APIs.

**Dependencies:** preparation and Stage 1.

## Stage 3 — Vulnerability Intelligence

**Status:** completed.

**Goal:** collect and store vulnerability data and source affected-product statements with verifiable correlation and provenance.

**Completed components:**
- NVD, CISA KEV and NGINX Security Advisories sources;
- vulnerability correlation and linking source records to confirmed identifiers;
- Affected Products extraction for supported source formats and shared persistence tied to the source revision;
- source-specific extraction integration in Sync Engine.

**Stage boundary:** stored claims are source statements; they are not an assessment of applicability to the installed inventory.

**Dependencies:** Stages 1–2.

## Stage 4 — Vulnerability Assessment & Evidence

**Goal:** explainably assess vulnerabilities against the manual inventory.

**Tasks:**
- Implement product/version matching accounting for source, platform and version format.
- Store Evidence and the basis for `affected`, `not_affected`, `unknown` and `needs_review`.
- Account for official distribution advisories and security backports for Nginx/OS packages.
- Generate events for new/changed vulnerabilities and potentially affected components.
- Define change significance for deduplication and notifications.

**Result:** Assessment linked to source statements and an inventory snapshot, with an explained result.

**Completion criteria:** an unknown version, incomplete inventory or unresolved conflict does not produce a false `not_affected`; test fixtures cover range boundaries, package versions and backport uncertainty.

**Dependencies:** Stages 1–3.

## Stage 5 — Telegram and Outbox

**Goal:** deliver significant events while preserving the queue across transient failures.

**Tasks:**
- Implement notification formatting with safe escaping.
- Implement the Telegram notifier and transactional Outbox in SQLite.
- Add bounded retries, backoff, jitter, permanent-error tracking and idempotency keys.
- Add a safe mock/dry-run mode.

**Result:** observable at-least-once delivery without losing the local event record.

**Completion criteria:** tests show recovery after a transient error and a possible repeat after an uncertain result; a rerun creates no duplicate local messages; tests send no real Telegram messages.

**Dependencies:** Stage 4.

## Stage 6 — Automated VPS inventory

**Goal:** automate updates for OS, distribution, Nginx and separately approved components.

**Tasks:**
- Separately approve the collection mechanism, target VPS, permissions and operation boundaries.
- Read required package/OS facts read-only with least privilege.
- Store time, completeness and source of each automated inventory snapshot.
- Rerun Assessment when inventory changes.

**Result:** automated inventory comparable to manual inventory and carrying provenance.

**Completion criteria:** an incomplete/stale snapshot is visible; collection changes no configuration or packages; uncertain versions/backports remain `unknown`/`needs_review`.

**Dependencies:** Stage 4; the access mechanism requires a separate decision and permission before implementation.

## Stage 7 — Operations and recovery

**Goal:** provide predictable scheduling, diagnostics and local database recovery.

**Tasks:**
- Configure CLI + Systemd Timer and prevent overlapping identical jobs.
- Add a status/health summary for collectors, inventory, assessments and Outbox.
- Document consistent SQLite backup, storage permissions and restore.
- Define and verify backup retention and RPO/RTO targets.
- Prepare operational instructions.

**Result:** clear run, diagnostic and recovery procedures.

**Completion criteria:** parallel runs do not corrupt state; a backup is restored on a separate copy and verified; errors and stale data are detectable.

**Dependencies:** Stages 1–6.

## Out of MVP

- Automatic installation of updates or fixes.
- CVE exploitation, proof-of-concept checks or mass scanning.
- Automatic VPS configuration changes.
- Full Nginx configuration audit, including directives, modules and actual exposure. This is a possible future direction with separate scope and security analysis.
- Microservices, message brokers, Kubernetes, mandatory Docker or a complex web panel.

Any scope expansion requires a separate decision.
