# Architecture

Canonical source for module boundaries, the logical data model, applicability rules and deployment constraints. Sync mechanics are defined in [SYNC_ENGINE.md](SYNC_ENGINE.md); source-specific contracts in [SOURCES.md](SOURCES.md); trust boundaries in [SECURITY_MODEL.md](SECURITY_MODEL.md).

## Style and stack

Modular monolith: one deployable application with internal modules and explicit boundaries.

| Area | Choice |
|---|---|
| Language | Python >= 3.11 |
| HTTP client | `httpx` |
| ORM and migrations | SQLAlchemy 2 and Alembic |
| Storage | SQLite |
| Boundary validation | Pydantic (planned; not a current dependency) |
| Run model | CLI + Systemd Timer; Docker optional |
| Notifications | Telegram Bot API |
| Tests | pytest |

Check compatibility and repository commands before implementation. Do not install dependencies without approval.

## Modules and data flow

- `collectors` fetch raw source data under source-specific format and limits. They are stateless.
- `normalization` validates data shape and produces normalized statements with provenance.
- `inventory` stores the manual inventory, edited through the CLI in MVP; automated probes are later.
- Vulnerability Intelligence normalizes `Vulnerability`, links source records to identifiers and stores source Affected Product claims. Applicability assessment is a separate stage.
- `events` defines significant changes and stable deduplication keys (planned).
- `outbox` stores delivery tasks in the same SQLite database and provides at-least-once attempts (planned).
- `notifications` formats and sends Telegram messages (planned).
- `cli` exposes collection, inventory, diagnostics and Outbox commands.

### Notification categories and domain events

Two logical notification categories use the same modules and infrastructure:

- **Global Intelligence** — new significant global vulnerabilities.
- **Infrastructure Alerts** — vulnerabilities potentially affecting a VPS component according to Assessment.

Infrastructure Alerts have higher delivery and display priority. When competing for Outbox processing, Infrastructure Alerts are selected first; priority does not change event storage order or durability. No separate services or infrastructure are introduced for the categories.

A notification category is not a domain event type. `NEW_VULNERABILITY` and `VULNERABILITY_UPDATED` describe changes in global data and may produce a Global Intelligence notification when the change is significant. `INFRASTRUCTURE_AFFECTED` describes an assessment result and may produce an Infrastructure Alert. Deduplication uses the event or a stable key; category and priority are decided by notification policy.

```text
Official sources -> Collectors -> Source records / revisions
                                      |
                                      v
                     Vulnerability Intelligence
                 Vulnerabilities + Affected Product claims
                                      |
Manual inventory via CLI -> SQLite -> [Stage 4: Assessment + Evidence]
                                      |
                                      v
                              Events -> Outbox -> Telegram
```

## Logical data model

Implementation status: Vulnerability Intelligence (Stage 3) is implemented for NVD, CISA KEV and NGINX Security Advisories, including correlation, Affected Products extraction and persistence. Assessment and Evidence (Stage 4) are not complete; stored claims are not applicability verdicts.

The model is minimal by implementation: logical concepts may be represented by tables or relationships without a separate table per item, provided auditability and integrity are preserved.

- `Source` — owner, official address, format and source limits.
- `SourceRecord` — stable identity of a source record, unique by source + external ID.
- `SourceRecordRevision` — append-only JSON history of one record: revision number, SHA-256, canonicalization scheme, source timestamps, URL, fetch time, `SourceRun` and original payload. An identical repeat creates no revision; changed content or significant source metadata creates the next one. Returning to previous content is also a new revision.
- `Advisory` — publication or bulletin. One advisory may reference several vulnerabilities; one vulnerability may be described by several advisories.
- `Vulnerability` — normalized vulnerability. CVE is the preferred stable identifier when present, but a missing CVE does not prevent storing an advisory.
- `AffectedProductClaim` — source statement about a product, platform/distribution and affected or fixed versions. Each claim references the source and revision it came from.
- `Asset` — an authorized VPS.
- `InventorySnapshot` — manual inventory snapshot with time, input method and completeness assessment; OS and Nginx are mandatory MVP components.
- `Component` — OS, system package or application in a snapshot. For a system package, store package identifier/name, distribution and version, installed package version and upstream version when available. Nginx values are not reduced to one version number.
- `Assessment` — evaluation of a `Vulnerability` and `Component` pair, its status and computation time.
- `Evidence` — references to claims and inventory, the rule/comparison used and an explanation. Conflicting evidence is retained, not hidden.
- `CollectionRun` — result of a source cycle, including completeness, checkpoint, time and classified error.
- `Event` / `OutboxMessage` — domain event and its per-channel delivery state.

Source statement history must show which source revision an Assessment is based on and why it changed. Full payload retention depends on source terms and audit needs; an unknown limit is not replaced by an assumption.

For JSON records, `json-canonical-v1` means UTF-8, recursive object key sorting, compact separators, `ensure_ascii=False`, preserved array order, and rejection of duplicate keys, NaN and Infinity. SHA-256 is computed over one record's canonical JSON, not the full HTTP response. One JSON record is limited to 2 MiB. `source_published_at` and `source_updated_at` are normalized from timezone-aware ISO 8601 to UTC; unparseable or timezone-less values are stored as `NULL`, and the original values remain in the payload. These timestamps and `source_url` participate in revision comparison; `observed_at` and `source_run_id` record provenance but do not create a revision by themselves. HTML sources need separate storage and canonicalization rules.

`SourceRecord.source_id` and `external_record_id` are immutable after creation. A trigger protects only these fields; other columns are not covered.

Identity, a new revision and the Sync Engine checkpoint are saved in one short page transaction. Composite foreign keys ensure that the `SourceRecord` and `SourceRun` linked to a revision belong to the same `Source`. SQLite triggers protect revisions from update and deletion; retention policy is not enabled.

## Applicability and versions

Assessment statuses:

- `affected` — reliable statements and inventory support the version/package falling inside the affected range.
- `not_affected` — sufficient positive data shows the specific version/package is not affected; absence of a match or insufficient data is not enough.
- `unknown` — version, platform, range or source quality prevents a reliable conclusion.
- `needs_review` — sources conflict, an ambiguous package/backport is found, or manual review is required.

Assessment stores its basis and Evidence, not only the final status. Version comparison follows the specific product/source format; a single lexical comparison or one parser must not be applied to all versions.

For Nginx and other system packages, consider upstream advisories and the applicable distribution security advisories. A distribution may backport a fix without changing the upstream version. Without reliable data linking the package identifier and installed package version to the vulnerable/fixed state, the result is `unknown` or `needs_review`, not a conclusion from the upstream number alone. The target Linux distribution is unspecified; it is a Phase 0 decision.

## Idempotency, deduplication and updates

- A source record is deduplicated by source + stable ID; hash/version detects content changes.
- A vulnerability is linked by CVE or another stable identifier while preserving source advisory IDs.
- Claims and Assessments are versioned so repeated collection does not create false changes.
- An event key is built from event type and stable identifiers of affected objects/revisions; rules for significant change are fixed before notifications are enabled.
- A rerun safely continues unfinished work; a checkpoint advances only after the corresponding batch is fully read and persisted.

## SQLite, scheduling and Outbox

SQLite fits a small single-user MVP with limited concurrency. Systemd Timer/CLI must prevent overlapping identical jobs; database writes are serialized and network requests do not run inside long transactions. Journal mode, lock timeout and the process-lock mechanism are implementation details verified against the target run model. If high concurrent writes are proven, revisiting storage is a separate decision.

An event and its Outbox record are saved in one transaction. The sender selects pending messages and records attempts and the next attempt time. Transient errors retry with bounded exponential backoff and jitter; permanent errors remain visible for manual diagnosis.

The Outbox guarantee is at-least-once: a message is not lost on local failure while the database survives, but a retry can occur if the remote side accepted a request before local acknowledgment. Deduplication prevents duplicate local tasks; it does not promise exactly-once delivery on the Telegram side.

## Backup and restore

Document a consistent SQLite backup, storage location and permissions, schedule, and restore procedure. Copying an active file must use a safe SQLite snapshot mechanism or a permitted stopped state. Verify restore on a separate copy, including integrity and access to primary data. Retention and RPO/RTO targets remain open operational decisions.

## Deployment

MVP prefers one VPS, a Python environment and a Systemd Timer. Docker is not required. Exact OS, process user, directories and deployment steps are defined separately. Do not connect to or change a real VPS without explicit permission.
