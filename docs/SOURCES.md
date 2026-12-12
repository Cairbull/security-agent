# Sources

Canonical for Source Registry, collectors, record storage and provenance. NVD session/window mechanics: [SYNC_ENGINE.md](SYNC_ENGINE.md).

## Source Registry

Stores source metadata and sync state; no network, parsing, vulnerability creation or Inventory changes.

- Migration `0002_source_registry` registers `nvd`, `cisa_kev`, `nginx_security` with `enabled=false` and `SourceSyncState` = `never_run`. Re-registering by code never resets settings/state.
- `reference_url` — official reference page, not an API endpoint.
- `source_type` — semantic role: `vulnerability_database`, `exploitation_catalog`, `vendor_advisory`. Transport belongs to collectors.
- Only a controlled `error_code` is stored, never free-form error text.
- CLI `sources list|show|enable|disable|status|history` — never starts sync or touches Inventory. States: `never_run`, `running`, `succeeded`, `failed`.

## Record storage

- `SourceRecord` identity: `(source_id, external_record_id)`; both immutable (SQLite trigger covers only these two).
- `SourceRecordRevision` is append-only (UPDATE/DELETE triggers): `revision_number` (unique per record), SHA-256, canonicalization scheme, source timestamps, `source_url`, `observed_at`, `source_run_id`, payload.
- New revision when content, normalized dates or `source_url` differ from the latest revision; returning to older content is also new. `observed_at`/`source_run_id` alone never create one.
- `json-canonical-v1`: UTF-8, recursive key sort, compact separators, `ensure_ascii=False`, array order kept; reject duplicate keys, NaN, Infinity. Hash one record's JSON, not the HTTP response. Max 2 MiB per record.
- `source_published_at`/`source_updated_at`: timezone-aware ISO 8601 → UTC; unparseable or tz-less → `NULL`, original stays in payload.
- Composite FKs require `SourceRecord` and `SourceRun` to share one `Source`.
- Store API takes an open SQLAlchemy `Connection` in a transaction so Sync Engine persists revision + checkpoint atomically per page.
- HTML canonicalization undefined; retention/deletion not implemented.

## NVD CVE API 2.0 (NIST) — `NvdCollector`

`https://services.nvd.nist.gov/rest/json/cves/2.0`, pages up to 2000 CVEs. ID: CVE.

- `initial_history` uses `pubStartDate`/`pubEndDate`; other phases `lastModStartDate`/`lastModEndDate`.
- Cursor: JSON v1 with `startIndex`, opaque to Engine. `totalResults` re-read per response, no stored baseline.
- Engine windows `[start, end)` stay unchanged; request start rounds down, end up to the millisecond so the range never narrows. NVD includes both bounds (experiment), so adjacent windows may share a boundary point — safe: same CVE ID + hash creates no revision.
- Empty `vulnerabilities` with `startIndex < totalResults` → parsing error; with `startIndex >= totalResults` → last page.
- HTTP 500/502/503/504 → `CollectorNetworkError` (Engine retry); 404 and others → `CollectorResponseError`.
- Offset pagination may skip/repeat when results change (see SYNC_ENGINE.md).
- Optional `NVD_API_KEY`, sent as `apiKey` header; never in Git.
- Role: raw CVE data and enrichment, not sole proof of applicability.

## CISA KEV — `CisaKevCollector`

Official [JSON catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json); schema in [CISAGov/kev-data](https://github.com/CISAGov/kev-data#readme). ID: `cveID`.

- Validates catalog metadata, `count` == record count, required fields.
- `payload_json` = one record's full JSON; `source_url` = [catalog page](https://www.cisa.gov/known-exploited-vulnerabilities-catalog). `dateAdded`/`dueDate` (dates without time/tz) stay in payload only.
- `full_snapshot`: one request, one terminal page. Interval from `last_success_at`: `SECURITY_AGENT_CISA_KEV_SYNC_INTERVAL_SECONDS` (default 86400); errors don't advance `last_success_at`.
- Records missing from a later snapshot are neither deleted nor flagged, so a stored record doesn't prove current presence. No catalog history.
- Role: known-exploitation signal, not proof an installed version is affected.

## NGINX Security Advisories (F5) — `NginxSecurityCollector`

XML `xml/en/security_advisories.xml` from the [official site repo](https://github.com/nginx/nginx.org/blob/main/xml/en/security_advisories.xml) — source of the [advisories page](https://nginx.org/en/security_advisories.html). No HTML scraping or RSS.

- Envelope and full item list validated before the terminal page; invalid, empty, truncated or incomplete catalog → error, no partial snapshot.
- Each item → one `RawSourceRecord`: attributes in `payload.attributes`, patch attributes in `payload.patches`; `vulnerable`/`good` stored uninterpreted.
- ID: normalized CVE; else `core` ID; else SHA-256 of advisory/href URL. Name never used.
- No source dates. Advisory/patch links in payload; `source_url` = catalog index.
- `full_snapshot`; interval `SECURITY_AGENT_NGINX_SECURITY_SYNC_INTERVAL_SECONDS` (default 86400). Changed content → new revision; disappearance neither deletes nor revokes.
- Role: upstream statements; don't determine distro package state (backports need a separate source).

## Vulnerability Intelligence

All three sources are correlated to `Vulnerability` with revision provenance; for confirmed records Sync Engine runs the source extractor and shared Affected Product persistence. Claims hold only source data: NGINX assertions aren't parsed as ranges, missing versions aren't inferred. Not an assessment.

## Candidates (unresearched)

Format, stable ID, updates, rate limits, history unconfirmed — Phase 0.

| Source | Role | Decision |
|---|---|---|
| Selected Linux distro advisories | Package versions, backports; package advisory ID | MVP candidate; distro and source open |
| Joomla Security Centre | Vendor affected versions | Depends on inventory scope + research |
| PHP security announcements | PHP data; package version may differ | Same |
| MySQL (Oracle) advisories | Vendor data | Same |
| MariaDB advisories | Vendor data | Same |

Research checklist per source: official name/owner/URL; format and auth; stable ID and CVE links; publication/update fields, pagination, incremental retrieval, correction detection; rate limits, terms, 429/outage handling; history/revisions; accuracy limits (ranges, backports); licensing, retention, attribution; include/defer/exclude with reason.

## Provenance and reliability

- Original source has priority for its own product; NVD and KEV are context, not verdicts. A CVE ID doesn't prove an installed component is affected.
- CVSS, severity, affected/fixed versions, remediation stored with source and revision.
- Upstream vs distro conflict: keep both, flag the conflict.
- Missing values stay unknown; fetch time separate from source time.
- Keep full payload only after checking source terms and need.

Collection intervals other than KEV/NGINX defaults above are provisional.
