# Sources

Canonical source for Source Registry, collectors, source record storage and provenance.

## Source Registry Core

Registry Core stores source metadata and future synchronization state. It performs no network requests, parses no data, creates no vulnerabilities and does not modify Inventory.

Migration `0002_source_registry` registers `nvd`, `cisa_kev` and `nginx_security`. All are initially disabled (`enabled=false`); each gets a `SourceSyncState` with status `never_run`. Re-registering by stable code must not reset settings or state. `reference_url` is the official reference page, not an API endpoint. NGINX Security is confirmed as the official XML catalog on the NGINX site; its source-specific lifecycle uses the shared `full_snapshot`.

`source_type` is the semantic role: `vulnerability_database`, `exploitation_catalog` or `vendor_advisory`. Transport format and fetch parameters belong to collectors. The registry stores only a controlled `error_code`, never arbitrary error text.

## NVD CVE API 2.0 collector

`NvdCollector` requests `https://services.nvd.nist.gov/rest/json/cves/2.0` in pages of up to 2000 CVEs. `initial_history` uses `pubStartDate`/`pubEndDate`; `initial_catchup`, `incremental` and `reconciliation` use `lastModStartDate`/`lastModEndDate`. The cursor is JSON version 1 with `startIndex`; the Engine stores it as an opaque string. `totalResults` is rechecked on every response and is not stored as a baseline.

Engine windows remain half-open `[start, end)`. For the API, the collector rounds the start down and the end up to the nearest millisecond; exact millisecond values are not shifted. This outward rounding prevents serialization from narrowing the range and does not change stored Engine bounds. NVD includes both boundaries, so adjacent windows may request a shared boundary point. This overlap is acceptable: the same CVE ID and payload hash create no new revision; changed payload creates one.

If the API returns an empty `vulnerabilities` list while `startIndex < totalResults`, the collector treats the response as contradictory and raises a parsing error. An empty page is terminal when `startIndex >= totalResults`. HTTP 500, 502, 503 and 504 are network errors for Sync Engine retry; HTTP 404 and unspecified statuses remain response errors.

Offset pagination has no proven stability when the result set changes. Rechecking `totalResults` per page prevents stale totals but does not guarantee no gaps or repeats when offsets shift. The optional API key is configured through `NVD_API_KEY` and sent by the HTTP client in the `apiKey` header. A real key is never stored in Git.

## CISA KEV full snapshot collector

`CisaKevCollector` loads the official [CISA KEV JSON catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json). It validates catalog metadata, that `count` equals the number of objects, and required fields on each record; the identifier is the CVE from `cveID`. `payload_json` stores the full JSON of the individual KEV record, and `source_url` points to the [catalog page](https://www.cisa.gov/known-exploited-vulnerabilities-catalog). `dateAdded` and `dueDate` remain in the original payload because they are calendar dates without time or timezone.

The first run uses `full_snapshot`; the collector fetches the whole JSON in one request and the Engine stores it as one terminal page. Records absent from a later snapshot are neither deleted nor marked deleted. A stored historical record therefore does not prove presence in every later or current snapshot. Re-importing identical content creates no revision. Successful snapshot syncs are scheduled from `last_success_at`; the interval is `SECURITY_AGENT_CISA_KEV_SYNC_INTERVAL_SECONDS` in seconds, default 86400. An error does not advance the last success time. CISA publishes the catalog and schema in its [KEV data repository](https://github.com/CISAGov/kev-data#readme).

## NGINX Security Advisories full snapshot collector

`NginxSecurityCollector` fetches the structured XML `xml/en/security_advisories.xml` from the official [NGINX website repository](https://github.com/nginx/nginx.org/blob/main/xml/en/security_advisories.xml). This is the source XML for the [advisories page](https://nginx.org/en/security_advisories.html); HTML scraping and RSS are not the primary format. The collector validates the XML envelope and the full item list before handing the terminal page to Sync Engine. An invalid, empty, truncated or structurally incomplete catalog is an error, so no partial snapshot is stored.

Each XML item becomes a separate `RawSourceRecord`: attributes remain in `payload.attributes`, nested patch attributes in `payload.patches`. `vulnerable` and `good` lines are stored without interpretation. The primary ID is the normalized CVE ID; records without a CVE use the original `core` ID or the SHA-256 of the advisory/href URL. The name is not used for fallback. The catalog contains no source dates. Advisory and patch links stay in payload attributes; `source_url` points to the catalog index.

The first run creates an Initial full snapshot; later runs are scheduled from `last_success_at` with `SECURITY_AGENT_NGINX_SECURITY_SYNC_INTERVAL_SECONDS` (default 86400 seconds). Changed content creates a new `SourceRecordRevision`. Absence from a later snapshot neither deletes the record nor revokes the advisory. Upstream ranges do not determine distribution package applicability: security backports require a separate source and assessment.

## Source record storage

`SourceRecord` defines identity by `(source_id, external_record_id)`. `SourceRecordRevision` stores successive JSON revisions of one source record, run provenance, source timestamps, link, fetch time, canonicalization scheme and SHA-256. Uniqueness of `(source_record_id, revision_number)` preserves order; an identical record is compared with the latest revision. Returning to older content creates a new revision.

`json-canonical-v1` uses UTF-8, recursive key sorting, compact separators, `ensure_ascii=False`, preserves array order and rejects duplicate keys, NaN and Infinity. It hashes one record's JSON, not the full HTTP response. Maximum record size is 2 MiB. `source_published_at` and `source_updated_at` are normalized from timezone-aware ISO 8601 to UTC; unparseable or timezone-less values become `NULL`, with the original representation kept in the payload. A changed normalized date or `source_url` creates a revision; `observed_at` and `source_run_id` alone do not. `SourceRecord.source_id` and `external_record_id` are protected from update by a SQLite trigger.

Composite SQLite foreign keys require the `SourceRecord` and `SourceRun` to share the same `Source`. Revisions are append-only and protected by UPDATE/DELETE triggers. The Store API accepts an already open SQLAlchemy `Connection` inside a transaction so the calling Sync Engine can persist a revision and checkpoint atomically. HTML payload canonicalization is not defined here; retention and deletion are not implemented.

CLI provides `sources list`, `show`, `enable`, `disable`, `status` and `history`. These commands do not start sync and do not create, change or delete Inventory records. Available states are `never_run`, `running`, `succeeded` and `failed`; run and transition rules are defined with Sync Engine.

## Source registry

Candidates below are not automatically confirmed integrations. Research must fill unknown characteristics from official documentation before a collector is implemented.

| Source / owner | Candidate format | Stable ID | Update tracking | Rate limits | Historical data | Data quality / role | MVP decision |
|---|---|---|---|---|---|---|---|
| NVD / NIST | CVE API 2.0 collector and orchestration implemented; optional key via `NVD_API_KEY` | CVE ID | Publication and lastModified phases; offset pagination | Respect NVD limits and current policy | Date windows; completeness not guaranteed for a changing result set | Raw CVE data and enrichment; not sole proof of applicability | Collection implemented; offset-pagination limits remain |
| CISA KEV / CISA | Official JSON snapshot; `CisaKevCollector` implemented | CVE ID from `cveID` | Full catalog re-read | Project HTTP retry policy | Current snapshot only | Known-exploitation signal; does not prove an installed version is affected | Full snapshot lifecycle supported |
| NGINX Security Advisories / F5 NGINX | Official XML source; `NginxSecurityCollector` implemented | CVE ID; fallback `core` ID or link hash | Full snapshot; changes via `SourceRecordRevision` | Project HTTP retry policy | Current catalog; source changes in official XML repository | Upstream Nginx statements; do not reflect distribution package state automatically | Full snapshot lifecycle supported |
| Linux distribution advisories / owner decided after distribution selection | Official API/feed/JSON or other format; decide in Phase 0 | Package advisory ID; depends on distribution | Verify in Phase 0 | Verify for selected distribution | Verify in Phase 0 | Needed for package versions and security backports; coverage varies | Candidate; target distribution and source remain open Phase 0 decisions |
| Joomla Security Centre / Joomla project | Official advisories; format to confirm | Advisory ID/URL; confirm | Verify | Confirm | Verify | Vendor-specific affected versions | Candidate; depends on inventory scope and research |
| PHP / PHP project | Official security announcements; format to confirm | Advisory ID/URL; confirm | Verify | Confirm | Verify | Vendor-specific PHP data; package version may differ | Candidate; depends on inventory scope and research |
| MySQL / Oracle | Official security advisories; format to confirm | Advisory ID/URL; confirm | Verify | Confirm | Verify | Vendor-specific MySQL data | Candidate; depends on inventory scope and research |
| MariaDB Foundation / MariaDB | Official security advisories; format to confirm | Advisory ID/URL; confirm | Verify | Confirm | Verify | Vendor-specific MariaDB data | Candidate; depends on inventory scope and research |

Supported MVP sources are NVD, CISA KEV and official NGINX Security Advisories. Security advisories for the selected Linux distribution remain a Phase 0 task; interface choice and suitability are not assumed.

### Vulnerability Intelligence and Affected Products

NVD, CISA KEV and NGINX Security Advisories are correlated with `Vulnerability` and stored with source revision provenance. For confirmed records, Sync Engine runs the matching extractor and shared Affected Product persistence. Claims reflect only source-provided data: NGINX assertions are not interpreted as version ranges, and missing versions are not inferred. This is the Vulnerability Intelligence layer, not assessment against Inventory.

## Source research requirements

For each selected source, confirm:

- official name, owner and URL;
- API/RSS/JSON/HTML format and authentication/API key needs;
- stable record ID and advisory-to-CVE/other-vulnerability links;
- publication/update fields, pagination, incremental retrieval and correction detection;
- rate limits, terms of use, 429 and temporary-unavailability handling;
- historical data and revision availability;
- known accuracy limits, especially affected ranges and package backports;
- licensing, raw-data retention and attribution terms;
- decision: include in MVP, defer or exclude, with a reason.

## Provenance and reliability

- The original source has priority for claims about its product/package; NVD and KEV add context, not an unconditional applicability verdict.
- A CVE ID does not prove the installed component is affected.
- CVSS, severity, affected versions, fixed version and remediation are stored with source and revision references.
- If upstream and distribution advisories conflict, retain both and mark the conflict; never reduce package status to the upstream version number.
- Missing values stay unknown. Fetch time is stored separately from source time.
- For audit, retain source ID, link, fetch time and source revision/hash. Keep the full payload only after checking source terms and storage needs.

## Collection frequency

Intervals for all candidates remain provisional until interfaces and limits are studied. Schedules follow the supported incremental mode and source terms; fixed frequencies from older documentation are not approved.
