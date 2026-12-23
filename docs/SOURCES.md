# Sources

Canonical for Source Registry, collectors, record storage and provenance. NVD session/window mechanics: [SYNC_ENGINE.md](SYNC_ENGINE.md).

## Source Registry

Stores source metadata and sync state; no network, parsing, vulnerability creation or Inventory changes.

- Migration `0002_source_registry` registers `nvd`, `cisa_kev`, `nginx_security` with `enabled=false` and `SourceSyncState` = `never_run`; migration `0015_ubuntu_oval_source` idempotently adds `ubuntu_oval_cve_resolute` the same way. Re-registering by code never resets settings/state.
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
- Role: raw CVE data and enrichment, not sole proof of applicability. In the assessment pipeline (policy v3) NVD Claims are selected without an ecosystem filter but product-scoped to `nginx`, and contribute only as `CONTEXTUAL_EVIDENCE`: they never cast a verdict vote. One selection-only alias maps NVD raw `f5:nginx_open_source` to canonical `nginx` so those Claims enter Assessment as contextual evidence with raw fields preserved; no NVD ProductMatcher rule exists, so a selected NVD Claim's product identity remains ambiguous and its condition tree is not evaluated (leaf-less, fail-closed context). NVD ProductMatcher alias rules, the CPE interpretation rule and comparator are deferred decisions.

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

## Ubuntu OVAL CVE Feed (Canonical) — `UbuntuOvalCollector`

[com.ubuntu.resolute.cve.oval.xml.bz2](https://security-metadata.canonical.com/oval/com.ubuntu.resolute.cve.oval.xml.bz2) — Canonical OVAL metadata for Ubuntu 26.04 LTS (resolute). ID: full OVAL definition ID (`oval:com.ubuntu.resolute:def:<digits>`); `source_code = "ubuntu_oval_cve_resolute"` — release-scoped, because one Source Registry code maps to one release feed file and a future release gets its own code. Registered (disabled by default) via migration `0015_ubuntu_oval_source`, `source_type=vendor_advisory`, provider `Canonical`.

- Stdlib-only streaming (`bz2` + `xml.etree.ElementTree.XMLPullParser`); the full XML is never held in memory. Caps: 32 MiB compressed, 256 MiB decompressed (module constants). Truncated/corrupt bzip2 or malformed XML → `CollectorParsingError`; HTTP 429 → rate limit, 500/502/503/504 → network error, other non-2xx → response error; timeouts → timeout error. Context must be `full_snapshot`, checked before cursor decode.
- Fail-closed envelope: exactly one of each of the six root sections; exactly one `class="inventory"` definition (located by class attribute, its subtree skipped); only `class="vulnerability"` definitions emit. Any other class, unknown/duplicate ids, dangling references, unsupported criterion/test/object/state/variable structure, missing required metadata/advisory children, or zero emittable package records fail the run — no partial snapshots.
- Kernel exclusion per criterion: `uname_test`/`variable_test` → kernel; `variable_test` whose comment lacks "kernel" (case-insensitive) → error (ambiguous); `dpkginfo_test` → package (kept); any other test kind referenced by a vulnerability criterion → error. Pure-kernel definitions are skipped; mixed definitions emit only their package criteria. Verified against the real feed: 14,956 emitted of 24,205 vulnerability definitions (14,950 dpkg-only + 6 mixed; 9,249 kernel-only excluded).
- Deterministic pages of 1,000 records ordered by numeric definition-id suffix; cursor is a versioned JSON watermark `{"lastSuffix":<int>,"version":1}` with strict decode (exact keys, int types, duplicate-key rejection, `lastSuffix >= 1`). Real-feed suffixes are huge, so any small watermark safely replays from the start.
- Payload: `definition_id`, `version`, `title`, `platform`, `references`, `description` (raw; may be empty), `advisory` (`from`, `severity`, `rights`, `public_date`, `bug` list, `cve`), `packages` (`name`, `fixed_version`, `operation`, `comment`). Advisory `cve` stores only raw `href`/`priority`/`public` strings; `usns`/`cvss_*` attributes and the CVE identifier text are ignored. `source_published_at` = advisory `public_date`; `source_updated_at` = `NULL`. No volatile fields: generator timestamp, fetch time, ETag/Last-Modified never reach payloads or cursors; unchanged runs produce identical digests.
- Package expansion: test → object (`var_ref` name variables only; literal names fail) → constant-variable values; optional state EVR literal only (`debian_evr_string`, `less than`; `var_ref` fails). Definitions repeating a shared `test_ref` dedup expanded packages by `(name, fixed_version, operation)`, first occurrence winning (its comment kept). State-less tests emit null `fixed_version`/`operation`.
- Single-slot session cache keyed by `SyncContext.session_id`: same session serves pages without refetching; a new session re-downloads. Previous sessions are evicted, never served stale.
- Measured profile (real feed, local machine): first fetch ≈3 s wall; transient peak RSS ≈477 MB while finalizing (streaming parser buffers ≈215 MB plus the ≈110 MB record set alive together); steady-state live heap ≈110–150 MB. Bounded by the size caps. Documented fallback if this proves excessive: two-pass parsing over buffered compressed bytes (roughly halves peak, doubles parse time).
- Role: raw package-level statements only. Registered in the Source Registry and wired into the Sync Engine full-snapshot lifecycle (scheduler, lease/session, extractor dispatch, correlation via the `source="CVE"` reference). Interval: `SECURITY_AGENT_UBUNTU_OVAL_SYNC_INTERVAL_SECONDS` (default 86400, like KEV/NGINX). Exposed as `security-agent sync ubuntu_oval` (alias `ubuntu-oval`) with `--until-complete` and `--max-runs N`, reusing `application.run_ubuntu_oval_sync` and the Scheduler/Sync Engine; the command does not enable the source or change scheduling.

### Ubuntu OVAL claim extraction — `UbuntuOvalAffectedProductExtractor`

`vulnerability/ubuntu_oval_affected_products.py` converts saved collector payloads into `AffectedProductClaimDraft`s; wired into the Sync Engine extraction flow as extractor code `ubuntu-oval-affected-products` v1 for `ubuntu_oval_cve_resolute`.

- One claim per binary-package entry, `source_locator=/packages/<index>`; the whole binary package list survives as these claims, linked back to the payload position.
- Fixed criteria: the resolved `dpkginfo_state/evr` value becomes an **exclusive upper bound** — `upper_version` verbatim (epochs included, never rewritten or validated here; invalid dpkg versions degrade safely downstream through the comparator) with `upper_inclusive=False`. State-less entries become claims with **no version assertion**, which build UNSPECIFIED scopes and evaluate UNKNOWN before any comparison.
- CVE id taken from the single `source="CVE"` reference (`ref_id` verbatim); zero/multiple CVE references are diagnosed, never guessed, and stay losslessly in `other_references`. USN references, other references, release `platform`, OVAL definition id/version, package index/name, parsed source package and the raw criterion comment ride along in the frozen `configuration_context`.
- Source package parses only from the exact Canonical comment template `"<name> source package in ..."` (whitespace-tolerant); a mismatch is diagnosed, and a fixed version is **never** inferred from comment text. Kernel criteria never reach the extractor (collector-excluded) and no NOT_AFFECTED claims exist.
- Every draft: `vendor="Canonical"`, `product`=binary package name, `vulnerable=True` (a listed package of a vulnerability definition is an explicit affected-package statement), `ecosystem="ubuntu:26.04"`, `version_scheme="dpkg"`, `parser_status=parsed`. Malformed payloads fail closed with coded diagnostics/errors, mirroring the NGINX/KEV extractors.
- Verified against the real feed offline: 14,956 records → 172,960 claims (39,518 fixed / 133,442 unfixed), zero diagnostics, 100% CVE and source-package coverage.
- Extraction is attached to the single CVE identifier resolved from the record's references (record identity stays the OVAL definition ID; non-singular resolution remains correlation evidence only, like NGINX). The former follow-up tasks now live outside this module: the dpkg RANGE interpretation rule, product alias rules and comparator registration are in `assessment/production_policy.py`, and Claims selection wiring (ecosystem and product-name filters) runs through `application.run_ubuntu_assessment` (`assess` CLI). See PROJECT_STATUS.md and ARCHITECTURE.md.

## Vulnerability Intelligence

All four sources are correlated to `Vulnerability` with revision provenance; for confirmed records Sync Engine runs the source extractor and shared Affected Product persistence. Claims hold only source data: NGINX assertions aren't parsed as ranges, missing versions aren't inferred. Not an assessment.

## Candidates (unresearched)

Format, stable ID, updates, rate limits, history unconfirmed — Phase 0.

| Source | Role | Decision |
|---|---|---|
| Selected Linux distro advisories | Package versions, backports; package advisory ID | Ubuntu 26.04 (resolute) selected and registered (`ubuntu_oval_cve_resolute`); other distros/sources still open |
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
