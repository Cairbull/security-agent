# Security Agent — Project Context

## Purpose

Security Agent is a personal defensive tool. It monitors published vulnerabilities in official sources, correlates them with a manually maintained inventory of the owner's VPS, assesses potential applicability, and notifies the owner through Telegram.

It is not an exploitation tool, a mass scanner, or a way to bypass protections.

## MVP scope

- Global monitoring of a limited set of official vulnerability sources.
- Manual VPS inventory maintained through the CLI.
- Required inventory components: OS (distribution and version) and Nginx (package version, plus upstream version when known).
- Explainable applicability assessment with evidence and explicit uncertainty.
- Telegram delivery with retries.

Out of MVP scope: automated VPS inventory collection (Stage 6), full Nginx configuration audit, exploitation, scanning third-party systems, automatic remediation, and automatic VPS configuration changes.

## Stack

| Area | Current or approved choice |
|---|---|
| Architecture | Modular monolith: one deployable application with explicit module boundaries |
| Language | Python >= 3.11 |
| HTTP client | `httpx` |
| ORM and migrations | SQLAlchemy 2 and Alembic |
| Storage | SQLite |
| Boundary validation | Pydantic is the planned choice; it is not a current dependency |
| Run model | CLI + Systemd Timer; Docker is optional and not required |
| Notifications | Telegram Bot API (planned) |
| Tests | pytest |

## End-to-end flow

1. A scheduled CLI run collects official sources.
2. Collectors fetch new and updated records, preserving source IDs and provenance.
3. Data is normalized while retaining the source record and revision link.
4. The operator sets or updates the manual inventory through the CLI.
5. Assessment matches affected-product statements to inventory components, including vendor advisories and security backports for distribution packages.
6. Explainable events and Outbox records are created.
7. Outbox delivers Telegram notifications with at-least-once semantics; failures may cause a repeat.

## Modules

| Module | Responsibility |
|---|---|
| `collectors` | Fetch one page from one source. Stateless: no DB, no `SourceRun`, no scheduling. |
| `sources` | Source registry, append-only source records and revisions, run/status history. |
| `sync` | `SyncScheduler`, `SyncEngine`, lease/fencing, sessions, windows, checkpoints and page errors. |
| `vulnerability` | Correlation of source records to vulnerabilities and extraction of Affected Product claims. |
| `assessment` | Product/version matching, claim selection, evaluation, evidence and persistence primitives. |
| `inventory` | Manually maintained VPS inventory and snapshots. |
| `application` | Composition root for targeted source runs. |
| `config` | Builds all settings and `SyncPolicy` from environment variables. |
| `cli` | Commands for sync, inventory, sources, config validation and DB migrations. |

Detailed contracts live in [ARCHITECTURE.md](ARCHITECTURE.md), [SOURCES.md](SOURCES.md), [SYNC_ENGINE.md](SYNC_ENGINE.md), [SECURITY_MODEL.md](SECURITY_MODEL.md) and [ROADMAP.md](ROADMAP.md).

## Implementation status

Implemented:

- Source Registry and migrations `0001`–`0013` (files present; presence does not mean applied to every database).
- Manual inventory CLI for OS and Nginx.
- NVD, CISA KEV and NGINX Security Advisories collectors.
- Sync Engine with initial, incremental and reconciliation sessions for NVD; full snapshots for CISA KEV and NGINX.
- Vulnerability correlation and Affected Product claim extraction/persistence.
- Assessment domain modules, persistence and migration `0013_assessment_and_evidence`.

Not implemented or not integrated:

- Telegram notifications, Outbox and domain event generation.
- Assessment runtime integration: assessment modules are not called by the CLI or Sync Engine.
- Automated VPS inventory collection.
- Recovery CLI and the complete operator-facing page-error lifecycle.
- Linux distribution advisory collector and target distribution selection.
- Systemd deployment and backup/restore procedures.

`AffectedProductClaim` rows are source statements, not applicability verdicts.

## Active development stage

Stage 4 — Vulnerability Assessment & Evidence. It is not marked complete in [ROADMAP.md](ROADMAP.md). See [PROJECT_STATUS.md](PROJECT_STATUS.md) for stage status, open decisions and contradictions.
