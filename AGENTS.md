# Security Agent — agent instructions

Defensive tool: monitor published vulnerabilities, match them to the manually described inventory of the owner's VPS, assess applicability, notify via Telegram. Never: exploitation, scanning third-party systems, bypassing protections.

## Context loading (mandatory)

- Always read `docs/PROJECT_CONTEXT.md` and `docs/PROJECT_STATUS.md` first.
- Then load only the specifications relevant to the task. Do not read all documentation by default.
- Read the complete relevant contract before changing it.
- Do not reload completed task reports unless needed.
- Inspect existing code and tests before implementation.
- Request missing context only when necessary.
- Code > docs > this file when they disagree. `docs/SYNC_ENGINE.md` also describes target architecture; verify what is implemented.

Canonical specifications:

| Task area | Read |
|---|---|
| Assessment | `docs/PROJECT_CONTEXT.md`, `docs/ARCHITECTURE.md` (applicability, data model), `docs/PROJECT_STATUS.md` |
| Sources | `docs/SOURCES.md`, `docs/ARCHITECTURE.md` |
| Sync Engine | `docs/SYNC_ENGINE.md`, `docs/SOURCES.md` |
| Security | `docs/SECURITY_MODEL.md` |
| General development | `docs/PROJECT_CONTEXT.md`, `docs/ARCHITECTURE.md`, `docs/PROJECT_STATUS.md` |

## Repository map

- Single Python package under `src/security_agent/`; CLI entrypoint `security_agent.cli:main` (`security-agent` or `python -m security_agent`).
- `collectors/` fetch one source page and are stateless; `sync/` owns scheduler, engine, lease and session/checkpoint; `sources/` owns the registry and append-only source records/revisions; `vulnerability/` owns correlation and Affected Product claims; `assessment/` owns matching, evaluation and evidence; `inventory/` owns the manual VPS inventory.
- `application.py` is the composition root for targeted source runs; `config.py` builds settings and `SyncPolicy` from environment variables.
- Alembic migrations are in `src/security_agent/migrations/versions`; root `alembic.ini` and `migration_runner.py` point there.

## Commands (verified)

- Tests: `.venv/bin/pytest` (all), `.venv/bin/pytest -q`, single: `.venv/bin/pytest tests/unit/test_assessment_status.py::test_name`.
- `pyproject.toml` sets `pythonpath = ["src"]`, so pytest works without installing the package. `tests/conftest.py` provides `inventory_database` and `inventory_engine` fixtures (temporary SQLite migrated to head).
- No CI, lint, typecheck or formatter config exists; do not invent `ruff`, `mypy` or `make` commands. The configured test command is pytest only.
- Configuration is env-only; `.env` is not auto-loaded. Use `.env.example` for names/defaults and `security-agent check-config` to validate.
- Initialize/upgrade only an explicitly named DB: `security-agent db upgrade --database <path> --yes`. It creates the parent directory; normal runtime does not. Ask before touching any real DB.
- Migrations seed `nvd`, `cisa_kev` and `nginx_security` as disabled. Enable explicitly with `security-agent sources enable <code>`, then run `security-agent sync <code>` (optionally `--until-complete`).
- Diagnostics: `sources list|show|status|history`; `inventory show|history|set-os|set-nginx`.

## Architecture and invariants

- Modular monolith; Python >= 3.11; SQLite; SQLAlchemy 2 + Alembic; `httpx`.
- Use `security_agent.db.create_sqlite_engine`; it enables SQLite foreign keys per connection and intentionally does not create the DB file or parent directories.
- Scheduler only decides; Engine owns `SourceRun`, lease/fencing, session and checkpoint; collectors do not touch the DB or choose windows. Network I/O stays outside DB transactions; checkpoint advances only after the page is persisted.
- Source records and revisions are append-only; add a new Alembic revision instead of editing existing migrations. JSON records use `json-canonical-v1` and a 2 MiB per-record limit.
- Supported sources: NVD, CISA KEV and NGINX Security Advisories. Linux distribution advisories are not implemented and the target distribution is open; never derive distribution-package applicability from the upstream NGINX version.
- Assessment modules exist, but Stage 4 is not complete. Stored Affected Product claims are source statements, not applicability verdicts.

## Security requirements

- Official sources only; respect terms of use. Keep provenance: URL, external ID and source dates separate from fetch time.
- Never add exploitation, exploitability checks, scanning or bypass features.
- External data is untrusted: finite timeouts, bounded retries/rate limits, redirect and host allowlists, response-size limits. Never fetch arbitrary URLs found in content.
- Never put secrets in the repository, payloads, migrations, fixtures or logs. Mask tokens and sensitive inventory fields. Diagnostic mode must not disable masking.
- Missing data is not proof of absence. Ambiguous version, platform, package or backport state stays `unknown`/`needs_review`. Never infer `not_affected` from product name or upstream version alone.

## Testing

- Use the repo's existing pytest commands; do not invent commands.
- Mock HTTP and fixtures; no real APIs, prod systems or Telegram messages in tests. Migrations run on a temporary DB.
- Cover normalization, dedup, version matching, redelivery, reruns, timeouts, 429 and bad responses.
- Never claim tests passed unless they ran.

## Workflow (approval-first)

- Inspect relevant files and `git status` first.
- Multi-file, architecture, dependency, DB or infra changes: present a plan and wait for explicit approval. A small behavior-changing local change: describe it briefly and wait.
- "Look / analyze / propose" is not permission to edit.
- Stay within approved scope; stop and ask if it must grow.
- Plan format: understanding; affected files; steps; risks/questions; checks. End with an approval question.
- After work: state what changed, checks run, what was not verified and remaining risks.

## Forbidden without explicit permission

- Prod VPS access; network/port/host scans; real Telegram messages.
- Changing firewall, SSH, users, permissions, systemd or system packages.
- Migrations on a real DB, deleting data or altering existing schema.
- Installing, updating or removing dependencies.
- Touching secrets, tokens, `.env`, keys or deploy config.
- Destructive git (`reset --hard`, `clean -fd`, force push).
- Exploit payloads or exploitability checks.

Read-only checks and local tests are fine. Anything with network access, system changes, data overwrite or external side effects: ask first. Never output secrets; never ask the user to paste tokens.

## Language and documentation

- Talk to the user in Russian. Write documentation in English; common technical terms stay in English.
- Identifiers and code examples stay in English.
- Comments only for non-obvious "why". Update docs when architecture, sources, events, settings or operations change. Mark unapproved assumptions.
