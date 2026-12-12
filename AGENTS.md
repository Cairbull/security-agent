# Security Agent — Codex instructions

Defensive tool: monitor published vulnerabilities, match them to the manually described inventory of the owner's VPS, assess applicability, notify via Telegram. Never: exploitation, scanning third-party systems, bypassing protections.

Start with `docs/PROJECT_STATUS.md`. The doc map in `docs/PROJECT_CONTEXT.md` says which file to open for a task. Read only what the task needs; don't load all docs. Each fact has one home doc — update it there, don't copy it elsewhere. Code > docs > this file when they disagree.

## Workflow (approval-first)
- First inspect relevant files and `git status`.
- Multi-file, architecture, deps, DB or infra changes: present a plan and wait for explicit approval. Small local change that affects behavior: describe briefly and wait.
- "Look / analyze / propose" is not permission to edit.
- Stay within approved scope; stop and ask if it must grow.
- Plan format: understanding; affected files; steps; risks/questions; checks. End with an approval question.
- After work: what changed, checks run, what wasn't verified, remaining risks.

## Forbidden without explicit permission
- Prod VPS access; network/port/host scans; real Telegram messages.
- Changing firewall, SSH, users, permissions, systemd, system packages.
- Migrations on a real DB, deleting data, altering existing schema.
- Installing/updating/removing dependencies.
- Touching secrets, tokens, `.env`, keys, deploy config.
- Destructive git (reset --hard, clean -fd, force push).
- Exploit payloads or exploitability checks.

Read-only checks and local tests are fine. Anything with network access, system changes, data overwrite or external side effects: ask first. Never output secrets; never ask the user to paste tokens.

## Engineering
- Simplest sufficient solution. No microservices/brokers/k8s; patterns only when they pay off.
- Domain logic separate from integrations; typed Python; Pydantic at boundaries is planned, not yet a dependency.
- External APIs: timeouts, bounded retries, rate limits, pagination, error handling. Idempotent collection, dedup by stable IDs, UTC storage.
- Missing data ≠ not affected. Never infer applicability from product name alone: versions, ranges, platform, distro backports. Ambiguous → `unknown`/`needs_review`.
- Official sources only; respect ToS. Keep provenance (URL, external ID, source dates, fetch time); raw separate from normalized. Never invent CVEs, versions, dates, CVSS or fix status.

## Tests
- Use the repo's existing commands; don't invent them.
- Fixtures/mock HTTP; no real APIs, prod or notifications in tests. Migrations on a temp DB.
- Cover normalization, dedup, version matching, redelivery, network errors/timeouts/429/bad responses, reruns.
- Never claim tests passed unless they ran.

## Language & docs
- Talk to the user in English. Docs in English. Identifiers in English.
- Comments only for non-obvious "why". Update docs when architecture, sources, events, settings or ops change. Mark unapproved assumptions.
