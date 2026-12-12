# Security Model

Canonical for trust boundaries, network safety, secrets and logging. Applicability rules: [ARCHITECTURE.md](ARCHITECTURE.md).

## Trust boundaries

External advisories, API responses, HTML and embedded links are untrusted. Telegram Bot API is external; its token is a secret. Inventory and logs can reveal infrastructure details.

## Network

- Finite connect/read/write/pool timeouts from config, validated per client/source.
- Retries bounded in count and time, honor 429/`Retry-After`, backoff with jitter, never hide the final error.
- Redirects off or capped at a small number; re-check scheme and hostname after each hop; reject unknown hosts.
- Limit response size while streaming, not via `Content-Length`; oversized → incomplete/error.
- Per-collector HTTPS hostname allowlist; Telegram endpoint fixed. Never auto-fetch URLs found in content (only the registry's documented source URL). Reject URLs with credentials, unexpected schemes, non-allowlisted hosts. No arbitrary target URLs in MVP; IP/private-network policy is undecided.

Concrete timeout, size and redirect budgets are chosen at implementation, finite and documented.

## External data

- Validate content type, size, encoding, required fields before normalization; record partial data/errors, never accept silently.
- Advisory HTML/text is data only: never execute scripts, attachments, commands; never treat as instructions.
- Escape for target format (Telegram parse mode), limit length, keep the source link.

## Secrets and logs

- No tokens, passwords or keys in repo, payloads, migrations, fixtures. Secrets come from protected env/secret config (mechanism undecided); secret files never committed.
- Don't log secrets, secret URLs, `Authorization`, or request/response bodies by default. Mask tokens, secret query params, private keys and sensitive inventory fields — also in diagnostic mode.
- Logs: run/source IDs, status, time, classified error. Full payloads only for justified diagnostics with safe storage.

## Inventory

- Missing component in manual inventory ≠ not installed.
- Future automated collection: read-only, least privilege, no arbitrary commands, changes or privileged access without approval.
- Never collect secrets, Nginx config content or user data.
- DB and backups accessible only to the app's system user; paths/permissions in deployment design.
- A result retains source, advisory link, vulnerability, component/package version, Evidence and inventory time.
