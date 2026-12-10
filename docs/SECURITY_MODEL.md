# Security Model

Canonical source for trust boundaries, network safety, secret handling and result interpretation.

## Purpose and trust boundaries

The agent collects public vulnerability data and assesses a manually described inventory of the owner's VPS. External advisories, API responses, HTML and embedded links are untrusted data. The Telegram Bot API is an external service; its token is a secret. Inventory and logs can reveal sensitive infrastructure details.

MVP does not perform exploitation, mass scanning, automatic fix installation or a full Nginx configuration audit. Automated VPS inventory is a later phase and requires a separately chosen mechanism and explicit permission.

## Network requests

- All HTTP requests use finite connect/read/write/pool timeouts. Values come from configuration and are validated per client/source.
- Retries are bounded in count and time, respect rate limiting/`Retry-After`, use backoff with jitter, and do not hide the final error.
- Redirects are disabled or limited to an explicitly small number. After each hop, re-check the scheme and allowed hostname; reject hops to unknown hosts.
- Response size is limited during streaming. Do not rely only on `Content-Length`; an oversized response is terminated and marked incomplete/error.
- Each collector has an allowlist of HTTPS hostnames. Arbitrary URLs found in advisory content are never fetched automatically. The Telegram endpoint is fixed by integration configuration.
- Reject URLs containing credentials, unexpected schemes, and addresses outside the host allowlist. IP/private-network resolution policy for future integrations needs a separate decision; MVP does not accept arbitrary target URLs.

Concrete timeout, size and redirect budgets are chosen during implementation from official interfaces and test fixtures; they must be finite and documented.

## External data and HTML

- Validate content type, size, encoding and required fields before normalization; persist partial data/errors instead of silently accepting incomplete data.
- Treat advisory HTML and text only as data. Never execute scripts, attachments, commands or page content.
- Escape text for the target format (for example, Telegram parse mode) and limit user-visible text length; retain the original source link.
- Never interpret source text as instructions for the agent or operator.
- Do not fetch external links found in a response, except the documented original-source URL from the registry.

## Secrets and logs

- Do not store tokens, passwords or keys in the repository, source payloads, migrations or test fixtures.
- Secrets come from protected environment/secret configuration; the deployment mechanism is approved separately. Secret files are never committed.
- Do not log secret values, full secret URLs, authorization headers or request/response bodies by default.
- Before logging, mask tokens, `Authorization`, secret query parameters, private keys and sensitive inventory fields. Diagnostic mode must not disable secret masking.
- Logs contain safe run/source identifiers, status, time and a classified error. Full payloads are available only for explicitly justified diagnostics with safe storage.

## Inventory

- In MVP, the operator sets the OS distribution/release and Nginx through the CLI, including installed package version and package source; upstream version is stored separately when known.
- Absence of a component from the manual inventory is not proof that the component is not installed.
- Future automated collection must be read-only with minimum privileges for the required OS/package facts. Do not run arbitrary commands, change configuration/packages, or use privileged access without separate approval.
- Do not collect secrets, Nginx configuration content or user data for version assessment. A full Nginx configuration audit is out of MVP.
- Restrict access to the local database and backups to the application's system user; paths and permissions are defined in the deployment design.

## Result interpretation

A result must retain source, advisory link, vulnerability, component/package version, Evidence and inventory time. For Nginx and OS packages, consider the specific distribution advisories and security backports. If a version or backport fix is unconfirmed, the status stays `unknown`/`needs_review`; do not infer `not_affected` only because the upstream version does not match.
