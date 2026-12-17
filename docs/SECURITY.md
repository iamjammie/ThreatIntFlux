# ThreatIntFlux security model

## Threats considered

| Threat | Where | Control |
|---|---|---|
| Malicious markup or script in feed content | Collector, portal | Text extracted with an HTML parser, `<`/`>` neutralised, schema forbids markup, portal renders with `textContent` only, hash-based CSP blocks any other script. |
| XML entity attacks (billion laughs, XXE) in RSS | Collector | `defusedxml` with `forbid_dtd=True`; tested with hostile fixtures. |
| Prompt-injection text in articles or posts | Collector, future AI mode | Feed text is data. Deterministic mode never executes or follows it; link-only sources are not republished. Tested with an "ignore previous instructions" fixture. |
| SSRF / unintended fetches | Collector, SOC Pro feeds | Collector requests only registry URLs over HTTPS, re-validates redirects, strips credentials on cross-host redirects. SOC Pro feed fetcher blocks non-public addresses on every hop. |
| Visiting or detonating malicious indicators | Everywhere | Never done. Indicators are strings: defanged in output, never resolved, fetched or executed. Only provider lookup APIs are queried (SOC Pro, passive). |
| Credential leakage | Collector, site, SOC Pro | Keys only from env/secrets (Public) or Fernet-encrypted DB rows (SOC Pro). Error messages redact them. Publisher refuses a snapshot containing a configured secret; CI greps the built site. |
| Spreadsheet formula injection in exports | CSV exports | Cells starting with `= + - @` are prefixed with `'`. |
| Publishing test or demo data as intelligence | Publisher, portal | `generator.mode` must be `deterministic`/`ai-assisted` unless `--allow-fixture`; fixture snapshots show a banner. |
| Partial or empty data replacing good data | Pipeline | Per-source sanity minimums, last-known-good retention, validation before an atomic site swap. |
| Concurrent runs corrupting output | Collector, CI | File lock (`fcntl`), workflow `concurrency` group, Celery Redis lock in SOC Pro. |
| Supply-chain compromise of CI actions | CI | Minimal permissions per job, Dependabot, pinned major versions; pin Trivy (and ideally all third-party actions) to commit SHAs. |
| Private investigation data leaking publicly | Architecture | The public pipeline never reads the SOC Pro database. Phase 2 exports will filter on an explicit public-safe flag. |

## Content Security Policy (Public)

Built per release, for example:

```
default-src 'none'; script-src 'sha256-…'; style-src 'sha256-…'; connect-src 'self' https://<pages-host>;
img-src data:; font-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none'
```

`frame-ancestors` cannot be set from a `<meta>` tag. Add it as a response header if you host the portal
somewhere that allows headers (GitHub Pages does not).

## SOC Pro controls (summary)

JWT with expiry, bcrypt (pre-hashed) passwords, RBAC (admin/analyst/viewer), Fernet-encrypted provider
keys, Redis-backed rate limits (stricter on login and analysis), strict Pydantic validation (unknown
fields rejected), escaped `LIKE` patterns via SQLAlchemy, audit log of security-relevant actions,
JSON-only Celery with time limits, non-root containers with all capabilities dropped.

## Known gaps (tracked for phase 7)

- SOC Pro tokens are kept in `sessionStorage`; move to httpOnly cookies + CSRF protection.
- No refresh-token rotation, token revocation list, MFA or SSO yet. Spec lists a `public` role; not modelled yet.
- External key management (Vault/KMS) for the Fernet key is not integrated; the key is an environment secret.
- Restricted outbound networking is enforced in code, not yet by network policy (add an egress proxy/allowlist).
- The SOC Pro feed fetcher resolves DNS before connecting; pin the resolved address to close DNS-rebinding.
- No automatic blocking integrations exist, by design. Any future enforcement integration must be opt-in,
  read-only by default and require analyst approval per action.

## Reporting a vulnerability

Open a private security advisory on the repository rather than a public issue.
