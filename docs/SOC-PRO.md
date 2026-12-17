# ThreatIntFlux SOC Pro

The authenticated full-stack edition: FastAPI, PostgreSQL, Redis, Celery and Next.js. For the project overview, phase status and the Public edition, see the repository [README](../README.md).

API reference: [`api/soc-pro-openapi.json`](api/soc-pro-openapi.json) (also served at `/api/docs` when `ENVIRONMENT` is not `production`).

## Quick start (SOC Pro)

Requirements: Docker with Compose v2.

```bash
cp .env.example .env

# Fill in the required values in .env. For example:
echo "POSTGRES_PASSWORD=$(openssl rand -hex 24)"
echo "REDIS_PASSWORD=$(openssl rand -hex 24)"
echo "SECRET_KEY=$(openssl rand -hex 32)"
echo "CREDENTIAL_ENCRYPTION_KEY=$(openssl rand -base64 32 | tr '+/' '-_')"
# ...and set INITIAL_ADMIN_EMAIL / INITIAL_ADMIN_PASSWORD (12+ characters).

docker compose up --build -d
docker compose ps          # wait until backend is "healthy"
```

Open <http://localhost:3000> and sign in with the initial admin account. Then:

1. **Settings > change your password.**
2. **Settings > Integrations**: paste API keys (see [below](#integrations-and-feeds)). Without keys, lookups
   return "not configured" and indicators stay "unknown".
3. **Threat feeds > Update now** on a feed, or wait for the scheduler (it checks every minute for due feeds).
4. **Indicators**: submit an IP, domain, URL or hash.
5. **Settings > Users**: add analysts and viewers.

Compose starts seven services:

| Service | Purpose |
|---|---|
| `postgres` | PostgreSQL 16, data in the `pgdata` volume |
| `redis` | Celery broker/result store and rate-limit counters (password protected) |
| `migrate` | One-shot: creates tables, the first admin and the default feed definitions |
| `backend` | FastAPI API (not published to the host; reached through the frontend proxy) |
| `worker` | Celery worker: feed updates, re-enrichment, email |
| `beat` | Celery beat: schedules due feeds every minute and re-enrichment every 30 minutes |
| `frontend` | Next.js UI on port 3000; proxies `/api/*` to the backend |

To stop: `docker compose down` (add `-v` to delete the database).


## Architecture

```
Browser -> Next.js (3000) --/api/* proxy--> FastAPI --> PostgreSQL
                                              |  \--> Redis (rate limits)
                                   Celery beat -> Redis -> Celery worker --> feeds / provider lookups / SMTP
```

```
backend/app
  normalization.py   validate + canonicalize + defang indicators (pure)
  scoring.py         per-source results -> one attributed verdict (pure)
  feed_parsers.py    URLhaus CSV, Feodo JSON, ThreatFox JSON, plain text (pure)
  reports.py         Markdown / JSON / PDF renderers (pure)
  providers/         parsing.py (pure) + clients.py (HTTP lookups)
  services/          enrichment, feeds, alerts, notifications
  routers/           auth, indicators, feeds, alerts, investigations, analytics, admin
  worker.py          Celery app, schedule and tasks
  models.py          SQLAlchemy models        security.py   JWT, RBAC, Fernet
  ratelimit.py       Redis fixed-window       audit.py      audit trail
frontend/src
  app/(app)/         dashboard, indicators, alerts, investigations, feeds, analytics, settings
  components/        Shell (nav + notifications), ui (shared pieces), GeoMap (Leaflet)
```

### Data model

`users`, `indicators`, `indicator_sources` (source attribution), `indicator_events` (history),
`indicator_relationships`, `threat_feeds`, `feed_update_logs`, `alerts`, `investigations`,
`investigation_indicators`, `investigation_notes`, `notifications`, `api_credentials`, `audit_logs`.

Each indicator is unique on `(type, value)`. What every source said lives in `indicator_sources`
(verdict, score, detections, categories, malware, first/last seen, reference link). The columns on
`indicators` are a roll-up recomputed from those rows and are never edited by hand.

### API

All routes are under `/api/v1` and need a bearer token except `POST /auth/login`.
With `ENVIRONMENT` set to anything other than `production`, interactive docs are served at `/api/docs`.

| Area | Routes |
|---|---|
| Auth | `POST /auth/login`, `GET /auth/me`, `PATCH /auth/me/preferences`, `POST /auth/change-password` |
| Users (admin) | `GET/POST /users`, `PATCH /users/{id}`, `GET /users/analysts` |
| Indicators | `POST /indicators/analyze`, `GET /indicators` (q, type, verdict, severity, source, country, sort), `GET /indicators/{id}`, `POST /indicators/{id}/reanalyze`, `/notes`, `/relationships` |
| Feeds | `GET/POST /feeds`, `PATCH /feeds/{id}`, `POST /feeds/{id}/run`, `GET /feeds/logs` |
| Alerts | `GET /alerts`, `POST /alerts/{id}/acknowledge`, `/investigate`, `/resolve` |
| Investigations | `GET/POST /investigations`, `GET/PATCH /investigations/{id}`, `/indicators`, `/notes`, `GET /report?format=md|json|pdf` |
| Analytics | `GET /dashboard/summary`, `GET /analytics/overview`, `GET /analytics/geo` |
| Admin | `GET/PUT/DELETE /integrations/{provider}`, `GET /audit-logs`, `GET /notifications` |

## Integrations and feeds

Enter keys in **Settings > Integrations** (stored encrypted) or as environment variables (fallback).

| Credential | Used for | Indicator types | Get a key |
|---|---|---|---|
| `virustotal` | VirusTotal v3 report lookups | IP, domain, URL, MD5/SHA1/SHA256 | virustotal.com account |
| `abuseipdb` | AbuseIPDB v2 `check` | IPv4, IPv6 | abuseipdb.com account |
| `abusech` | URLhaus lookups and abuse.ch feed downloads | IPv4, domain, URL, MD5, SHA256 | auth.abuse.ch |
| `otx` | AlienVault OTX `general` lookups | IP, domain, URL, hashes | otx.alienvault.com account |

Free tiers are rate limited (VirusTotal's public API especially). A quota error is shown to the analyst as
"lookup failed" for that provider and never changes stored data.

### Default feeds

| Feed | Format | Notes |
|---|---|---|
| URLhaus recent URLs | `urlhaus_csv` | abuse.ch now requires an Auth-Key for downloads. The URL contains `{auth_key}`, filled in from the encrypted `abusech` credential only at request time and never stored or logged. |
| Feodo Tracker C2 | `feodo_json` | Botnet C2 IPs. The Auth-Key is sent as a header when configured. |
| ThreatFox recent IOCs | `threatfox_json` | **Disabled by default.** The export file name could not be confirmed (the export page needs a login). Check it on threatfox.abuse.ch/export, correct the URL, then enable. |
| OpenPhish community | `plaintext` | Phishing URLs. |

Feed URLs and terms of use change; confirm each one against the publisher's site before relying on it.
Admins can add feeds in any supported format. A feed must be `https://` and resolve to public addresses.

Each update records fetched / new / newly attributed / duplicate / invalid counts and any error in the
feed update log. Duplicates are detected both within a download and against stored indicators; a second
feed listing a known indicator adds a new source row rather than a new indicator.

## How verdicts are derived

Each source's response is mapped to a per-source verdict with these documented rules:

| Source | Malicious | Suspicious | No detections ("clean") | Unknown |
|---|---|---|---|---|
| VirusTotal | `malicious` engines >= `VT_MALICIOUS_THRESHOLD` (5) | any `malicious` or `suspicious` engine below that | zero of both | no analysis stats |
| AbuseIPDB | confidence >= 75 | confidence 25-74 | confidence < 25 | - |
| URLhaus | URL or payload hash is listed | host has listed URLs (shared hosts appear here too) | - | not listed |
| OTX | - | referenced in one or more pulses (community reports, not verdicts) | - | no pulses, or OTX whitelists it |
| Feeds | listed, if the feed is registered as malicious | listed, if registered as suspicious | - | - |

The indicator's verdict is the **most severe verdict any source reported**. Severity follows from it:
malicious from two or more sources is **critical**, from one source **high**, suspicious is **medium**.
"Clean" only means the sources that answered reported nothing; it is shown as "No detections".

First-seen and last-seen are the earliest and latest timestamps sources reported (VirusTotal submission
dates, AbuseIPDB last report, URLhaus added/online dates, OTX pulse dates, feed dates) and are empty otherwise.

**Geolocation** is the country (and for OTX, coordinates) the source reports for an IP's registration or
hosting. The UI, API and reports label it approximate; it is not an attacker's confirmed physical location.

**Source comparison** in Analytics reports measured facts per source: coverage, verdict mix, how often its
indicators are also reported by another source, and feed run success rate. It is not a quality score.

## Alerts and notifications

| Trigger | Alert type | Severity |
|---|---|---|
| IP first reported malicious | Known malicious IP | high / critical |
| Domain first reported malicious | High-risk domain | high / critical |
| URL first reported malicious or suspicious | Suspicious URL | high / critical, or medium |
| File hash first reported malicious | New malicious indicator | high / critical |
| Feed update added new indicators | New malicious indicator (one summary per feed) | medium |
| Verdict of a known indicator changed | Threat intelligence change | high / critical up, medium to suspicious, low down |

Feeds produce one summary alert per feed rather than one alert per ingested indicator, and no duplicate alert
is raised while an identical one is unresolved. Analyst-submitted indicators are re-checked every
`REENRICH_AFTER_HOURS` so intelligence changes surface; feed-only indicators are not, to protect API quotas.

Analysts acknowledge, investigate (optionally opening a case) and resolve alerts. Each user chooses in-app
and/or email delivery and a minimum severity. Email needs `SMTP_HOST`; recipients are BCC'd.

## Security

- **Authentication:** bcrypt password hashes, HS256 JWTs with expiry, 12-character minimum passwords.
  Deactivating a user invalidates their token immediately.
- **RBAC:** `viewer` (read-only), `analyst` (analyze, triage, investigate, run feeds), `admin` (users,
  integrations, feeds, audit log). The last active admin cannot be demoted or disabled.
- **Encrypted API credentials:** Fernet at rest; the API returns configuration status only, never key material.
- **Rate limiting:** Redis fixed windows per token/IP; stricter limits on login (per IP and per account) and analysis.
- **Input validation:** strict Pydantic models (unknown fields rejected), allow-listed enums, escaped `LIKE` patterns.
- **Audit log:** sign-ins and failures, user/feed/credential changes, analyses, alert and case actions, exports.
- **Background jobs:** JSON-only Celery serialization, time limits, ID-only task arguments, a per-feed Redis
  lock, password-protected Redis, non-root containers with all capabilities dropped.
- **Feed fetching:** HTTPS only, public-address check on every redirect hop, size and count caps, secrets redacted from errors.
- **Frontend:** indicators render defanged and are never links; only provider report pages are linked.

Before exposing this beyond a trusted network:

- Put a TLS-terminating reverse proxy in front of port 3000.
- The JWT is kept in `sessionStorage`. Moving to an httpOnly cookie with CSRF protection is the stronger design.
- There is no token revocation list, MFA or SSO.
- The feed address check resolves DNS before connecting; pinning the resolved address would close the remaining rebinding gap.
- Keep `CREDENTIAL_ENCRYPTION_KEY` backed up separately from the database. Without it, saved keys must be re-entered.

## Tests

```bash
# Everything (needs network once, to install pytest into the container)
docker compose run --rm --no-deps backend \
  sh -c "pip install --user -q -r requirements-dev.txt && python -m pytest"

# Or locally
cd soc-pro/backend && python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt && pytest
```

Tests use in-memory SQLite, run background work inline and replace provider and feed HTTP calls with
fakes, so they need no network, keys, PostgreSQL or Redis.

| File | Covers |
|---|---|
| `test_unit_normalization.py` | validation, canonical forms, defang/refang, timestamps |
| `test_unit_providers.py` | provider payload parsing, thresholds, verdict roll-up |
| `test_unit_feeds_reports.py` | feed parsers, report renderers |
| `test_api_auth_security.py` | login, rate limit, RBAC, users, credential encryption, audit |
| `test_api_indicators_alerts.py` | analysis, attribution, alert rules, workflow, search, notes, links |
| `test_api_feeds_cases_analytics.py` | ingestion, dedup, failure handling, cases, reports, dashboard numbers, HTTP clients |

## Configuration reference

Required: `POSTGRES_PASSWORD`, `REDIS_PASSWORD`, `SECRET_KEY` (32+ chars), `CREDENTIAL_ENCRYPTION_KEY`,
and for first start `INITIAL_ADMIN_EMAIL` / `INITIAL_ADMIN_PASSWORD`.

| Variable | Default | Meaning |
|---|---|---|
| `ENVIRONMENT` | `production` | Anything else enables `/api/docs` |
| `ACCESS_TOKEN_MINUTES` | 60 | JWT lifetime |
| `RATE_LIMIT_PER_MINUTE` / `AUTH_...` / `ANALYZE_...` | 240 / 10 / 30 | Rate limits |
| `VT_MALICIOUS_THRESHOLD` | 5 | Engines needed for "malicious" |
| `ABUSEIPDB_MALICIOUS_THRESHOLD` / `..._SUSPICIOUS_...` | 75 / 25 | Confidence cut-offs |
| `FEED_MAX_BYTES` / `FEED_MAX_INDICATORS` | 50 MB / 50,000 | Per-update caps |
| `REENRICH_AFTER_HOURS` / `REENRICH_BATCH` | 24 / 20 | Re-check cadence for submitted indicators |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM`, `SMTP_STARTTLS` | empty | Email delivery |
| `PUBLIC_URL` | `http://localhost:3000` | Used in email links and CORS |
| `FRONTEND_PORT` | 3000 | Host port for the UI |

Variables not listed in `docker-compose.yml` (for example `ACCESS_TOKEN_MINUTES`) need adding to its
`x-backend-env` block to take effect.

## Local development

```bash
# Backend (needs PostgreSQL and Redis; export the same variables as .env)
cd soc-pro/backend && pip install -r requirements-dev.txt
python -m app.seed
uvicorn app.main:app --reload
celery -A app.worker.celery_app worker --loglevel=INFO
celery -A app.worker.celery_app beat --loglevel=INFO

# Frontend
cd soc-pro/frontend && npm install
BACKEND_URL=http://localhost:8000 npm run dev
```

## Known limits and next steps

- Tables are created with `create_all`; add Alembic migrations before the schema needs to change in place.
- Feed ingestion processes rows one at a time in chunks of 500. It is fine for tens of thousands of
  indicators per update; bulk upserts would be the next step beyond that.
- The category and malware charts sample up to 50,000 flagged indicators in the selected window.
- The map's country bubbles use a built-in centroid table of about 80 countries; other countries appear in
  the table below the map only. Map tiles load from OpenStreetMap in the analyst's browser.
- Analytics queries run live; add caching or materialized views if the indicator table grows very large.
