# ThreatIntFlux architecture

ThreatIntFlux merges two earlier codebases: the original ThreatIntFlux offline console (trust tiers, IOAs,
Foresight, STIX export, local companion, OTX/MalwareBazaar/ransomware.live/news collectors) and the
ThreatLens platform (hardened daily pipeline, KEV/EPSS radar, ATT&CK knowledge, CERT/vendor feeds, SOC Pro).
The ThreatLens pipeline became the single engine; the ThreatIntFlux features were ported onto it.

ThreatIntFlux has two editions that share one intelligence model and one set of rules:

| | ThreatIntFlux Public | ThreatIntFlux SOC Pro |
|---|---|---|
| Audience | Anyone (shareable) | Authenticated SOC analysts |
| Runtime | Static files: `ThreatIntFlux.html` + `data/latest.json` | Docker Compose: FastAPI, PostgreSQL, Redis, Celery, Next.js |
| Collection | Daily GitHub Actions run of `collector` | Celery Beat + workers (`backend/app/worker.py`) |
| Data | Sanitized public sources only, defanged IOCs | Adds private enrichment, cases, notes, alerts |
| Status | Phase 1 (this release) | Phases 2-5 partially delivered (see the README's Status section) |

## Public edition data flow

```
            GitHub Actions (cron 00:45 UTC = 06:15 IST, or manual)
                                   │
   previous data/latest.json ──►  python -m tifcollect run
   (last-known-good)               │
                                   ├─ [06:00] discover: RSS/Atom from CERTs, vendors, PSIRTs
                                   ├─ [06:15] collect: CISA KEV, MITRE ATT&CK, abuse.ch, GHSA
                                   ├─ [06:30] normalise / validate / sanity minimums / dedupe
                                   ├─ [06:45] correlate / enrich: EPSS, NVD CVSS, CVE↔KEV, actor names, ATT&CK IDs
                                   ├─ [07:00] deterministic briefing + daily/weekly/monthly summaries
                                   └─ [07:15] schema + safety validation ─► atomic site build
                                                     │ (fails ⇒ nothing deployed; live site untouched)
                                                     ▼
                            GitHub Pages: index.html, ThreatIntFlux.html, data/*.json|csv|md
                                                     │
          Browser ◄── ThreatIntFlux.html (embedded snapshot, works offline) ── polls data/latest.json when online
```

The bracketed times mirror the spec's daily schedule. They run as ordered stages of one job, which
keeps the run atomic: a half-finished pipeline can never publish.

## Components

`collector/tifcollect/`

| Module | Responsibility |
|---|---|
| `net.py` | Only outbound HTTP path. HTTPS only, registry-allowlisted hosts, redirects re-checked, size caps, exponential backoff with `Retry-After`, per-host throttling, credential redaction. |
| `connectors.py` | One parser per source. Returns exactly what the source said; unknown fields stay `null`. |
| `sanitize.py` | Converts untrusted text to inert plain text, filters links to plain http(s), defangs IOCs. |
| `extract.py` | Deterministic extraction: CVE IDs, ATT&CK IDs validated against the reference, watchlist mentions, safe actor-name terms. |
| `pipeline.py` | Orchestration, last-known-good retention, deduplication, correlation, briefing, summaries, history. |
| `validate.py` | JSON-schema validation plus safety gates (no secrets, defanged IOCs, no markup, no fixture data). |
| `publish.py` | Builds the site atomically and computes the CSP hashes. |

`web/template.html` is the whole portal: HTML, CSS and vanilla JavaScript with no dependencies
and no external requests. Charts, the ATT&CK matrix and the relationship graph are drawn as SVG/DOM.

## Snapshot model

The contract between collector and portal is `schema/snapshot.schema.json` (JSON Schema 2020-12),
also published at `data/snapshot.schema.json`. Key rules encoded in it:

- Every report, KEV entry and IOC has `source_id`/`source_name`, the source's own timestamps, and
  `collected_at`. `incident_date` exists and is `null` unless a source states one.
- `overview.metrics[].value` is `null` with `status: "unavailable"` when its source was not collected.
- IOC values must not match an undefanged URL, IP or domain pattern.
- Text fields may not contain `<` or `>`.
- `generator.mode` distinguishes `deterministic`, `ai-assisted`, `test-fixture` and `demonstration`.

## Three ways to run it

| Mode | Command | Sources | Output |
|---|---|---|---|
| Hosted (GitHub Pages) | `publish.yml` workflow, daily | Public sources only | `site/` deployed to Pages; `edition: public` |
| Local companion | `python3 serve.py` | Public + personal-use sources (OTX, ransomware.live) | `local-site/` on 127.0.0.1; `edition: local`, never publishable |
| Offline file | open `ThreatIntFlux.html` | Embedded snapshot | Works with no network; imports other snapshots in Settings |

## Architectural decisions

**AD-9 One engine, two editions.** The original ThreatIntFlux collector is retired; its sources became
connectors in `tifcollect`. Personal-use sources are flagged `public: false` and the publisher refuses any
snapshot built with them, so licence boundaries are enforced in code rather than by convention.

**AD-10 No composite threat index.** The original console averaged item scores into a 0-100 index. The
merged console keeps severity, confidence (trust tier), recency and corroboration separate, as the spec requires.


**AD-1 Static public edition, no backend.** The public portal must open without Node.js, work offline and
be shareable as one file. It therefore embeds the snapshot and treats the hosted JSON as an optional
upgrade. A shared HTML file cannot run its own scheduled collector, so collection lives in GitHub Actions.

**AD-2 Collector is stdlib Python plus `defusedxml`.** Minimal supply-chain surface for a job that
handles hostile input daily. `defusedxml` is required because RSS is attacker-controllable XML.

**AD-3 Deterministic mode first.** No AI summarisation in phase 1. Text in the briefing is source titles
and source-supplied fields with attribution. An AI-assisted mode (phase 6) must keep this mode available
and validate every extracted claim against source text.

**AD-4 Link-only for copyrighted sources.** Vendor and most CERT feeds contribute title, link, dates and
extracted identifiers. Summaries are republished only for sources marked `redistribution: open`.

**AD-5 Last-known-good per source, not per run.** One failing feed should not erase another's data or
the whole site. Each section falls back to the previous snapshot independently and is marked `stale`.

**AD-6 Hash-based CSP instead of 'unsafe-inline'.** The single-file portal needs inline script and style;
the build computes their SHA-256 hashes so no other script can run, even if markup were injected.

**AD-7 ATT&CK is reference knowledge.** Group profiles, techniques and campaigns are MITRE's documented
history. "Observed" signals come only from collected reporting and are labelled as citation counts.

**AD-8 No inference of attribution or nationality.** Actor matches are name/alias mentions. Country
counts are mentions. IP geolocation is never shown as attacker location.

## SOC Pro (existing stack)

See `README.md` and `docs/api/soc-pro-openapi.json`. Phase 2 work connects the two editions: the SOC Pro
backend will ingest the same connectors into PostgreSQL (with Alembic migrations) and the public
publisher will become an export from that database, filtered to public-safe records.
