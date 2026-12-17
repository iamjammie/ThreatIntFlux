# ThreatIntFlux

**The Edge Before Engagement.** A cyber threat intelligence fusion, monitoring and early-warning platform with
dedicated India coverage. It collects credible public intelligence every day, validates and correlates it,
and presents it as a shareable console that also works fully offline.

<!-- suite-nav:start -->
> **Part of the [iamjammie Hunt suite](https://iamjammie.github.io/FluxHunt/suite.html)** — open-source, offline-first security tooling and knowledge.
>
> 🧠 [Hunt-Sage](https://github.com/iamjammie/hunt-sage) (knowledge) · 🌊 [FluxHunt](https://github.com/iamjammie/FluxHunt) (wire) · 🖥️ [HostHunt](https://github.com/iamjammie/HostHunt) (box) · 📡 [HostVigil](https://github.com/iamjammie/HostVigil) (fleet) · 🔐 [ADHuntX](https://github.com/iamjammie/ADHuntX) (directory) · 🎯 [Sentinel Matrix](https://github.com/iamjammie/Sentinel-Matrix) (detection coverage) · 🧬 [TTP NEXUS](https://github.com/iamjammie/TTP-Nexus) (frameworks) · 🛡️ **ThreatIntFlux** (threat intel) · 🔦 [Photonwire](https://github.com/iamjammie/PhotonWire) (air gap) · 🛰️ [SPECTRA](https://github.com/iamjammie/SPECTRA---Space-Cyber-Framework) (space)
>
> [Suite hub](https://iamjammie.github.io/FluxHunt/suite.html) · [All projects](https://github.com/iamjammie)
<!-- suite-nav:end -->

## Three ways to use it

| | How | What you get |
|---|---|---|
| **Hosted** | https://iamjammie.github.io/ThreatIntFlux/ | Rebuilt every day at 06:15 IST by GitHub Actions from public sources |
| **Offline file** | Download `ThreatIntFlux.html` from the site and open it | The last snapshot, embedded. Works with no network; refreshes itself when online |
| **Local companion** | `python3 serve.py`, then http://127.0.0.1:8787/ | Live sync on your machine, including personal-use sources (your OTX pulses, ransomware.live) |

Plus **SOC Pro** (`soc-pro/`): an authenticated platform for IOC enrichment, alerting, investigations and
reporting (FastAPI, PostgreSQL, Redis, Celery, Next.js). See [docs/SOC-PRO.md](docs/SOC-PRO.md).

## Modules

| Module | What it shows |
|---|---|
| Overview | Database-derived metrics (unknown is shown as unavailable, never zero), KEV activity, vendors, trending topics, source contribution |
| Daily briefing | Evidence-based summary with daily, weekly and monthly views, intelligence gaps and references. Says so when there is nothing new |
| Threat reports | CERT, vendor, PSIRT and news reporting with trust tier, evidence type and corroboration across independent sources |
| Vulnerability radar | CISA KEV (confirmed exploitation) with EPSS and CVSS as supporting signals, never CVSS alone; STIX/CSV export |
| IOC explorer | Defanged indicators from abuse.ch (ThreatFox, URLhaus, MalwareBazaar metadata, Feodo); CSV, JSON and STIX 2.1 export |
| IOAs | 18 behaviours to hunt for, mapped to ATT&CK, with coverage from current reporting |
| Adversaries | MITRE ATT&CK groups and campaigns, relationship graphs, recent mentions (name matches, not attribution) |
| ATT&CK | Enterprise matrix in observed or reference mode, technique detail with mitigations, Navigator layer export |
| Foresight | Weekly trends with a 4-week least-squares projection and 95% band; technique momentum |
| Ransomware | Leak-site claims (unverified), aggregated by group, country and sector. Local companion only |
| Vendors & sectors, India Cyber Watch | Watchlist mentions, KEV by vendor, India-specific reporting and claims |
| Reports | Printable executive brief and technical report (save as PDF) |
| Sources & method | Source registry, health, trust tiers, evidence types and methodology |
| Settings | Local companion sync, snapshot import and export |

## Trust tiers

| Tier | Meaning | Use |
|---|---|---|
| **Verified** | Official government, CERT or standards body | Actionable |
| **Trusted** | Established vendor or community with editorial review | Corroborate before blocking at scale |
| **Unverified** | Claims without independent confirmation, such as leak-site listings | Monitor only |
| **Untrusted** | Failed validation or unknown provenance | Excluded from briefings and reports |

## Rules the code enforces

Every record names its source and carries the source's timestamps and the collection time. Publication dates
are never shown as attack dates. Unknown is shown as unknown, never zero. IP geolocation is never an
attacker's location, and nationality is never inferred. Indicators are defanged and never visited, resolved,
downloaded or executed. Feed content is hostile data. Markup is stripped, XML entity attacks are refused, and
the console runs under a hash-locked Content Security Policy. Test fixtures and local-edition data can never be
published. A failing source keeps its last-known-good data instead of being replaced by nothing.

## Set up the hosted site

1. **Settings → Pages → Build and deployment → Source: GitHub Actions.**
2. Optional secrets: `ABUSECH_AUTH_KEY` (free at https://auth.abuse.ch/; legacy `THREATFOX_KEY` and
   `MALWAREBAZAAR_KEY` also work) and `NVD_API_KEY`. Optional variable: `CERTIN_FEED_URL`.
3. **Actions → ThreatIntFlux publish → Run workflow.**

Full details: [docs/OPERATIONS.md](docs/OPERATIONS.md).

## Run locally

```bash
pip install -r collector/requirements.txt
cd collector && python -m tifcollect run       # public edition into site/
cd .. && python3 serve.py                      # local companion with live sync
```

## Tests

```bash
cd collector && pytest tests                   # collector, companion, hostile fixtures
cd e2e && npm install && npm test              # jsdom + headless Chrome, 16 sections x 3 viewports
cd soc-pro/backend && pytest                   # SOC Pro API
```

## Repository

```
collector/tifcollect/   engine: connectors, sanitising, extraction, pipeline, validation, publishing
collector/tests/        unit, integration and companion tests with labelled fixtures
config/                 source registry (trust tier, licence, public/local) and watchlists
schema/                 public snapshot JSON schema
web/template.html       the console (single file, no dependencies, works offline)
serve.py                local companion
e2e/                    browser tests
soc-pro/                SOC Pro backend, frontend and Docker Compose
docs/                   architecture, security, operations, sources, troubleshooting, SOC Pro, API
.github/workflows/      publish.yml (daily Pages build), ci.yml
```

## Limitations

- Most connectors follow each provider's documented format and are tested with fixtures, but they had not yet
  run against the live services when this release was built. The first `publish` run is that check; read the
  Sources tab afterwards.
- CERT-In has no documented machine-readable feed. Set `CERTIN_FEED_URL` once you have verified one.
- Severity is the source's rating, not an assessment of impact on your organisation. Actor names in reports
  are the source's attribution, and the console labels them that way.
- Leak-site data is the extortion groups' own claims. The console never fetches leaked content, and the public
  site never shows victim names.

## Licence

MIT. See `LICENSE`.
