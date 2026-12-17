# Source registry and verification notes

The machine-readable registry is `config/sources.json`. This file records how each endpoint was
verified (December 2026) and what to recheck. Endpoints change; re-verify against the publisher before
relying on a source operationally.

| Source | Endpoint basis | Auth | Licence / redistribution | Verified from this build environment |
|---|---|---|---|---|
| CISA KEV | `cisagov/kev-data` GitHub repo, the official CISA mirror, synchronised with cisa.gov within minutes per its README | None | CC0 | **Yes**: catalogue 2026.12.16, 1,850 entries |
| MITRE ATT&CK Enterprise | `mitre-attack/attack-stix-data` (official) | None | ATT&CK Terms of Use, attribution | **Yes**: v20.1, 706 techniques, 178 groups, 57 campaigns |
| FIRST EPSS | `api.first.org/data/v1/epss` per FIRST API docs | None | Free use | No (host blocked here); runs in Actions |
| NIST NVD | CVE API 2.0 `services.nvd.nist.gov/rest/json/cves/2.0` | Optional key | Public domain | No (blocked here) |
| GitHub Security Advisories | REST `GET /advisories` (global advisories) | `GITHUB_TOKEN` | CC BY 4.0 | No (blocked here); runs in Actions |
| abuse.ch Feodo Tracker | `feodotracker.abuse.ch/downloads/ipblocklist.json` | Auth-Key sent if configured | CC0 | No (blocked here) |
| abuse.ch ThreatFox | API `get_iocs` (POST, `Auth-Key` header) per ThreatFox API docs | Required | CC0 | No (needs key) |
| abuse.ch URLhaus | API `v1/urls/recent/` with `Auth-Key` header | Required | CC0 | No (needs key) |
| CISA advisories | `cisa.gov/cybersecurity-advisories/all.xml` (CISA subscribe page) | None | Public domain | No (blocked here) |
| NCSC UK | `ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml` (NCSC RSS page) | None | OGL v3 (check per item); link-only | No |
| CERT-EU | `cert.europa.eu/publications/security-advisories-rss` | None | link-only | No |
| CERT/CC | `kb.cert.org/vuls/atomfeed/` | None | link-only | No |
| CERT-In | No documented machine-readable feed found; set `CERTIN_FEED_URL` to a feed you have verified | — | — | Not collected until configured |
| abuse.ch MalwareBazaar | API `get_recent` (POST, `Auth-Key` header) per MalwareBazaar API docs; metadata only, samples never downloaded | Required | CC0 | No (needs key) |
| The Hacker News, BleepingComputer | Publisher RSS (carried over from ThreatIntFlux; recheck the URLs) | None | Publisher copyright; link-only, tier *trusted*, evidence *media report* | No |
| AlienVault OTX subscribed pulses | DirectConnect `GET /api/v1/pulses/subscribed`, `X-OTX-API-KEY` | Required | OTX Terms of Service | **Local companion only** |
| ransomware.live | API v2 `GET /recentvictims`, no authentication, rate limited, "personal use only" | None | Personal use | **Local companion only**; public site never shows it |
| Talos, Unit 42, Microsoft, Google TI, Securelist, ESET, FortiGuard, MSRC, Cisco PSIRT | Publisher RSS URLs (see registry) | None | Publisher copyright; link-only | No |

"No" means the endpoint has not been exercised by this code against the live service. The connector
follows the documented format and is covered by fixture tests; the first Actions run is the real test.

## Trust tiers

Every source has a tier (carried over from ThreatIntFlux) that travels with each report and indicator:
**verified** (government, CERT, standards body: actionable), **trusted** (established vendor or community:
corroborate before blocking at scale), **unverified** (claims such as leak-site listings: monitor only),
**untrusted** (failed validation or unknown provenance: excluded from briefings and reports).

## Public versus local-only sources

`"public": false` in the registry means the source's terms or content do not permit publishing. Those
sources are skipped by the hosted build and collected only by the local companion (`serve.py`), whose output
(`local-site/`) is marked `edition: "local"`. The publisher refuses any local-edition snapshot and any snapshot
containing leak-site victim names.

## Not yet integrated (planned)

Spamhaus (licence terms needed), GreyNoise (key; community API), CIRCL (MISP feeds / hashlookup),
MalwareBazaar metadata (Auth-Key), CVE.org (CVE Services / cvelistV5), MITRE CAPEC, vendor PSIRTs beyond
Microsoft and Cisco, NSA/FBI/ACSC/ENISA advisories, public TAXII/MISP feeds, and social sources. Each must
be verified against official documentation before a connector is written.
