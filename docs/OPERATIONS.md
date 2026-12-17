# Operating ThreatIntFlux Public

## One-time setup (GitHub Pages)

1. Push this repository to GitHub.
2. **Settings → Pages → Build and deployment → Source: GitHub Actions.**
3. **Settings → Secrets and variables → Actions:**

   | Name | Kind | Needed for | Required? |
   |---|---|---|---|
   | `ABUSECH_AUTH_KEY` | Secret | ThreatFox, URLhaus, MalwareBazaar (and Feodo Tracker if it requires it). Legacy `THREATFOX_KEY` / `MALWAREBAZAAR_KEY` also work | Optional; without it the IOC explorer shows "not configured" |
   | `NVD_API_KEY` | Secret | Faster NVD CVSS lookups (otherwise 6.5 s between requests) | Optional |
   | `CERTIN_FEED_URL` | Variable | A CERT-In RSS/Atom URL you have verified | Optional |
   | `TIF_PUBLIC_BASE_URL` | Variable | Override the Pages URL (custom domain) | Optional |
   | `TIF_TIMEZONE` | Variable | Briefing date and display timezone (default `Asia/Kolkata`) | Optional |

   `GITHUB_TOKEN` is provided automatically and is used for GitHub Security Advisories.
   Get an abuse.ch key at https://auth.abuse.ch/ and an NVD key at https://nvd.nist.gov/developers/request-an-api-key.
4. **Actions → ThreatIntFlux publish → Run workflow.** The first run publishes the site at
   `https://iamjammie.github.io/ThreatIntFlux/`; the downloadable standalone file is at `…/ThreatIntFlux.html`.

From then on the workflow runs daily at 00:45 UTC (06:15 IST). GitHub can delay scheduled runs by
minutes to an hour at busy times. Note that GitHub disables schedules in repositories with no activity for
60 days; re-enable from the Actions tab if that happens.

## Local runs

```bash
cd collector
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python -m tifcollect run                                   # collect all enabled sources, build site
python -m tifcollect run --previous ../site/data/latest.json   # keep last-known-good from the previous local run
python -m tifcollect run --only cisa-kev,mitre-attack      # subset
python -m tifcollect validate --snapshot ../site/data/latest.json
python -m tifcollect build --snapshot snap.json --endpoint https://intel.example.org/data/latest.json
```

Open `site/ThreatIntFlux.html` directly in a browser to check it. Exit codes: `0` published,
`1` validation failed (nothing written), `75` another run holds the lock.

## Local companion (live sync on your machine)

```bash
pip install -r collector/requirements.txt
export ABUSECH_AUTH_KEY=... OTX_API_KEY=... NVD_API_KEY=... GITHUB_TOKEN=... CERTIN_FEED_URL=...
python3 serve.py            # open http://127.0.0.1:8787/ and press "Sync live intel" (Settings tab)
```

The companion collects everything the public build does plus the personal-use sources (your OTX pulses and
ransomware.live leak-site claims). Its output in `local-site/` is the *local edition*: it shows a warning
banner and the publisher refuses it, so it can never reach the public site. Legacy ThreatIntFlux key names
(`THREATFOX_KEY`, `MALWAREBAZAAR_KEY`, `OTX_KEY`, `NVD_KEY`) still work.

## Sharing the standalone file

`ThreatIntFlux.html` is self-contained. Email it, put it on a share or a USB stick. When the recipient is
online and the file was built with an absolute `--endpoint` (the workflow does this), it fetches the
newer published snapshot. Otherwise it shows the embedded snapshot and says so, with its date and a
stale warning after 36 hours.

## Adding or changing a source

1. Find the publisher's own documentation for the endpoint (not a third-party listing alone).
2. Add an entry to `config/sources.json` with licence and `redistribution`
   (`open`, `open_with_attribution` or `link_only`).
3. For RSS/Atom feeds `connector: "rss"` is enough. Other formats need a parser in `connectors.py`
   and a fixture-based test.
4. Run `python -m tifcollect run --only <id>` and check the Sources tab.

## Watchlists

`config/watchlists.json` holds vendor, product, sector, country and topic terms. Matches are
mentions only. Social/researcher accounts go in `social_accounts` (official RSS endpoints only).

## Monitoring

- Source health is visible in the portal (status bar and Sources tab) and in `data/latest.json`.
- A failed workflow opens or updates a GitHub issue titled "ThreatIntFlux public intelligence run failed".
- Each run uploads the snapshot as a workflow artifact kept for 90 days (history and rollback).

## Rollback

Download an earlier `snapshot-<run id>` artifact and rebuild:

```bash
python -m tifcollect build --snapshot snapshot.json --out ../site
```

then deploy `site` (or re-run the workflow with that snapshot committed as `--previous`).
