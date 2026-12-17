# Troubleshooting

## Public edition

**The portal says "Opened as a local file".** Expected when you double-click a copy built with a relative
endpoint (the default for local builds). It still works offline. Build with an absolute endpoint
(`--endpoint https://…/data/latest.json`) for copies that should self-update.

**"The hosted endpoint could not be reached".** The device is offline, the Pages site is not deployed yet,
or a network filter blocks it. The embedded snapshot stays usable. Check `…/data/latest.json` in a browser.

**"Stale intelligence".** The snapshot is older than 36 hours. Check the latest workflow run in the Actions
tab; scheduled workflows are paused after 60 days without repository activity.

**A source shows Failed or Stale.** Open Sources & method for the error. `refused the request (HTTP 401/403)`
means a missing or invalid key; `HTTP 429` is rate limiting (it retries with backoff, then keeps last-known-good
data); `below the sanity minimum` means the source returned implausibly little and was ignored on purpose;
`egress … is blocked by the network policy` means the machine running the collector cannot reach that host.

**IOC explorer says not configured.** Set the `ABUSECH_AUTH_KEY` secret. abuse.ch has required an Auth-Key
for its APIs since 2025.

**EPSS or CVSS show "n/a".** EPSS or NVD were not reachable in that run. "n/a" is not a low score.

**ThreatFox export file.** The collector uses the documented ThreatFox API (`get_iocs`), not the export files,
whose names are only documented behind a login.

**Validation failed, nothing published.** The output lists each schema or safety error. Common causes:
a parser change that let markup through, or a credential value appearing in an error message.

**`python -m tifcollect` exits 75.** Another run holds `.tifcollect.lock` next to the output directory. Remove it
only if no run is active.

**Workflow fails at deploy with a Pages error.** Set Settings → Pages → Source to "GitHub Actions".

## SOC Pro

**Backend container restarts.** `SECRET_KEY` (32+ chars) and `CREDENTIAL_ENCRYPTION_KEY` (a Fernet key) are
required. `docker compose logs backend` shows which.

**Login works, then every call returns 401.** The token expired (`ACCESS_TOKEN_MINUTES`, default 60) or the
user was deactivated.

**Saved provider keys stopped working after a redeploy.** `CREDENTIAL_ENCRYPTION_KEY` changed. Restore the
original key or re-enter the API keys in Settings → Integrations.

**Feeds never run.** The `beat` and `worker` services must both be running; `docker compose ps`.

**Running the tests.** `cd soc-pro/backend && pip install -r requirements-dev.txt && pytest`;
`cd collector && pytest tests`; `cd e2e && npm install && npm test` (needs Chrome for the
browser test; set `CHROME_PATH` if it is not at `/usr/bin/google-chrome`).
