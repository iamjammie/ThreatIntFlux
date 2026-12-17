// Offline/online behaviour, safe rendering and search, in jsdom (fast, no browser needed).
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const { JSDOM } = require("jsdom");
const { buildFixtureSite } = require("./helpers");

const site = buildFixtureSite();
const html = fs.readFileSync(site.html, "utf8");
const SECTIONS = ["overview", "briefing", "reports", "vulns", "iocs", "ioas", "actors", "attack", "foresight", "ransomware", "watch", "india", "social", "print", "sources", "settings"];

function load(url, fetchImpl, source = html) {
  const dom = new JSDOM(source, {
    url, runScripts: "dangerously", pretendToBeVisual: true,
    beforeParse(win) {
      win.fetch = fetchImpl || (() => Promise.reject(new Error("network disabled in test")));
      win.scrollTo = () => {};
      win.HTMLElement.prototype.scrollIntoView = () => {};
    },
  });
  return dom.window;
}
const settle = (ms = 50) => new Promise((r) => setTimeout(r, ms));

test("opened as a local file: embedded snapshot, offline explanation, no fetch", async () => {
  let fetched = 0;
  const win = load("file:///tmp/ThreatIntFlux.html", () => { fetched++; return Promise.reject(new Error("x")); });
  await settle();
  assert.equal(fetched, 0, "a local file must not try to reach a relative endpoint");
  assert.equal(win.__threatintflux.mode(), "offline");
  assert.match(win.document.body.textContent, /Opened as a local file/);
  assert.match(win.document.getElementById("fixture").textContent, /TEST FIXTURE DATA/);
  win.close();
});

test("every section renders and hostile content stays inert", async () => {
  const win = load("file:///tmp/ThreatIntFlux.html");
  await settle();
  for (const s of SECTIONS) {
    win.__threatintflux.go(s);
    const text = win.document.getElementById("main").textContent;
    assert.doesNotMatch(text, /could not be rendered/, `section ${s} failed to render`);
  }
  win.__threatintflux.go("reports");
  assert.match(win.document.getElementById("main").textContent, /<img src=x onerror="window.__pwned=1">Fixture hostile title/);
  win.__threatintflux.go("briefing");
  win.__threatintflux.go("vulns");
  win.__threatintflux.go("ransomware");
  assert.equal(win.__pwned, undefined, "injected script executed");
  assert.equal(win.document.querySelectorAll("img").length, 0, "markup from data became elements");
  assert.equal(win.document.querySelectorAll("script").length, 2);
  assert.equal(win.document.querySelectorAll("input[type=file]").length, 0, "settings left behind");
  for (const a of win.document.querySelectorAll("a[href]")) assert.match(a.href, /^https?:/, `unsafe link ${a.href}`);
  win.close();
});

test("hosted: a newer snapshot from the endpoint replaces the embedded one", async () => {
  const newer = { ...site.snapshot, generated_at: new Date(Date.now() + 60000).toISOString().slice(0, 19) + "+00:00" };
  const calls = [];
  const win = load("https://intel.example.org/ThreatIntFlux.html", (url, opts) => {
    calls.push([url, opts]);
    return Promise.resolve({ ok: true, json: () => Promise.resolve(newer) });
  });
  await settle();
  assert.equal(calls.length, 1);
  assert.match(calls[0][0], /^data\/latest\.json\?t=\d+$/);
  assert.equal(calls[0][1].credentials, "omit");
  assert.equal(win.__threatintflux.mode(), "live");
  assert.equal(win.__threatintflux.snapshot.generated_at, newer.generated_at);
  win.close();
});

test("hosted: endpoint failure falls back with an explanation", async () => {
  const win = load("https://intel.example.org/", () => Promise.resolve({ ok: false, status: 503 }));
  await settle();
  assert.equal(win.__threatintflux.mode(), "offline");
  assert.match(win.__threatintflux.endpointState().message, /could not be reached \(HTTP 503\)/);
  assert.match(win.document.getElementById("main").textContent, /Showing the embedded snapshot/);
  win.close();
});

test("hosted: data that is not a ThreatIntFlux snapshot is rejected", async () => {
  const win = load("https://intel.example.org/", () => Promise.resolve({ ok: true, json: () => Promise.resolve({ schema_version: "9", hacked: true }) }));
  await settle();
  assert.equal(win.__threatintflux.snapshot.generated_at, site.snapshot.generated_at);
  assert.match(win.__threatintflux.endpointState().message, /not a ThreatIntFlux snapshot/);
  win.close();
});

test("no embedded snapshot and no endpoint: honest empty state", async () => {
  const empty = html.replace(/<script type="application\/json" id="tif-snapshot">[\s\S]*?<\/script>/, '<script type="application/json" id="tif-snapshot">null</script>');
  const win = load("file:///tmp/empty.html", null, empty);
  await settle();
  assert.match(win.document.body.textContent, /No intelligence snapshot available/);
  win.close();
});

test("universal search finds KEV entries, groups, techniques and defanged IOCs", async () => {
  const win = load("file:///tmp/ThreatIntFlux.html");
  await settle();
  const groups = (q) => new Set(win.__threatintflux.searchAll(q).map((r) => r.group));
  assert.ok(groups("CVE-2099-1111").has("Exploited vulnerabilities"));
  assert.ok(groups("cozy bear").has("Threat groups"));
  assert.ok(groups("T1190").has("ATT&CK techniques"));
  const ioc = win.__threatintflux.searchAll("evil-fixture").find((r) => r.group.startsWith("Indicators"));
  assert.ok(ioc && !/https?:\/\//.test(ioc.label) && ioc.label.includes("[.]"));
  win.close();
});

test("the publisher refuses the hostile fixture outright (first line of defence)", () => {
  const { execFileSync } = require("node:child_process");
  const path = require("node:path");
  const { PUBLIC } = require("./helpers");
  const snap = path.join(site.dir, "snapshot.json");
  assert.throws(() => execFileSync(process.env.PYTHON || "python3", ["-m", "tifcollect", "validate", "--snapshot", snap, "--allow-fixture"],
    { cwd: path.join(PUBLIC, "collector"), stdio: "pipe" }));
});

test("ThreatIntFlux modules: IOAs, Foresight, ransomware, reports, STIX, local-edition warning", async () => {
  const win = load("file:///tmp/ThreatIntFlux.html");
  await settle();
  const main = () => win.document.getElementById("main").textContent;
  win.__threatintflux.go("ioas");
  assert.match(main(), /IOA-01/); assert.match(main(), /IOA-18/); assert.match(main(), /Observed in reporting/);
  win.__threatintflux.go("foresight");
  assert.match(main(), /CISA KEV additions per week/); assert.match(main(), /Fewer than three weeks|Trend on the last/);
  win.__threatintflux.go("ransomware");
  assert.match(main(), /fixturelocker/); assert.match(main(), /Claims naming India/);
  win.__threatintflux.go("print", { kind: "executive", days: 7 });
  assert.match(main(), /Executive threat brief/); assert.match(main(), /Recommended actions/); assert.match(main(), /IOA-16/);
  win.__threatintflux.go("print", { kind: "technical", days: 30 });
  assert.match(main(), /Technical threat report/); assert.match(main(), /CVE-2099-1111/);
  assert.match(main(), /Local edition/);
  assert.equal(win.__threatintflux.stixPattern("url", "hxxp[://]evil[.]example/a.bin"), "[url:value = 'http://evil.example/a.bin']");
  assert.equal(win.__threatintflux.stixPattern("domain", "a[.]b[.]example"), "[domain-name:value = 'a.b.example']");
  assert.equal(win.__threatintflux.stixPattern("sha256", "a".repeat(64)), "[file:hashes.'SHA-256' = '" + "a".repeat(64) + "']");
  assert.equal(win.__threatintflux.stixPattern("domain", "x'] OR [a"), "[domain-name:value = 'x\\'] OR [a']");
  win.close();
});
