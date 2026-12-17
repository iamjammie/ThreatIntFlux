// Real-browser checks: CSP enforced without violations, no network requests, responsive layout.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const { buildFixtureSite } = require("./helpers");

const CHROME = process.env.CHROME_PATH || ["/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser"].find((p) => fs.existsSync(p));
const SECTIONS = ["overview", "briefing", "reports", "vulns", "iocs", "ioas", "actors", "attack", "foresight", "ransomware", "watch", "india", "social", "print", "sources", "settings"];

test("ThreatIntFlux.html in headless Chrome", { skip: !CHROME && "no Chrome/Chromium found (set CHROME_PATH)" }, async (t) => {
  const puppeteer = require("puppeteer-core");
  const site = buildFixtureSite();
  const browser = await puppeteer.launch({ executablePath: CHROME, args: ["--no-sandbox", "--disable-gpu"] });
  try {
    for (const [width, height, label] of [[1440, 900, "desktop"], [768, 1024, "tablet"], [390, 844, "mobile"]]) {
      await t.test(label, async () => {
        const page = await browser.newPage();
        const problems = [], requests = [];
        page.on("console", (m) => { if (m.type() === "error" || /Content Security Policy/i.test(m.text())) problems.push(m.text()); });
        page.on("pageerror", (e) => problems.push(e.message));
        page.on("request", (r) => requests.push(r.url()));
        await page.setViewport({ width, height });
        await page.goto("file://" + site.html, { waitUntil: "load" });
        for (const s of SECTIONS) {
          await page.evaluate((x) => window.__threatintflux.go(x), s);
          const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
          assert.ok(overflow <= 1, `${label}/${s}: horizontal overflow ${overflow}px`);
          const failed = await page.evaluate(() => /could not be rendered/.test(document.getElementById("main").textContent));
          assert.equal(failed, false, `${label}/${s} failed to render`);
        }
        assert.equal(await page.evaluate(() => window.__pwned), undefined);
        assert.deepEqual(problems, [], "console errors / CSP violations");
        assert.deepEqual(requests.filter((u) => !u.startsWith("file://") && !u.startsWith("data:")), [], "unexpected network requests");
        await page.close();
      });
    }
  } finally {
    await browser.close();
  }
});
