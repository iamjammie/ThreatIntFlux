// Builds TEST FIXTURE sites with the real collector so the browser tests exercise the shipped template.
const { execFileSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const PUBLIC = path.resolve(__dirname, "..");
const PY = process.env.PYTHON || "python3";

function buildFixtureSite({ endpoint = "data/latest.json", mutate } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tl-e2e-"));
  const snapPath = path.join(dir, "snapshot.json");
  execFileSync(PY, [path.join(PUBLIC, "collector/tests/make_fixture_snapshot.py"), snapPath], { stdio: "pipe" });
  if (mutate) fs.writeFileSync(snapPath, JSON.stringify(mutate(JSON.parse(fs.readFileSync(snapPath, "utf8")))));
  const out = path.join(dir, "site");
  // Calls build_site directly, deliberately skipping the publish-time validation gate: the hostile
  // strings in the fixture would (correctly) be refused there. This tests the browser's own defences.
  const script = [
    "import json, sys, pathlib",
    "from tifcollect.publish import build_site",
    "root = pathlib.Path(sys.argv[1])",
    "snap = json.loads(pathlib.Path(sys.argv[2]).read_text())",
    "build_site(snap, (root / 'web/template.html').read_text(), json.loads((root / 'schema/snapshot.schema.json').read_text()), pathlib.Path(sys.argv[3]), sys.argv[4])",
  ].join("\n");
  execFileSync(PY, ["-c", script, PUBLIC, snapPath, out, endpoint], { cwd: path.join(PUBLIC, "collector"), stdio: "pipe" });
  return { dir, out, html: path.join(out, "ThreatIntFlux.html"), snapshot: JSON.parse(fs.readFileSync(snapPath, "utf8")) };
}

module.exports = { buildFixtureSite, PUBLIC };
