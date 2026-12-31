/* Frontend contract smoke for debug CSS fixes and extended backend panels. */
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const root = path.resolve(__dirname, "..");
const html = fs.readFileSync(path.join(root, "web/index.html"), "utf8");
const css = fs.readFileSync(path.join(root, "web/css/style.css"), "utf8");
const app = fs.readFileSync(path.join(root, "web/js/app.js"), "utf8");
const features = fs.readFileSync(path.join(root, "web/js/features.js"), "utf8");
const panels = fs.readFileSync(path.join(root, "web/js/panels.js"), "utf8");

// 1. Debug UI regressions: 64-bit address width + preformatted stack/memory hex.
assert.match(css, /\.line\s+\.addr\s*\{[^}]*min-width:\s*152px/m,
  ".line .addr must allow 64-bit runtime addresses without overlapping bytes");
assert.match(css, /#stackHex\s*,\s*#memDump\s*\{[^}]*white-space:\s*pre/m,
  "#stackHex and #memDump must preserve line breaks and alignment");

// 2. Breakpoint polling must preserve exact focused input (cond vs ignore).
assert.ok(app.includes("focusField") && app.includes("setSelectionRange"),
  "renderBreakpoints must preserve focused field and cursor selection");

// 3. New UI panels and backend API bindings exist in HTML + JS.
for (const id of [
  "btnNativeTriage", "nativeModal", "btnNativeHeader", "btnNativeAnalyze", "btnNativeCompare",
  "hwmapSlots", "hwmapCorrBox", "btnHwmapCorrRun",
  "taskChip", "taskModal", "taskModalList",
  "btnHwPipeDiff", "pipeDiffModal", "btnPipeDiffSnap", "btnPipeDiffRun",
  "btnAgSkills", "skillsModal", "btnSkillsPlan", "skillsList",
  "fwKeyPath", "btnFwKeyBrowse", "btnFwKeyClear",
]) {
  assert.ok(html.includes(`id="${id}"`), `HTML missing element id="${id}"`);
}
assert.ok(html.includes('/static/js/panels.js'), "HTML must load /static/js/panels.js");

for (const endpoint of [
  "/api/static/native-header",
  "/api/static/native-analyze",
  "/api/static/native-compare",
  "/api/tasks",
  "/api/pipeline/diff",
  "/api/pipeline/state",
  "/api/agent/skills",
]) {
  assert.ok(panels.includes(endpoint), `panels.js missing backend endpoint ${endpoint}`);
}
assert.match(panels, /mode === "header"[\s\S]{0,260}NATIVE_UI\.analysis = null[\s\S]{0,160}NATIVE_UI\.comparison = null/,
  "header-only native triage must clear stale full-analysis and comparison results");
assert.match(panels, /const taskId = r\.task_id \|\| r\.id/,
  "task center must render lifecycle task_id returned by /api/tasks");
assert.match(panels, /const updated = r\.updated \|\| r\.updated_at/,
  "task center must render lifecycle updated timestamp");
assert.match(app, /String\(h\.kind \|\| ""\)\.toLowerCase\(\) === "ubifs"/,
  "firmware extraction must only attach the optional key path to UBIFS requests");
assert.match(app, /body\.key_path = keyPath/,
  "firmware UI must send the selected key file path without embedding key bytes");
for (const needle of [
  "/api/hwmap/correlate",
  "hwmap_slots",
  "chip_status",
  "unmatched_svd",
]) {
  assert.ok(features.includes(needle), `features.js missing SVD/DTB contract ${needle}`);
}

// 4. CSP safety: no inline event handlers in new HTML.
assert.ok(!/\son(click|change|input|keydown|submit)=/i.test(html),
  "HTML must remain CSP-clean with no inline event handlers");

console.log("PANELS UI SMOKE: PASS");
