/* Static smoke for the bounded evidence graph controls. */
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { spawnSync } = require("node:child_process");

const root = path.resolve(__dirname, "..");
const app = fs.readFileSync(path.join(root, "web", "js", "app.js"), "utf8");
const css = fs.readFileSync(path.join(root, "web", "css", "style.css"), "utf8");
const syntax = spawnSync(process.execPath, ["--check", path.join(root, "web", "js", "app.js")], { encoding: "utf8" });
assert.equal(syntax.status, 0, syntax.stderr || "app.js syntax check failed");
for (const needle of [
  "function hwEvidenceMatches",
  "data-evidence-filter=\"query\"",
  "data-evidence-filter=\"layer\"",
  "data-evidence-filter=\"provenance\"",
  "data-evidence-filter=\"minConfidence\"",
  "data-evidence-filter-clear",
  "data-evidence-expand",
  "data-evidence-edge-source",
  "data-evidence-zoom",
  "evidence-graph-stage",
  "function hwEvidenceEdgeDetail",
  "function hwEvidenceSelectEdge",
  "function fwHitValidation",
  "父级容器来源",
  "原始偏移",
  "未校验",
  "当前筛选",
  "服务端结果已截断",
]) assert.ok(app.includes(needle), `missing evidence UI contract: ${needle}`);
assert.ok(css.includes(".evidence-graph-filters"), "evidence filter styles missing");
assert.ok(css.includes(".evidence-edge-hit"), "evidence edge hit target styles missing");
assert.ok(css.includes(".fw-parent-source"), "firmware parent source styles missing");
assert.ok((app.match(/maxPerLayer = filter\.expanded \? 64 : 16/g) || []).length === 1,
  "expanded evidence graph cap must remain bounded");
assert.ok((app.match(/S\.hw\.evidenceFilter = \{ query: "", layer: "", provenance: "", minConfidence: "", expanded: false \};/g) || []).length >= 3,
  "evidence filter state must reset on open, sync, and close");
console.log("EVIDENCE UI SMOKE: PASS");
