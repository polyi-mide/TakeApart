/* Static smoke for the bounded evidence graph controls. */
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { spawnSync } = require("node:child_process");

const root = path.resolve(__dirname, "..");
const app = fs.readFileSync(path.join(root, "web", "js", "app.js"), "utf8");
const html = fs.readFileSync(path.join(root, "web", "index.html"), "utf8");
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
  "function fwHitRow",
  "父级容器来源",
  "原始偏移",
  "未校验",
  "继续扫描",
  "当前筛选",
  "服务端结果已截断",
  "fw-child-meta",
  "Container extractors can provide an authoritative parent range",
  "const hintOffset = Number(hint.offset)",
  "function fwMergeExtractedImages",
  "const addedChildren = fwMergeExtractedImages(h, r.images)",
  "const extractButton = h.synthetic ? \"\"",
  "agShareFullResults",
  "function agIsLocalEndpoint",
  "const remoteOpenAI =",
  "允许远程模型接收完整工具结果",
  "ack_share_full_results",
  "delete keyInput.dataset.autofill",
  "btnAgTest",
  "function hwLoadSessions",
  "function hwResumeSession",
  "function hwLoadExtensions",
  "function hwRunExtension",
  "data-session-resume",
  "data-extension-run",
  "async function refreshTasks",
  "api(\"/api/tasks\")",
  "data-address-space-bar",
  "data-mmio-index-panel",
  "data-evidence-verify",
  "data-evidence-export",
  "data-as-verify",
  "confirm_side_effect",
  "async function _ensureBootToken",
]) assert.ok(app.includes(needle), `missing evidence UI contract: ${needle}`);
assert.ok(html.includes('id="taskChip"'), "unified task status chip missing");
assert.ok(app.includes("const uniqueNodes = new Map()"),
  "evidence graph must deduplicate hostile duplicate node IDs before rendering");
assert.ok(css.includes(".evidence-graph-filters"), "evidence filter styles missing");
assert.ok(css.includes(".evidence-edge-hit"), "evidence edge hit target styles missing");
assert.ok(css.includes(".fw-parent-source"), "firmware parent source styles missing");
assert.ok((app.match(/maxPerLayer = filter\.expanded \? 64 : 16/g) || []).length === 1,
  "expanded evidence graph cap must remain bounded");
assert.ok((app.match(/S\.hw\.evidenceFilter = \{ query: "", layer: "", provenance: "", verification: "", minConfidence: "", expanded: false \};/g) || []).length >= 3,
  "evidence filter state must reset on open, sync, and close");

// Execute the isolated firmware-tree helpers with small browser stubs. This
// checks that extractor-provided parent metadata wins over interval guessing
// and that synthetic child rows do not expose unsupported extraction actions.
const treeStart = app.indexOf("const FW_TREE_CONTAINERS");
const treeEnd = app.indexOf("async function runFwScan");
assert.ok(treeStart >= 0 && treeEnd > treeStart, "firmware tree section missing");
const treeContext = {
  S: { fwHits: [] },
  esc: (value) => String(value ?? ""),
  hx: (value) => "0x" + (Number(value) || 0).toString(16),
  fmtSize: (value) => String(Number(value) || 0),
};
vm.createContext(treeContext);
vm.runInContext(
  app.slice(treeStart, treeEnd) + "\nthis.__tree = { fwBuildHitTree, fwMergeExtractedImages };",
  treeContext,
);
const parent = { offset: 100, size: 1000, kind: "fit", label: "FIT" };
treeContext.S.fwHits = [parent];
assert.equal(treeContext.__tree.fwMergeExtractedImages(parent, [{
  name: "kernel", offset: 400, size: 128, path: "kernel.bin",
  parent: { kind: "fit", offset: 100, size: 1000 }, validation_status: "ok",
}]), 1, "extracted child should be merged once");
const treeHtml = treeContext.__tree.fwBuildHitTree(treeContext.S.fwHits, 2000);
assert.ok(treeHtml.includes("kernel") && treeHtml.includes("父级 FIT"),
  "explicit extractor parent should be rendered");
const childPos = treeHtml.indexOf("kernel");
const childEnd = treeHtml.indexOf("</div>", childPos);
assert.equal(treeHtml.slice(childPos, childEnd).includes('data-act="extract"'), false,
  "synthetic child must not expose unsupported extraction");
async function testResume(detail, accept, expected) {
  const calls = [];
  const errors = [];
  const context = {
    S: {hw: {}}, hwRenderCross() {},
    toast(msg, kind) { if (kind === "error") errors.push(msg); },
    confirm(msg) { calls.push(msg); return accept; },
    async api(url, opts) {
      if (!opts.body.allow_changed_inputs) throw {status: 409, payload: {detail}};
      return {restored: true};
    },
  };
  const src = app.slice(app.indexOf("async function hwResumeSession("), app.indexOf("async function hwLoadExtensions("));
  await vm.runInNewContext(src + "\nhwResumeSession('case')", context);
  assert.deepEqual(errors, []);
  assert.equal(calls.length, 1);
  assert.match(calls[0], expected);
  assert.equal(Boolean(context.S.hw.pipeline?.restored), accept);
}
(async () => {
  for (const accept of [false, true]) {
    await testResume({changed_inputs: [], sampled_inputs: ["large.img"]}, accept, /抽样.*large\.img/);
    await testResume({changed_inputs: ["small.bin"], sampled_inputs: []}, accept, /变化.*small\.bin/);
  }
  console.log("EVIDENCE UI SMOKE: PASS");
})().catch(error => { console.error(error); process.exitCode = 1; });
