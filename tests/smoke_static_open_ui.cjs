// Contract smoke for static open/close request invalidation.  This guards the
// close-while-Ghidra-starts regression without launching a worker or browser.
const fs = require("node:fs");
const path = require("node:path");
const root = path.resolve(__dirname, "..");
const app = fs.readFileSync(path.join(root, "web", "js", "app.js"), "utf8");
const features = fs.readFileSync(path.join(root, "web", "js", "features.js"), "utf8");

function assertMatch(re, message) {
  if (!re.test(app)) throw new Error(message);
}

assertMatch(/let openRequestSeq = 0/, "static open must keep a request sequence");
assertMatch(/const requestSeq = \+\+openRequestSeq[\s\S]*pollOpenJob\(requestSeq\)/,
  "static open must pass its request sequence through the polling workflow");
assertMatch(/async function pollOpenJob\(requestSeq = openRequestSeq\)[\s\S]*if \(requestSeq !== openRequestSeq\) return false;/,
  "stale static job polls must be ignored");
assertMatch(/async function staticClose\(silent = false, invalidate = true\)[\s\S]*if \(invalidate\) openRequestSeq \+= 1;/,
  "closing a static target must invalidate its pending open workflow");
assertMatch(/async function onOpened\(meta, requestSeq = openRequestSeq\)[\s\S]*if \(requestSeq !== openRequestSeq\) return false;/,
  "stale static metadata must not resurrect the closed target");
assertMatch(/async function loadFunctions\(requestSeq = openRequestSeq\)[\s\S]*requestSeq !== openRequestSeq/,
  "late function-list responses must be dropped");
assertMatch(/async function loadImports\(requestSeq = openRequestSeq\)[\s\S]*requestSeq !== openRequestSeq/,
  "late import-list responses must be dropped");
assertMatch(/async function loadNames\(requestSeq = openRequestSeq\)[\s\S]*requestSeq !== openRequestSeq/,
  "late name-list responses must be dropped");
assertMatch(/let stringsRequestSeq = 0[\s\S]*async function loadStrings\(\)[\s\S]*const requestSeq = \+\+stringsRequestSeq[\s\S]*requestSeq !== stringsRequestSeq/,
  "late string-list responses must not poison the next static target");
assertMatch(/let staticViewEpoch = 0[\s\S]*function invalidateStaticPaneRequests\(\)[\s\S]*decompRequestSeq \+= 1[\s\S]*xrefRequestSeq \+= 1/,
  "static target changes must invalidate detail-pane requests");
assertMatch(/async function loadDecomp\(ea\)[\s\S]*const requestSeq = \+\+decompRequestSeq[\s\S]*requestSeq !== decompRequestSeq/,
  "late decompile responses must not replace a newer function");
assertMatch(/async function loadPseudo\(ea\)[\s\S]*const requestSeq = \+\+pseudoRequestSeq[\s\S]*requestSeq !== pseudoRequestSeq/,
  "late pseudo-C responses must not replace a newer function");
assertMatch(/async function readHex\(ea, size\)[\s\S]*const requestSeq = \+\+hexRequestSeq[\s\S]*requestSeq !== hexRequestSeq/,
  "late hex responses must not replace a newer address");
assertMatch(/async function toggleXrefs\(\)[\s\S]*const requestSeq = \+\+xrefRequestSeq[\s\S]*requestSeq !== xrefRequestSeq/,
  "late xref responses must not replace a newer selection");
assertMatch(/let disasmRequestSeq = 0[\s\S]*async function loadDisasmCtx\(ctx, opts = \{\}\)[\s\S]*const requestSeq = \+\+disasmRequestSeq[\s\S]*requestSeq !== disasmRequestSeq/,
  "late disassembly responses must not replace a newer function or address");
assertMatch(/const loaded = await loadDisasmCtx[\s\S]*if \(!loaded\) return;/,
  "function/address navigation must stop when its disassembly response is stale");
assertMatch(/async function doRename\(\)[\s\S]*const epoch = staticViewEpoch[\s\S]*const ea = S\.curEA[\s\S]*if \(epoch !== staticViewEpoch \|\| !S\.meta \|\| S\.meta\.path !== path \|\| S\.curEA !== ea\) return;/,
  "late rename responses must not refresh a replaced static target");
assertMatch(/async function doComment\(\)[\s\S]*const epoch = staticViewEpoch[\s\S]*const ea = S\.curEA[\s\S]*if \(epoch !== staticViewEpoch \|\| !S\.meta \|\| S\.meta\.path !== path \|\| S\.curEA !== ea\) return;/,
  "late comment responses must not refresh a replaced static target");
assertMatch(/openSeq:\s*0[\s\S]*async function openHardware\(path\)[\s\S]*const openSeq = \+\+S\.hw\.openSeq/,
  "hardware open must keep a request sequence");
assertMatch(/async function hwClose\(\)[\s\S]*S\.hw\.openSeq = \(S\.hw\.openSeq \|\| 0\) \+ 1/,
  "closing hardware must invalidate its pending open workflow");
assertMatch(/async function hwSyncState\(\)[\s\S]*if \(openSeq !== S\.hw\.openSeq\) return;/,
  "hardware state polling must ignore stale responses");
assertMatch(/viewSeq:\s*0[\s\S]*async function hwRenderAll\(st, openSeq = S\.hw\.openSeq, viewSeq = S\.hw\.viewSeq\)[\s\S]*viewSeq !== S\.hw\.viewSeq/,
  "hardware rendering must bind SVG/preview work to one view generation");
if (!/async function hwSwitchView\(viewId, afterSelect\)[\s\S]*const viewSeq = \+\+S\.hw\.viewSeq[\s\S]*if \(viewSeq !== S\.hw\.viewSeq\) return;/.test(features)) {
  throw new Error("rapid hardware view switches must drop the earlier response");
}
if (!/window\.taRenderCrossProbe = async function[\s\S]*crossProbeSeq[\s\S]*querySelectorAll\("\.hwxprobe"\)[\s\S]*S\.hw\.activeComp !== comp/.test(features)) {
  throw new Error("hardware cross-probe must drop stale locate results and avoid duplicate blocks");
}

console.log("STATIC OPEN UI SMOKE: PASS");
