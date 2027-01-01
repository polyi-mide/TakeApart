// Contract smoke for model-workspace request invalidation.  It does not need
// a browser or a model fixture and guards the close-while-loading regression.
const fs = require("node:fs");
const path = require("node:path");
const root = path.resolve(__dirname, "..");
const model = fs.readFileSync(path.join(root, "web", "js", "model.js"), "utf8");

function assertMatch(re, message) {
  if (!re.test(model)) throw new Error(message);
}

assertMatch(/requestSeq:\s*0/, "model state must keep a request sequence");
assertMatch(/const requestSeq = \+\+MDL\.requestSeq[\s\S]*if \(requestSeq !== MDL\.requestSeq\) return;/,
  "model open must ignore stale responses");
assertMatch(/slow open\/hex\/strings response must not resurrect[\s\S]*MDL\.requestSeq \+= 1/,
  "model close must invalidate in-flight requests");
assertMatch(/async function mdlLoadHex\(offset, requestSeq = MDL\.requestSeq\)[\s\S]*MDL\.path !== path/,
  "model hex requests must be bound to the target path");
assertMatch(/async function mdlLoadHex\(offset, requestSeq = MDL\.requestSeq\)[\s\S]*encodeURIComponent\(path\)/,
  "model hex fetch must use its captured target path");
assertMatch(/async function mdlLoadStrings\(\)[\s\S]*const requestSeq = MDL\.requestSeq[\s\S]*MDL\.path !== path/,
  "model string requests must ignore stale responses");
assertMatch(/async function mdlLoadStrings\(\)[\s\S]*encodeURIComponent\(path\)/,
  "model string fetch must use its captured target path");
assertMatch(/async function mdlSelfTest\(\)[\s\S]*const requestSeq = MDL\.requestSeq[\s\S]*MDL\.path !== path/,
  "model self-test must ignore stale responses");
assertMatch(/async function mdlRun\(\)[\s\S]*const requestSeq = MDL\.requestSeq[\s\S]*MDL\.path !== path/,
  "model runner results must not update a different model");
assertMatch(/await mdlSaveRunCfg\(\);[\s\S]*if \(requestSeq !== MDL\.requestSeq \|\| MDL\.path !== path\) return;[\s\S]*\/api\/model\/run/,
  "model runner must not start after the target changes while saving config");
assertMatch(/await api\(`\/api\/model\/probe\?path=\$\{encodeURIComponent\(out\)\}`\);[\s\S]*if \(requestSeq !== MDL\.requestSeq \|\| MDL\.path !== src\) return;/,
  "model edit must stop before writing when the target changes during output probing");
assertMatch(/async function mdlOpen\(path\)[\s\S]*if \(MDL\.closePromise\) await MDL\.closePromise;/,
  "model open must wait for the page's initial close cleanup");
assertMatch(/mdlStringsInfo[\s\S]*const stringsBtn = \$\("#btnMdlStrings"\)[\s\S]*stringsBtn\.disabled = false;/,
  "model close/open must re-enable string scanning after a stale request");

assertMatch(/async function _mdlCloseImpl\(\)[\s\S]*\/api\/model\/stop[\s\S]*\/api\/model\/close/,
  "model close must stop a local runner before releasing model state");
assertMatch(/for \(const id of \["#mdlTensorList", "#mdlLayerList", "#mdlMetaList"\]\)/,
  "model close must cancel pending layer list render batches");
assertMatch(/function mdlRenderLayers\(\)[\s\S]*#mdlLayerList[\s\S]*function mdlSelectLayer\(/,
  "model workspace must render and inspect parsed operator/network layers");

console.log("MODEL UI SMOKE: PASS");
