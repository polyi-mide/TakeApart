// Contract smoke for static open/close request invalidation.  This guards the
// close-while-Ghidra-starts regression without launching a worker or browser.
const fs = require("node:fs");
const path = require("node:path");
const root = path.resolve(__dirname, "..");
const app = fs.readFileSync(path.join(root, "web", "js", "app.js"), "utf8");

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
assertMatch(/openSeq:\s*0[\s\S]*async function openHardware\(path\)[\s\S]*const openSeq = \+\+S\.hw\.openSeq/,
  "hardware open must keep a request sequence");
assertMatch(/async function hwClose\(\)[\s\S]*S\.hw\.openSeq = \(S\.hw\.openSeq \|\| 0\) \+ 1/,
  "closing hardware must invalidate its pending open workflow");
assertMatch(/async function hwSyncState\(\)[\s\S]*if \(openSeq !== S\.hw\.openSeq\) return;/,
  "hardware state polling must ignore stale responses");

console.log("STATIC OPEN UI SMOKE: PASS");
