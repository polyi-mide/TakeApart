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
  "hwSerialPort", "hwSerialBaud", "hwSerialUser", "hwSerialPass", "hwSerialDmesg",
  "btnHwSerialProbe", "hwSerialResult",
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
assert.ok(app.includes("/api/hw/serial-probe"), "hardware UI missing serial probe endpoint");
assert.match(app, /const seq = \+\+S\.hw\.serialSeq[\s\S]*if \(seq !== S\.hw\.serialSeq\) return;/,
  "serial probe must discard stale responses after hardware close or a newer request");
assert.match(app, /passEl\.value = ""[\s\S]*btn\.disabled = false/,
  "serial probe must clear the password and restore the button after completion");
assert.match(app, /finally \{[\s\S]*if \(seq === S\.hw\.serialSeq\) \{[\s\S]*passEl\.value = ""[\s\S]*btn\.disabled = false/,
  "a stale serial response must not clear a newer request's password field");
assert.match(app, /S\.hw\.serialSeq\s*=\s*\(S\.hw\.serialSeq\s*\|\|\s*0\)\s*\+\s*1[\s\S]*serialBtn\.disabled = false[\s\S]*serialBtn\.textContent = "只读采集"/,
  "closing hardware must invalidate serial work and re-enable the probe button");
assert.match(app, /async function hwClose\(\)[\s\S]*S\.hw\.serialSeq[\s\S]*await api\("\/api\/hw\/close"/,
  "serial work must be invalidated before waiting for the hardware close request");
assert.match(app, /async function hwClose\(\)[\s\S]*if \(S\.hw\.closeBusy\) return[\s\S]*closeBtn\.disabled = true[\s\S]*await api\("\/api\/hw\/close"[\s\S]*closeBtn\.disabled = false/,
  "duplicate hardware close clicks must share one backend close and restore the button");
assert.match(app, /const closeAbort = typeof AbortController[\s\S]*setTimeout\(\(\) => closeAbort\.abort\(\), 8_000\)[\s\S]*signal: closeAbort\?\.signal/,
  "hardware close must have a bounded frontend wait so the small window cannot hang forever");
assert.match(app, /\["#hwSerialPort", "#hwSerialUser", "#hwSerialPass"\][\s\S]*e\.key === "Enter"[\s\S]*hwSerialProbe\(\)/,
  "serial probe fields must support the expected Enter-to-submit desktop workflow");
assert.match(app, /async function hwClose\(\)[\s\S]*window\.taOnHwClosed\(\)[\s\S]*await api\("\/api\/hw\/close"/,
  "HWMAP cross-layer work must be invalidated before waiting for hardware close");
assert.match(app, /async function hwRenderDebug\(\)[\s\S]*const state = S\.hw\.state[\s\S]*const seq = \+\+S\.hw\.debugSeq[\s\S]*if \(state !== S\.hw\.state \|\| seq !== S\.hw\.debugSeq\) return;/,
  "stale hardware debug responses must not repopulate a closed or replaced board");
assert.match(app, /await hwLoadSvg\(st\.path, viewSeq\);[\s\S]*catch \(e\) \{[\s\S]*if \(openSeq !== S\.hw\.openSeq \|\| viewSeq !== S\.hw\.viewSeq\) return false;/,
  "stale SVG failures must not overwrite a newer hardware status line");
assert.match(app, /confirm_read_only:\s*true/,
  "serial probe must explicitly opt into the fixed read-only command set");
assert.match(panels, /mode === "header"[\s\S]{0,260}NATIVE_UI\.analysis = null[\s\S]{0,160}NATIVE_UI\.comparison = null/,
  "header-only native triage must clear stale full-analysis and comparison results");
assert.match(panels, /const taskId = r\.task_id \|\| r\.id/,
  "task center must render lifecycle task_id returned by /api/tasks");
assert.match(panels, /const updated = r\.updated \|\| r\.updated_at/,
  "task center must render lifecycle updated timestamp");
assert.match(panels, /let taskRequestSeq = 0[\s\S]*if \(requestSeq !== taskRequestSeq\) return;/,
  "task center must ignore stale responses after a newer refresh or close");
assert.match(panels, /let skillsRequestSeq = 0[\s\S]*if \(requestSeq !== skillsRequestSeq\) return;/,
  "offline skill planner must ignore stale responses after a newer query or close");
assert.match(features, /const HWMAP_UI = \{[\s\S]*requestSeq: 0 \}/,
  "hardware map UI must keep a request sequence for state and correlation calls");
assert.match(features, /async function refreshHwmapData\(preferTab\)[\s\S]*const requestSeq = \+\+HWMAP_UI\.requestSeq[\s\S]*if \(requestSeq !== HWMAP_UI\.requestSeq\) return false;/,
  "hardware map refresh must discard stale state or MMIO responses");
assert.match(features, /window\.taLoadHwmap = async function[\s\S]*const requestSeq = \+\+HWMAP_UI\.requestSeq[\s\S]*if \(requestSeq !== HWMAP_UI\.requestSeq\) return;/,
  "hardware map loading must not render a superseded target");
assert.match(features, /const runHwmapCorrelate = async[\s\S]*const requestSeq = \+\+HWMAP_UI\.requestSeq[\s\S]*if \(requestSeq !== HWMAP_UI\.requestSeq\) return;/,
  "SVD/DTB correlation must ignore a response after another map request");
assert.match(features, /btnHwmapApply\.addEventListener\("click", async[\s\S]*const requestSeq = \+\+HWMAP_UI\.requestSeq[\s\S]*refreshStaticAfterHwmap\(requestSeq\)[\s\S]*if \(requestSeq === HWMAP_UI\.requestSeq\) btnHwmapApply\.disabled = false;/,
  "hardware-map apply must ignore stale injection responses and button state");
assert.match(features, /window\.taOnStaticClosed = function \(\) \{[\s\S]*HWMAP_UI\.requestSeq \+= 1;/,
  "closing a static target must invalidate a pending hardware map load");
assert.match(features, /async function refreshStaticAfterHwmap\(requestSeq = HWMAP_UI\.requestSeq\)[\s\S]*return requestSeq === HWMAP_UI\.requestSeq;/,
  "hardware map static refresh must stop when its request is superseded");
assert.match(features, /\} catch \(e\) \{[\s\S]*if \(requestSeq !== HWMAP_UI\.requestSeq\) return;[\s\S]*加载失败：/,
  "stale hardware map failures must not overwrite the current modal");
assert.match(features, /finally \{[\s\S]*if \(requestSeq === HWMAP_UI\.requestSeq && btn\)/,
  "an old hardware map load must not re-enable a newer request's button");
assert.match(features, /const requestSeq = \+\+HWMAP_UI\.requestSeq;[\s\S]*api\("\/api\/hwmap\/close"[\s\S]*if \(requestSeq !== HWMAP_UI\.requestSeq\) return;/,
  "closing the hardware map must ignore a late close response");
assert.match(panels, /requestSeq: 0[\s\S]*if \(requestSeq !== NATIVE_UI\.requestSeq\) return;/,
  "native triage must ignore stale results after the target path changes");
assert.match(panels, /id === "nativeModal"[\s\S]*NATIVE_UI\.requestSeq \+= 1[\s\S]*setNativeBusy\(false\)/,
  "closing native triage must invalidate an in-flight result");
assert.match(panels, /nativePath\.addEventListener\("input"[\s\S]{0,420}NATIVE_UI\.requestSeq \+= 1/,
  "native triage must invalidate old results while editing its target path");
assert.match(panels, /let pipeOptionsSeq = 0[\s\S]*if \(requestSeq !== pipeOptionsSeq\) return;/,
  "pipeline diff option loading must ignore stale modal responses");
assert.match(panels, /let pipeRunSeq = 0[\s\S]*if \(requestSeq !== pipeRunSeq\) return;/,
  "pipeline diff results must ignore a run superseded by a newer run or close");
assert.match(panels, /async function openPipeDiffModal\(\)[\s\S]{0,600}classList\.contains\("hidden"\)\) return;/,
  "pipeline diff must not render after its modal was closed while loading");
assert.match(app, /taInvalidatePanelModal[\s\S]{0,220}closeModal\(id\)/,
  "global Escape must invalidate panel requests before hiding a modal");
assert.match(app, /let debugRequestSeq = 0[\s\S]*if \(requestSeq !== debugRequestSeq\) return null;/,
  "debug polling must ignore stale GDB state responses");
assert.match(app, /dbgDetailRetrySeq:\s*-1[\s\S]*dbgDetailRetryCount:\s*0/,
  "debug UI must keep a bounded retry budget for an initially empty stop snapshot");
assert.match(app, /const detailSig = \[[\s\S]*Array\.isArray\(st\.regs\) \? st\.regs\.length : -1[\s\S]*Array\.isArray\(st\.frames\) \? st\.frames\.length : -1/,
  "debug detail rendering must notice register/frame data becoming ready");
assert.match(app, /if \(st\.stopped && !st\.exited && \(!Array\.isArray\(st\.regs\) \|\| st\.regs\.length === 0\)\)[\s\S]*refreshDebug\(true\)/,
  "debug polling must retry a transient empty register snapshot");
assert.match(app, /function hwPipelineSourceSignature\(body\)[\s\S]*static: String\(S\.meta && S\.meta\.path/,
  "cross-layer results must bind to the current asset and static target signature");
assert.match(app, /const sourceSig = hwPipelineSourceSignature\(pbody\)[\s\S]*sourceSig === hwPipelineSourceSignature\(hwBuildPipelineBody\(\)\)/,
  "cross-layer completion must discard results when an input asset changed while running");
assert.match(app, /async function hwResumeSession\(sessionId\)[\s\S]*const resumeSeq = \(S\.hw\.resumeSeq \|\| 0\) \+ 1[\s\S]*if \(resumeSeq !== S\.hw\.resumeSeq\) return;/,
  "resuming a stored cross-layer session must ignore a late response after a newer session or board change");
assert.match(app, /async function hwLoadSessions\(\)[\s\S]*const toolSeq = \(S\.hw\.toolSeq \|\| 0\) \+ 1[\s\S]*if \(toolSeq !== S\.hw\.toolSeq\) return;/,
  "stored cross-layer session lists must ignore late responses after a board/tool change");
assert.match(app, /async function hwLoadExtensions\(\)[\s\S]*const toolSeq = \(S\.hw\.toolSeq \|\| 0\) \+ 1[\s\S]*if \(toolSeq !== S\.hw\.toolSeq\) return;/,
  "hardware extension lists must ignore late responses after a board/tool change");
assert.match(app, /async function hwRunExtension\(name\)[\s\S]*S\.hw\.state\.path !== path/,
  "extension evidence must stay bound to the board that started the request");
assert.match(app, /let openRequestSeq = 0[\s\S]*const requestSeq = \+\+openRequestSeq[\s\S]*pollOpenJob\(requestSeq\)/,
  "static opening must bind the Ghidra job to one request generation");
assert.match(app, /async function pollOpenJob\(requestSeq = openRequestSeq\)[\s\S]*if \(requestSeq !== openRequestSeq\) return false;/,
  "static job polling must discard a response after the target is closed");
assert.match(app, /async function staticClose\(silent = false, invalidate = true\)[\s\S]*if \(invalidate\) openRequestSeq \+= 1;/,
  "closing a static target must invalidate in-flight open requests");
assert.match(app, /resources: \{ last: null, busy: false, requestSeq: 0 \}[\s\S]*const requestSeq = \+\+S\.resources\.requestSeq[\s\S]*S\.resources\.busy = true[\s\S]*if \(requestSeq !== S\.resources\.requestSeq\) return;/,
  "resource telemetry must serialize refreshes and ignore stale responses");
assert.match(app, /async function releaseResources\(\)[\s\S]*finally \{[\s\S]*S\.resources\.busy = false;[\s\S]*await refreshResources\(\);/,
  "resource release must refresh after clearing its busy flag");
assert.match(app, /function openModal\(id\) \{[\s\S]*const el = \$\("#" \+ id\)[\s\S]*if \(el\) el\.classList\.remove\("hidden"\)/,
  "optional popup pages must tolerate a missing modal element");
assert.match(app, /el\.setAttribute\("role", "dialog"\)[\s\S]*el\.setAttribute\("aria-hidden", "false"\)/,
  "modal opening must expose a dialog role and visible accessibility state");
assert.match(app, /function closeModal\(id\)[\s\S]*el\.setAttribute\("aria-hidden", "true"\)[\s\S]*previous\.focus\(\)/,
  "modal closing must hide the dialog and restore keyboard focus");
assert.match(app, /let procRequestSeq = 0[\s\S]*async function loadProcs\(requestSeq = \+\+procRequestSeq\)[\s\S]*requestSeq !== procRequestSeq[\s\S]*attachModal/,
  "attach process list must discard a response after close or refresh");
assert.match(app, /let browseRequestSeq = 0[\s\S]*async function browseTo\(path, requestSeq = \+\+browseRequestSeq\)[\s\S]*requestSeq !== browseRequestSeq[\s\S]*browseModal/,
  "file browser must discard a response after navigation or close");
assert.match(panels, /document\.addEventListener\("keydown", \(e\) => \{[\s\S]*e\.key !== "Escape" \|\| e\.defaultPrevented\) return;/,
  "panel Escape handling must not close a second stacked modal after the global handler");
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

// 4. Newly surfaced backend capabilities (entries, stepi/nexti, emu/elf, model layers, MCP call, dir browse).
for (const id of [
  "paneEntries", "entryList", "entryCount",
  "btnDbgStepInI", "btnDbgStepOverI", "btnEmuInspect", "emuElfInfo",
  "btnFwDiffBrowseA", "btnFwDiffBrowseB",
  "btnHwCrossBrowseHwmap", "btnHwCrossBrowseFw", "btnHwCrossBrowseRoot", "btnHwCrossBrowseModel",
  "mdlPaneLayers", "mdlLayerFilter", "mdlLayerList", "mdlLayerCount",
  "btnMcpCallOpen", "mcpCallModal", "mcpCallServer", "mcpCallTool", "mcpCallArgs", "btnMcpCallRun", "mcpCallOut",
]) {
  assert.ok(html.includes(`id="${id}"`), `web/index.html missing id="${id}"`);
}
assert.match(app, /let entriesRequestSeq = 0[\s\S]*async function loadEntries\(\)[\s\S]*\/api\/static\/entries[\s\S]*requestSeq !== entriesRequestSeq/,
  "static entries view must discard stale responses on close or target switch");
assert.match(app, /\/api\/debug\/step\/stepi[\s\S]*\/api\/debug\/step\/nexti/,
  "debug transport must expose instruction-level stepi and nexti");
assert.match(app, /let emuInspectSeq = 0[\s\S]*async function emuInspectElf[\s\S]*\/api\/emu\/elf\?path=/,
  "emulator panel must inspect ELF headers via /api/emu/elf with stale-response protection");
assert.match(app, /browseMode === "dir"[\s\S]*browseCurrent/,
  "file browser must support selecting unpacked directories");
assert.match(panels, /let mcpCallSeq = 0[\s\S]*\/api\/mcp\/call[\s\S]*reqSeq !== mcpCallSeq/,
  "MCP tool modal must guard /api/mcp/call with request sequence invalidation");
assert.match(panels, /tool\.trusted_read_only[\s\S]*runBtn\.disabled = !ro/,
  "MCP tool modal must disable direct execution for non-read-only tools");

// 5. CSP safety: no inline event handlers in new HTML.
assert.ok(!/\son(click|change|input|keydown|submit)=/i.test(html),
  "HTML must remain CSP-clean with no inline event handlers");

console.log("PANELS UI SMOKE: PASS");
