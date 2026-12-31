import { spawn, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { maskPaths, restorePaths } from "./ui_mask.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const DOCS = path.join(ROOT, "docs");
// 浏览器路径只做探测，不写死；可用 TAKEAPART_BROWSER 指定
function resolveBrowser() {
  const env = process.env;
  const candidates = [
    env.TAKEAPART_BROWSER,
    env["ProgramFiles(x86)"] && path.join(env["ProgramFiles(x86)"], "Microsoft/Edge/Application/msedge.exe"),
    env.ProgramFiles && path.join(env.ProgramFiles, "Microsoft/Edge/Application/msedge.exe"),
    env.ProgramFiles && path.join(env.ProgramFiles, "Google/Chrome/Application/chrome.exe"),
    env.LOCALAPPDATA && path.join(env.LOCALAPPDATA, "Google/Chrome/Application/chrome.exe"),
  ].filter(Boolean);
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return "msedge.exe";
}
const EDGE = resolveBrowser();
function configuredPort(name, fallback) {
  const value = Number.parseInt(process.env[name] || "", 10);
  return Number.isInteger(value) && value >= 1024 && value <= 65535 ? value : fallback;
}
// Parallel UI suites can provide isolated CDP and service ports. Keep the
// historic defaults for the documented single-run command.
const PORT = configuredPort("TAKEAPART_HW_CDP_PORT", 9232);
const PORT_SRV = configuredPort("TAKEAPART_PORT", 8721);
const TOKEN = (() => { try { return fs.readFileSync(path.join(ROOT, "data", "session.token"), "utf8").trim(); } catch { return ""; } })();
const URL = `http://127.0.0.1:${PORT_SRV}/?v=${Date.now()}&token=${encodeURIComponent(TOKEN)}`;
// Altium 样本目录：默认探 %TEMP%\altium2kicad\Tests，可用 TAKEAPART_HW_SAMPLES 指定
const HW_DIR = process.env.TAKEAPART_HW_SAMPLES
  || path.join(os.tmpdir(), "altium2kicad", "Tests");
const PCB = path.join(HW_DIR, "via2.PcbDoc");
const SCH = path.join(HW_DIR, "vias.SchDoc");
if (!fs.existsSync(PCB) || !fs.existsSync(SCH)) {
  console.log(`[skip] 未找到 Altium 样本：${HW_DIR}（可用 TAKEAPART_HW_SAMPLES 指定）`);
  process.exit(0);
}
const PROFILE = fs.mkdtempSync(path.join(os.tmpdir(), "takeapart_hw_edge_"));
const CROSS_TMP = fs.mkdtempSync(path.join(os.tmpdir(), "takeapart_hw_cross_"));
// 截图会进入公开的 README：拍之前把本机路径换成相对写法（见 ui_mask.mjs）
const SHOT_MASKS = [[ROOT, "TakeApart"], [path.dirname(ROOT), ".."], [HW_DIR, "samples\\hw"]];

fs.mkdirSync(DOCS, { recursive: true });

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// 上次异常退出可能留下无头 Edge 占着调试端口，新实例就绑不上端口、CDP 会连到旧页面
function killStaleEdge() {
  if (process.platform !== "win32") return;
  try {
    spawnSync("powershell", ["-NoProfile", "-Command",
      `Get-CimInstance Win32_Process -Filter "Name='msedge.exe' OR Name='chrome.exe'" | Where-Object { $_.CommandLine -like '*takeapart_hw_edge_*' -or $_.CommandLine -like '*--remote-debugging-port=${PORT}*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }`,
    ], { stdio: "ignore" });
  } catch { /* ignore */ }
}
killStaleEdge();

const edge = spawn(EDGE, [
  "--headless=new",
  `--remote-debugging-port=${PORT}`,
  `--user-data-dir=${PROFILE}`,
  "--window-size=1600,1000",
  "--disable-features=CalculateNativeWinOcclusion",
  "--disable-backgrounding-occluded-windows",
  "--no-first-run",
  "--no-default-browser-check",
  "about:blank",
], { stdio: "ignore" });

let ws, msgId = 0;
const pending = new Map();
const errors = [];

function send(method, params = {}) {
  return new Promise((resolve, reject) => {
    const id = ++msgId;
    pending.set(id, { resolve, reject });
    ws.send(JSON.stringify({ id, method, params }));
  });
}
async function evaluate(expr) {
  const r = await send("Runtime.evaluate", { expression: expr, awaitPromise: true, returnByValue: true });
  if (r.exceptionDetails) throw new Error("JS exception: " + JSON.stringify(r.exceptionDetails).slice(0, 600));
  return r.result?.value;
}
async function waitFor(expr, timeout = 30000, label = expr) {
  const t0 = Date.now();
  while (Date.now() - t0 < timeout) {
    try { if (await evaluate(expr)) return true; } catch { /* retry */ }
    await sleep(250);
  }
  throw new Error("timeout waiting: " + label);
}
async function shot(name) {
  await maskPaths(evaluate, SHOT_MASKS);
  const r = await send("Page.captureScreenshot", { format: "png" });
  await restorePaths(evaluate);
  const file = path.join(DOCS, name);
  fs.writeFileSync(file, Buffer.from(r.data, "base64"));
  console.log("screenshot:", file);
}

async function main() {
  const isUsablePage = (t) => t && t.type === "page" &&
    !/^(?:edge|chrome|devtools):/i.test(String(t.url || ""));
  let list;
  for (let i = 0; i < 50; i++) {
    try {
      const res = await fetch(`http://127.0.0.1:${PORT}/json/list`);
      list = await res.json();
      if (list.some(isUsablePage)) break;
    } catch { /* not up */ }
    await sleep(300);
  }
  const target = (list || []).find(isUsablePage);
  if (!target) throw new Error("edge CDP target not found");

  ws = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });
  ws.onmessage = (ev) => {
    const msg = JSON.parse(ev.data);
    if (msg.id && pending.has(msg.id)) {
      const { resolve, reject } = pending.get(msg.id);
      pending.delete(msg.id);
      msg.error ? reject(new Error(msg.error.message)) : resolve(msg.result);
    } else if (msg.method === "Runtime.exceptionThrown") {
      errors.push("exception: " + (msg.params?.exceptionDetails?.text || "?"));
    } else if (msg.method === "Runtime.consoleAPICalled" && msg.params?.type === "error") {
      errors.push("console.error: " + msg.params.args.map((a) => a.value ?? a.description).join(" "));
    } else if (msg.method === "Log.entryAdded" && msg.params?.entry?.level === "error") {
      const e = msg.params.entry;
      errors.push("log: " + e.text + (e.url ? " @ " + e.url : ""));
    }
  };

  await send("Page.enable");
  await send("Runtime.enable");
  await send("Log.enable");
  await send("Network.enable");
  await send("Network.setCacheDisabled", { cacheDisabled: true });
  await send("Emulation.setDeviceMetricsOverride", { width: 1600, height: 1000, deviceScaleFactor: 1, mobile: false });

  // 清空服务端硬件状态，保证从初始态进入
  await fetch(`http://127.0.0.1:${PORT_SRV}/api/hw/close`, { method: "POST", headers: { "X-TakeApart-Token": TOKEN } }).catch(() => {});
  await send("Page.navigate", { url: URL });
  await sleep(1200);
  await waitFor(`document.querySelector('#wsHardware') !== null`, 20000, "index loaded");
  console.log("[1] index loaded; nav:", await evaluate(`[...document.querySelectorAll('#wsbar button')].map(b => b.textContent.trim()).join(' / ')`));

  console.log("[2] top open routes PcbDoc to hardware workspace");
  await evaluate(`(() => {
    const el = document.querySelector('#filePath');
    el.value = ${JSON.stringify(PCB)};
    document.querySelector('#btnOpen').click();
    return true;
  })()`);
  await waitFor(`document.querySelector('#wsHardware').classList.contains('active')`, 20000, "hardware workspace active");
  await waitFor(`(document.querySelector('#hwKindChip').textContent || '').includes('PCB')`, 30000, "pcb parsed");
  await waitFor(`document.querySelector('#hwViewport svg') !== null`, 30000, "pcb svg");
  const pcb = await evaluate(`({
    chip: document.querySelector('#hwKindChip').textContent.trim(),
    summary: document.querySelector('#hwSummary').textContent.trim(),
    layers: document.querySelectorAll('#hwLayers .hwlayerrow').length,
    comps: document.querySelectorAll('#hwComps .hwitem').length,
    nets: document.querySelectorAll('#hwNets .hwitem').length,
    stats: (document.querySelector('#hwStats').textContent || '').replace(/\\s+/g, ' ').trim(),
    svgPaths: document.querySelectorAll('#hwViewport svg path').length,
    svgPads: document.querySelectorAll('#hwViewport svg [data-comp]').length,
    zoom: document.querySelector('#btnHwZoomReset').textContent.trim()
  })`);
  console.log("    pcb:", JSON.stringify(pcb));
  if (pcb.layers < 3 || pcb.comps < 1 || pcb.nets < 1) throw new Error("pcb sidebar data incomplete");
  if (!pcb.svgPaths) throw new Error("pcb svg has no paths");
  if (!pcb.summary.includes("mm") && !pcb.summary.includes("板框")) throw new Error("pcb summary unexpected: " + pcb.summary);
  await shot("ui_hw_pcb.png");

  console.log("[3] layer toggle / zoom");
  const layerId = await evaluate(`(() => {
    const row = [...document.querySelectorAll('#hwLayers .hwlayerrow')].find(r => Number(r.querySelector('.lcount').textContent) > 0);
    if (!row) return null;
    const id = row.dataset.hwLayer;
    row.querySelector('input[type=checkbox]').click();
    return id;
  })()`);
  if (layerId == null) throw new Error("no non-empty layer row");
  const hidden = await evaluate(`(() => {
    const g = document.querySelector('#hwViewport svg g[data-layer="${layerId}"]');
    return g ? g.style.display : 'missing';
  })()`);
  if (hidden !== "none") throw new Error("layer toggle did not hide layer " + layerId + " => " + hidden);
  await evaluate(`document.querySelector('#hwLayers .hwlayerrow[data-hw-layer="${layerId}"] input[type=checkbox]').click()`);
  await evaluate(`document.querySelector('#btnHwZoomIn').click()`);
  const zoomed = await evaluate(`document.querySelector('#hwViewport').style.width`);
  if (zoomed !== "125%") throw new Error("zoom in unexpected width: " + zoomed);
  await evaluate(`document.querySelector('#btnHwFit').click()`);
  console.log("    layer hidden/restored:", layerId, "| zoom width:", zoomed);

  console.log("[4] component + net highlight");
  const compName = await evaluate(`(() => {
    const row = document.querySelector('#hwComps .hwitem');
    if (!row) return null;
    row.click();
    return row.dataset.hwComp;
  })()`);
  if (!compName) throw new Error("no component row to click");
  await sleep(300);
  const compHl = await evaluate(`({
    sel: (document.querySelector('#hwSelection').textContent || '').replace(/\\s+/g, ' ').trim(),
    hl: document.querySelectorAll('#hwViewport svg .hwhl').length,
    dim: document.querySelector('#hwViewport svg').classList.contains('hwdim')
  })`);
  if (!compHl.hl || !compHl.dim || !compHl.sel.includes(compName)) throw new Error("component highlight failed: " + JSON.stringify(compHl));
  console.log("    comp:", compName, "|", compHl.sel.slice(0, 80), "| hl:", compHl.hl);

  const netName = await evaluate(`(() => {
    const row = document.querySelector('#hwNets .hwitem');
    if (!row) return null;
    row.click();
    return row.dataset.hwNet;
  })()`);
  if (!netName) throw new Error("no net row to click");
  await sleep(300);
  const netHl = await evaluate(`({
    sel: (document.querySelector('#hwSelection').textContent || '').replace(/\\s+/g, ' ').trim(),
    hl: document.querySelectorAll('#hwViewport svg .hwhl').length
  })`);
  if (!netHl.hl || !netHl.sel.includes(netName)) throw new Error("net highlight failed: " + JSON.stringify(netHl));
  console.log("    net:", netName, "|", netHl.sel.slice(0, 80), "| hl:", netHl.hl);
  await shot("ui_hw_pcb_net.png");

  console.log("[4b] audit tab explains schematic-only requirement on PCB");
  await evaluate(`document.querySelector('#hwTabs button[data-hwtab="audit"]').click()`);
  await waitFor(`document.querySelector('#hwPaneAudit').classList.contains('active') && /网表.*原理图.*PCB/.test(document.querySelector('#hwAudit .panehint')?.textContent || '')`, 8000, "pcb audit hint");
  console.log("    pcb audit hint ok");

  console.log("[4c] hidden annotation toggle on PCB");
  const hiddenText = await evaluate(`(() => {
    const btn = document.querySelector('#btnHwHiddenText');
    const svg = document.querySelector('#hwViewport svg');
    if (!btn || !svg) return { ok: false, reason: 'missing btn/svg' };
    const hidden = [...svg.querySelectorAll('text.hwhidden')];
    const before = hidden.length ? getComputedStyle(hidden[0]).display : '';
    btn.click();
    const on = svg.classList.contains('hwshowhidden') && btn.classList.contains('on');
    const after = hidden.length ? getComputedStyle(hidden[0]).display : '';
    btn.click();
    const off = !svg.classList.contains('hwshowhidden');
    return { ok: !btn.classList.contains('hidden') && hidden.length > 0 && before === 'none'
             && after !== 'none' && on && off, hidden: hidden.length, before, after, on, off };
  })()`);
  console.log("    hidden-text toggle:", JSON.stringify(hiddenText));
  if (!hiddenText.ok) throw new Error("hidden annotation toggle failed: " + JSON.stringify(hiddenText));

  console.log("[5] open SchDoc via hardware workspace");
  await evaluate(`(() => {
    document.querySelector('#hwPath').value = ${JSON.stringify(SCH)};
    document.querySelector('#btnHwOpen').click();
    return true;
  })()`);
  await waitFor(`(document.querySelector('#hwKindChip').textContent || '').includes('原理图')`, 30000, "sch parsed");
  await waitFor(`document.querySelector('#hwViewport svg') !== null`, 30000, "sch svg");
  const sch = await evaluate(`({
    chip: document.querySelector('#hwKindChip').textContent.trim(),
    summary: document.querySelector('#hwSummary').textContent.trim(),
    comps: document.querySelectorAll('#hwComps .hwitem').length,
    text: (document.querySelector('#hwViewport svg').textContent || '').replace(/\\s+/g, ' ').trim(),
    paths: document.querySelectorAll('#hwViewport svg path').length
  })`);
  console.log("    sch:", JSON.stringify(sch));
  if (sch.comps < 5) throw new Error("sch component rows incomplete");
  for (const q of ["Q1", "Q2", "Q3", "Q4", "Q5"]) if (!sch.text.includes(q)) throw new Error("sch svg missing " + q);
  await evaluate(`document.querySelector('#hwTabs button[data-hwtab="comps"]').click()`);
  await evaluate(`(() => {
    const row = [...document.querySelectorAll('#hwComps .hwitem')].find(r => r.dataset.hwComp === 'Q3');
    if (row) row.click();
  })()`);
  await sleep(300);
  const schHl = await evaluate(`({
    sel: (document.querySelector('#hwSelection').textContent || '').replace(/\\s+/g, ' ').trim(),
    hl: document.querySelectorAll('#hwViewport svg .hwhl').length
  })`);
  if (!schHl.sel.includes("Q3") || !schHl.hl) throw new Error("sch component highlight failed: " + JSON.stringify(schHl));
  console.log("    Q3:", schHl.sel.slice(0, 120), "| hl:", schHl.hl);
  await shot("ui_hw_sch.png");

  console.log("[5a] schematic audit tab + report export");
  await evaluate(`document.querySelector('#hwTabs button[data-hwtab="audit"]').click()`);
  await waitFor(`document.querySelector('#hwPaneAudit').classList.contains('active') && (document.querySelector('#hwAuditSummary').textContent || '').includes('高危')`, 15000, "audit summary");
  const audit = await evaluate(`({
    summary: document.querySelector('#hwAuditSummary').textContent.trim(),
    text: document.querySelector('#hwAudit').textContent.replace(/\\s+/g, ' ').trim().slice(0, 240),
    exportBtn: !!document.querySelector('#btnHwAuditExport'),
    refreshBtn: !!document.querySelector('#btnHwAuditRun')
  })`);
  console.log("    audit:", JSON.stringify(audit));
  if (!audit.exportBtn || !audit.refreshBtn) throw new Error("audit controls missing");
  if (!audit.summary.includes("网络")) throw new Error("audit summary unexpected: " + audit.summary);
  const mdRes = await fetch(`http://127.0.0.1:${PORT_SRV}/api/hw/audit.md`, { headers: { "X-TakeApart-Token": TOKEN } });
  const mdText = await mdRes.text();
  if (!mdRes.ok || !mdText.includes("原理图安全审查报告")) throw new Error("audit markdown export failed: " + mdRes.status);
  console.log("    audit report chars:", mdText.length);

  console.log("[5b] cross tab: board + firmware link analysis");
  const crossFw = path.join(CROSS_TMP, "demo_fw.bin");
  fs.writeFileSync(crossFw, Buffer.concat([
    Buffer.alloc(128),
    Buffer.from("STM32F103C8T6 boot\0W25Q64JVSSIQ\0U-Boot 2023.10\0IWDG\0timeout-sec=30\0", "latin1"),
    Buffer.alloc(256, 0xff),
  ]));
  await evaluate(`document.querySelector('#hwTabs button[data-hwtab="cross"]').click()`);
  await waitFor(`document.querySelector('#hwPaneCross').classList.contains('active')`, 5000, "cross pane");
  await evaluate(`(() => {
    document.querySelector('#hwCrossFw').value = ${JSON.stringify(crossFw)};
    document.querySelector('#hwCrossRoot').value = "";
    document.querySelector('#btnHwCrossRun').click();
    return true;
  })()`);
  await waitFor(`(document.querySelector('#hwCrossSummary').textContent || '').includes('高危')`, 20000, "cross summary");
  const cross = await evaluate(`({
    summary: document.querySelector('#hwCrossSummary').textContent.trim(),
    textFull: document.querySelector('#hwCross').textContent.replace(/\\s+/g, ' ').trim(),
    hasThreat: (document.querySelector('#hwCross').textContent || '').includes('硬件威胁假设（含看门狗）'),
    hasExport: !!document.querySelector('#btnHwCrossExport'),
    hasRun: !!document.querySelector('#btnHwCrossRun')
  })`);
  cross.text = cross.textFull.slice(0, 400);
  console.log("    cross:", JSON.stringify(cross));
  if (!cross.hasExport || !cross.hasRun) throw new Error("cross controls missing");
  if (!cross.textFull.includes("STM32F1")) throw new Error("cross result missing firmware chip hint: " + cross.text.slice(0, 200));
  if (!cross.textFull.includes("U-Boot")) throw new Error("cross result missing firmware marker: " + cross.text.slice(0, 200));
  if (!cross.hasThreat) throw new Error("cross result missing watchdog threat section");
  const crossApi = await fetch(`http://127.0.0.1:${PORT_SRV}/api/hw/cross`, {
    method: "POST",
    headers: { "X-TakeApart-Token": TOKEN, "Content-Type": "application/json" },
    body: JSON.stringify({ firmware: crossFw, rootfs: "" }),
  });
  const crossJson = await crossApi.json();
  if (!crossApi.ok || !crossJson.firmware || !(crossJson.hints || []).length) {
    throw new Error("cross API failed: " + crossApi.status + " " + JSON.stringify(crossJson).slice(0, 200));
  }
  if (!crossJson.surface || !crossJson.evidence || !Array.isArray(crossJson.mapping) || !Array.isArray(crossJson.next_steps)) {
    throw new Error("cross API missing surface/evidence/mapping/next_steps: " + JSON.stringify(crossJson).slice(0, 300));
  }
  if (!crossJson.threats || !crossJson.threats.watchdog || !crossJson.threats.watchdog.fw_present
      || !(crossJson.threats.hypotheses || []).length) {
    throw new Error("cross API missing watchdog threats: " + JSON.stringify(crossJson.threats || {}).slice(0, 300));
  }
  const crossMd = await fetch(`http://127.0.0.1:${PORT_SRV}/api/hw/cross.md?firmware=${encodeURIComponent(crossFw)}`, {
    headers: { "X-TakeApart-Token": TOKEN },
  });
  const crossMdText = await crossMd.text();
  if (!crossMd.ok || !crossMdText.includes("软硬联动分析报告")) throw new Error("cross markdown export failed: " + crossMd.status);
  if (!crossMdText.includes("## 硬件威胁假设（含看门狗）")) throw new Error("cross markdown missing threat section");
  console.log("    cross hints:", crossJson.hints.map((h) => h.kind + ":" + h.model).join(", "), "| md chars:", crossMdText.length);

  console.log("[6] stats tab + MCP/REA card");
  await evaluate(`document.querySelector('#hwTabs button[data-hwtab="stats"]').click()`);
  await waitFor(`document.querySelector('#hwPaneStats').classList.contains('active') && document.querySelectorAll('#hwStats .hsrow').length > 3`, 5000, "stats rows");
  const statsN = await evaluate(`document.querySelectorAll('#hwStats .hsrow').length`);
  console.log("    stats rows:", statsN);

  await evaluate(`document.querySelector('#wsbar button[data-ws="agent"]').click()`);
  await waitFor(`document.querySelector('#wsAgent').classList.contains('active')`, 5000, "agent workspace");
  await waitFor(`document.querySelectorAll('#agMcp .mcprow').length >= 2`, 15000, "mcp rows");
  const mcp = await evaluate(`({
    count: document.querySelector('#agMcpCount').textContent.trim(),
    rows: [...document.querySelectorAll('#agMcp .mcprow')].map(r => r.textContent.replace(/\\s+/g, ' ').trim().slice(0, 180)),
    hint: (document.querySelector('#agMcp .mcperr')?.textContent || '').trim()
  })`);
  console.log("    mcp:", JSON.stringify(mcp));
  if (!mcp.count.includes("2 个服务")) throw new Error("mcp count unexpected: " + mcp.count);
  // 本机是否已编译 REA 因人而异：没编译时给出“尚未构建”提示，已编译时不报错即可
  if (mcp.hint && !mcp.hint.includes("尚未构建")) throw new Error("local REA hint unexpected: " + mcp.hint);
  await evaluate(`document.querySelector('#btnMcpReload').click()`);
  await sleep(800);
  await shot("ui_hw_agent_mcp.png");

  console.log("[6b] debug interface tab + BOM button");
  await evaluate(`document.querySelector('#wsbar button[data-ws="hardware"]').click()`);
  await evaluate(`document.querySelector('#hwTabs button[data-hwtab="debug"]').click()`);
  await waitFor(`document.querySelector('#hwPaneDebug').classList.contains('active') && document.querySelector('#hwDebug').textContent.trim().length > 0`, 8000, "debug pane");
  const dbg = await evaluate(`({
    summary: document.querySelector('#hwDebugSummary').textContent.trim(),
    text: document.querySelector('#hwDebug').textContent.replace(/\\s+/g, ' ').trim().slice(0, 200),
    hasBom: !!document.querySelector('#btnHwBom')
  })`);
  console.log("    debug:", JSON.stringify(dbg));
  if (!dbg.hasBom) throw new Error("BOM button missing");
  if (!dbg.text) throw new Error("debug pane empty");

  console.log("[7] errors:", errors.length ? errors : "none");
  if (errors.length) throw new Error("page errors detected");
  await fetch(`http://127.0.0.1:${PORT_SRV}/api/hw/close`, { method: "POST", headers: { "X-TakeApart-Token": TOKEN } }).catch(() => {});
  console.log("HARDWARE WEBUI TEST: PASS");
}

main().catch((e) => { console.error("HARDWARE WEBUI TEST FAILED:", e.message); process.exitCode = 1; })
  .finally(async () => {
    try { ws?.close(); } catch {}
    if (process.platform === "win32") {
      // Edge 的启动器 PID 会先退出，只按 PID 杀不全；按本次独有的 profile 名匹配进程树
      const tag = path.basename(PROFILE);
      try {
        spawnSync("powershell", ["-NoProfile", "-Command",
          `Get-CimInstance Win32_Process -Filter "Name='msedge.exe' OR Name='chrome.exe'" | Where-Object { $_.CommandLine -like '*${tag}*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }`,
        ], { stdio: "ignore" });
      } catch { /* ignore */ }
      if (edge.pid) {
        try { spawnSync("taskkill", ["/PID", String(edge.pid), "/T", "/F"], { stdio: "ignore" }); } catch { /* ignore */ }
      }
    } else {
      edge.kill();
    }
    await sleep(500);
    try { fs.rmSync(PROFILE, { recursive: true, force: true, maxRetries: 5, retryDelay: 300 }); } catch { /* 留给系统清理 */ }
    try { fs.rmSync(CROSS_TMP, { recursive: true, force: true, maxRetries: 5, retryDelay: 300 }); } catch { /* 留给系统清理 */ }
  });
