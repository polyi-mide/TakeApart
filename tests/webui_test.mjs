import { spawn, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";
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
// Allow parallel agents/CI jobs to isolate both the browser CDP endpoint and
// the TakeApart service. Defaults preserve the documented single-run command.
const PORT = configuredPort("TAKEAPART_CDP_PORT", 9231);
const PORT_SRV = configuredPort("TAKEAPART_PORT", 8721);
const TOKEN = (() => { try { return fs.readFileSync(path.join(ROOT, "data", "session.token"), "utf8").trim(); } catch { return ""; } })();
const URL = `http://127.0.0.1:${PORT_SRV}/?v=${Date.now()}&token=${encodeURIComponent(TOKEN)}`;
const SAMPLE = path.join(ROOT, "samples", "keygenme.exe");
const FW_PKG = path.join(ROOT, "data", "fw_test_pkg.bin");
// 每次运行用独立 profile：固定 profile 会让 Edge 复用旧实例，截到陈旧合成帧
const PROFILE = fs.mkdtempSync(path.join(os.tmpdir(), "takeapart_edge_"));
// 调试 stdin 遵循服务端的路径隔离规则，只允许项目目录或当前目标目录。
// 使用项目 data 下的唯一文件，避免把系统临时目录误当成产品可读路径。
const STDIN = path.join(ROOT, "data", `webui_stdin_${process.pid}_${Date.now()}.txt`);
// 截图会进入公开的 README：拍之前把本机路径换成相对写法（见 ui_mask.mjs）
const SHOT_MASKS = [[ROOT, "TakeApart"], [path.dirname(ROOT), ".."], [PROFILE, "temp"]];

fs.mkdirSync(DOCS, { recursive: true });
fs.mkdirSync(path.dirname(STDIN), { recursive: true });
fs.writeFileSync(STDIN, "takeapart\n");

if (!fs.existsSync(FW_PKG)) {
  fs.mkdirSync(path.dirname(FW_PKG), { recursive: true });
  fs.writeFileSync(FW_PKG, Buffer.concat([
    Buffer.alloc(0x100),
    zlib.gzipSync(fs.readFileSync(SAMPLE)),
    Buffer.alloc(0x80),
    Buffer.from("hsqs"),
    Buffer.alloc(0x100),
  ]));
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// 上次异常退出可能留下无头 Edge 占着调试端口，新实例就绑不上端口、CDP 会连到旧页面
function killStaleEdge() {
  if (process.platform !== "win32") return;
  try {
    spawnSync("powershell", ["-NoProfile", "-Command",
      `Get-CimInstance Win32_Process -Filter "Name='msedge.exe' OR Name='chrome.exe'" | Where-Object { $_.CommandLine -like '*takeapart_edge_*' -or $_.CommandLine -like '*--remote-debugging-port=${PORT}*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }`,
    ], { stdio: "ignore" });
  } catch { /* ignore */ }
}
killStaleEdge();

const edge = spawn(EDGE, [
  "--headless=new",
  `--remote-debugging-port=${PORT}`,
  `--user-data-dir=${PROFILE}`,
  "--window-size=1600,1000",
  "--enable-precise-memory-info",
  "--disable-features=CalculateNativeWinOcclusion",
  "--disable-backgrounding-occluded-windows",
  "--no-first-run",
  "--no-default-browser-check",
  "about:blank",
], { stdio: "ignore" });

let ws, msgId = 0;
let observingPopups = false;
const unexpectedStops = [];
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
  const r = await send("Runtime.evaluate", {
    expression: expr, awaitPromise: true, returnByValue: true,
  });
  if (r.exceptionDetails) throw new Error("JS exception: " + JSON.stringify(r.exceptionDetails).slice(0, 500));
  return r.result?.value;
}

async function waitFor(expr, timeout = 60000, label = expr) {
  const t0 = Date.now();
  while (Date.now() - t0 < timeout) {
    try { if (await evaluate(expr)) return true; } catch { /* retry */ }
    await sleep(300);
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
  // Edge can expose an internal sync-confirmation page before the blank
  // launcher target. Attach only to a normal web page, otherwise the test
  // navigates an extension-owned document and reports a misleading UI timeout.
  const isUsablePage = (t) => t && t.type === "page" &&
    !/^(?:edge|chrome|devtools):/i.test(String(t.url || ""));
  let list;
  for (let i = 0; i < 50; i++) {
    try {
      const res = await fetch(`http://127.0.0.1:${PORT}/json/list`);
      list = await res.json();
      if (list.some(isUsablePage)) break;
    } catch { /* not up yet */ }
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
    } else if (observingPopups && msg.method === "Network.requestWillBeSent") {
      const route = new globalThis.URL(msg.params.request.url).pathname;
      if (["/api/agent/stop", "/api/model/stop", "/api/model/close", "/api/ui/popup-stop"].includes(route)) {
        unexpectedStops.push(route);
      }
    } else if (msg.method === "Runtime.exceptionThrown") {
      errors.push("exception: " + (msg.params?.exceptionDetails?.text || "?"));
    } else if (msg.method === "Runtime.consoleAPICalled" && msg.params?.type === "error") {
      errors.push("console.error: " + msg.params.args.map((a) => a.value ?? a.description).join(" "));
    } else if (msg.method === "Log.entryAdded" && msg.params?.entry?.level === "error") {
      const e = msg.params.entry;
      errors.push("log: " + e.text + (e.url ? " @ " + e.url : ""));
    } else if (msg.method === "Network.responseReceived" && (msg.params?.response?.status || 0) >= 400) {
      const r = msg.params.response;
      errors.push(`http ${r.status}: ${r.url}`);
    }
  };

  await send("Page.enable");
  await send("Runtime.enable");
  await send("Log.enable");
  await send("Network.enable");
  await send("Network.setCacheDisabled", { cacheDisabled: true });
  await send("Emulation.setDeviceMetricsOverride", {
    width: 1600, height: 1000, deviceScaleFactor: 1, mobile: false,
  });

  // 干净起步：上一轮测试可能让服务端保留已打开文件或调试会话，刷新后会自动恢复静态视图
  const cleanHeaders = { "X-TakeApart-Token": TOKEN };
  await fetch(`http://127.0.0.1:${PORT_SRV}/api/static/close`, { method: "POST", headers: cleanHeaders }).catch(() => {});
  await fetch(`http://127.0.0.1:${PORT_SRV}/api/debug/stop`, { method: "POST", headers: cleanHeaders }).catch(() => {});
  observingPopups = true;
  for (const mode of ["agent", "model"]) {
    await send("Page.navigate", { url: URL + "&popup=" + mode });
    await waitFor(`document.body?.dataset.popup === "${mode}" && document.readyState === "complete"`, 15000, mode + " popup boot");
    if (mode === "agent") await waitFor("!!document.querySelector('#popupSyncBar')", 5000, "agent sync bar");
    await send("Page.navigate", { url: "about:blank" });
    await waitFor('location.href === "about:blank"', 5000, "popup unloaded");
  }
  observingPopups = false;
  if (unexpectedStops.length) throw Error("Observer stopped shared tasks: " + unexpectedStops.join(", "));
  console.log("[1a] agent and model observer windows closed without shared cleanup");
  await send("Page.navigate", { url: URL });
  await sleep(1500);
  await waitFor(`document.querySelector('#filePath') !== null`, 20000, "index loaded");
  const locSearch = await evaluate("location.search");
  if (String(locSearch).includes("token=")) throw new Error("token still in URL after load: " + locSearch);
  console.log("[1b] token stripped from URL:", locSearch);
  await shot("ui_welcome.png");
  console.log("[1] welcome page ok, title:", await evaluate("document.title"));

  console.log("[1c] device project panel");
  await evaluate("document.querySelector('#btnProj').click()");
  await waitFor(`!document.querySelector('#projModal').classList.contains('hidden')`, 5000, "project modal");
  await waitFor(`document.querySelector('#projStatus').textContent.trim().length > 0`, 8000, "project status");
  const proj = await evaluate(`({
    name: !!document.querySelector('#projName'),
    board: !!document.querySelector('#btnProjBoard'),
    rootfs: !!document.querySelector('#btnProjRootfs'),
    targets: !!document.querySelector('#btnProjTarget'),
    status: document.querySelector('#projStatus').textContent.replace(/\\s+/g, ' ').trim()
  })`);
  console.log("    project panel:", JSON.stringify(proj));
  if (!proj.name || !proj.board || !proj.rootfs || !proj.targets) throw new Error("project panel incomplete");
  await evaluate(`document.querySelector('#projModal [data-close="projModal"]').click()`);

  console.log("[2] open sample");
  await evaluate(`(() => {
    const el = document.querySelector('#filePath');
    el.value = ${JSON.stringify(SAMPLE)};
    document.querySelector('#btnOpen').click();
    return true;
  })()`);
  await waitFor(`document.querySelector('#btnOpen').textContent.includes('分析中')`, 10000, "analysis started");
  await waitFor(`document.querySelector('#btnOpen').textContent.trim() === '打开' && !document.querySelector('#btnOpen').disabled`, 120000, "analysis done");
  await waitFor(`document.querySelectorAll('#funcList .item').length > 10`, 30000, "function list");
  await sleep(600);
  const nfn = await evaluate("document.querySelectorAll('#funcList .item').length");
  console.log("    functions rendered:", nfn);
  console.log("    status:", await evaluate("document.querySelector('#statusMsg').textContent"));
  await shot("ui_static.png");
  const hash = (n) => crypto.createHash("md5").update(fs.readFileSync(path.join(DOCS, n))).digest("hex");
  if (hash("ui_welcome.png") === hash("ui_static.png")) throw new Error("stale screenshot: welcome == static");

  console.log("[3] open verify function");
  const clicked = await evaluate(`(() => {
    const items = [...document.querySelectorAll('#funcList .item')];
    const t = items.find((e) => e.textContent.trim().startsWith('verify') || /\\bverify\\b/.test(e.textContent));
    if (!t) return '';
    t.click();
    return t.textContent.trim().slice(0, 40);
  })()`);
  console.log("    clicked:", clicked);
  await waitFor(`document.querySelectorAll('#disasm .line').length > 3`, 30000, "disasm lines");
  const firstLine = await evaluate("document.querySelector('#disasm .line .txt')?.textContent || ''");
  console.log("    first insn:", firstLine);

  console.log("[4] decompile");
  await evaluate("document.querySelector('#btnDecompSel').click()");
  await sleep(2500);
  const dtext = await evaluate("document.querySelector('#decomp').textContent || ''");
  console.log("    decomp preview:", JSON.stringify(dtext.slice(0, 120)));
  await waitFor(`(document.querySelector('#decomp').textContent || '').includes('verify')`, 30000, "decompile text");
  const decLen = await evaluate("document.querySelector('#decomp').textContent.length");
  console.log("    decompile chars:", decLen);
  await shot("ui_decomp.png");

  console.log("[4a] pseudo-C tab");
  await evaluate(`document.querySelector('#viewTabs button[data-view="pseudo"]').click()`);
  await waitFor(`document.querySelector('#panePseudo').classList.contains('active')`, 5000, "pseudo pane");
  await waitFor(`/(?:int|void) verify\\(/.test(document.querySelector('#pseudo').textContent || '')`, 30000, "pseudo text");
  const ptext = await evaluate("document.querySelector('#pseudo').textContent || ''");
  if (!/goto loc_|if \(/.test(ptext)) throw new Error("pseudo-C missing control flow");
  console.log("    pseudo chars:", ptext.length, "preview:", JSON.stringify(ptext.slice(0, 100)));
  await shot("ui_pseudo.png");

  console.log("[4a2] export all decompiled C");
  await evaluate("document.querySelector('#btnExportC').click()");
  await waitFor(`(document.querySelector('#statusMsg').textContent || '').includes('反编译导出')`, 240000, "export C status");
  const cfile = path.join(ROOT, "data", "exports", "keygenme_decompiled.c");
  if (!fs.existsSync(cfile)) throw new Error("exported C file missing: " + cfile);
  const csrc = fs.readFileSync(cfile, "utf-8");
  if (!csrc.includes("verify") || !csrc.includes("[Ghidra]")) throw new Error("exported C content unexpected");
  console.log("    exported C:", csrc.length, "chars");

  console.log("[4b] names filter / bookmarks / relations");
  await evaluate("document.querySelector('#leftTabs button[data-tab=\"names\"]').click()");
  await waitFor(`document.querySelectorAll('#nameList .item').length > 50`, 30000, "names pane");
  const names = await evaluate("document.querySelectorAll('#nameList .item').length");
  await evaluate(`(() => {
    const el = document.querySelector('#nameFilter');
    el.value = 'verify';
    el.dispatchEvent(new Event('input', { bubbles: true }));
    return true;
  })()`);
  await waitFor(`document.querySelectorAll('#nameList .item').length < ${names} && [...document.querySelectorAll('#nameList .item')].some((e) => e.textContent.includes('verify'))`, 10000, "name filter");
  const filtered = await evaluate("document.querySelectorAll('#nameList .item').length");
  await evaluate("[...document.querySelectorAll('#nameList .item')].find((e) => e.textContent.includes('verify')).click()");
  await sleep(1200);
  await evaluate("document.querySelector('#btnRel').click()");
  await waitFor(`!document.querySelector('#relModal').classList.contains('hidden') && document.querySelectorAll('#relCallers .xrefrow').length > 0`, 20000, "relations modal");
  const rel = await evaluate(`({
    summary: document.querySelector('#relSummary').textContent.trim(),
    callers: document.querySelectorAll('#relCallers .xrefrow').length,
    callees: document.querySelectorAll('#relCallees .xrefrow').length
  })`);
  console.log("    names:", names, "filtered:", filtered, "rel:", JSON.stringify(rel));
  await shot("ui_relations.png");
  await evaluate("document.querySelector('#relModal [data-close]').click()");
  // 书签会跨运行保留：当前地址已有书签时，再点一次开关是“移除”，先清掉再加，保证结果是“已加入”
  if (await evaluate("S.bookmarks.some((x) => Number(x.ea) === S.curEA)")) {
    await evaluate("document.querySelector('#btnBmToggle').click()");
    await sleep(300);
  }
  await evaluate("document.querySelector('#btnBmToggle').click()");
  await sleep(600);
  await evaluate("document.querySelector('#leftTabs button[data-tab=\"bookmarks\"]').click()");
  await waitFor(`document.querySelectorAll('#bmList .item').length > 0`, 10000, "bookmark saved");
  console.log("    bookmarks:", await evaluate("document.querySelectorAll('#bmList .item').length"));

  console.log("[4c] strings filter + byte/text search + Esc modal");
  await evaluate("document.querySelector('#leftTabs button[data-tab=\"strings\"]').click()");
  await waitFor(`document.querySelectorAll('#strList .sitem').length > 10`, 30000, "strings pane");
  const strAll = await evaluate(`({
    total: S.strings.length,
    shown: document.querySelectorAll('#strList .sitem').length,
    count: document.querySelector('#strCount').textContent.trim(),
    hasFilter: !!document.querySelector('#strFilter'),
  })`);
  if (!strAll.hasFilter || strAll.total < 10 || !strAll.count.includes("共")) {
    throw new Error("strings pane unexpected: " + JSON.stringify(strAll));
  }
  await evaluate(`(() => {
    const el = document.querySelector('#strFilter');
    el.value = 'license';
    el.dispatchEvent(new Event('input', { bubbles: true }));
    return true;
  })()`);
  await waitFor(`[...document.querySelectorAll('#strList .sitem')].length > 0 && [...document.querySelectorAll('#strList .sitem')].every((e) => e.textContent.toLowerCase().includes('license')) && document.querySelectorAll('#strList .sitem').length < ${strAll.shown}`, 10000, "string filter");
  const strFiltered = await evaluate(`({
    n: document.querySelectorAll('#strList .sitem').length,
    count: document.querySelector('#strCount').textContent.trim(),
  })`);
  console.log("    strings:", JSON.stringify(strAll), "-> filtered:", JSON.stringify(strFiltered));

  await evaluate("document.querySelector('#leftTabs button[data-tab=\"search\"]').click()");
  await waitFor(`document.querySelector('#paneSearch').classList.contains('active')`, 5000, "search pane");
  await evaluate(`(() => {
    const el = document.querySelector('#searchPattern');
    el.value = 'license';
    document.querySelector('#btnSearchGo').click();
    return true;
  })()`);
  await waitFor(`document.querySelectorAll('#searchList .sitem').length > 0`, 30000, "text search results");
  await evaluate(`(() => {
    const el = document.querySelector('#searchPattern');
    el.value = '54 41 4b 45 41 50 41 52 54';
    document.querySelector('#btnSearchGo').click();
    return true;
  })()`);
  await waitFor(`(document.querySelector('#searchCount').textContent || '').includes('54 41 4b 45') && document.querySelectorAll('#searchList .sitem').length > 0`, 30000, "hex search results");
  const searchInfo = await evaluate(`({
    n: document.querySelectorAll('#searchList .sitem').length,
    count: document.querySelector('#searchCount').textContent.trim(),
    first: document.querySelector('#searchList .sitem')?.dataset.ea || '',
  })`);
  if (!searchInfo.n) throw new Error("search results empty");
  await evaluate("document.querySelector('#searchList .sitem').click()");
  await waitFor(`document.querySelector('#paneHex').classList.contains('active') && document.querySelectorAll('#hex .hexline').length > 0`, 15000, "search result hex jump");
  const hexJump = await evaluate(`({ ea: S.curEA, view: S.view, hexAddr: document.querySelector('#hexAddr').value })`);
  if (Number(hexJump.ea) !== Number(searchInfo.first)) {
    throw new Error("search jump mismatch: " + JSON.stringify({ searchInfo, hexJump }));
  }
  console.log("    search:", JSON.stringify(searchInfo), "jump:", JSON.stringify(hexJump));
  await evaluate("showView('disasm')");

  await evaluate("document.querySelector('#btnSettings').click()");
  await waitFor(`!document.querySelector('#settingsModal').classList.contains('hidden')`, 5000, "settings modal");
  await evaluate(`document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))`);
  await waitFor(`document.querySelector('#settingsModal').classList.contains('hidden')`, 5000, "Esc closes modal");
  console.log("    Esc closes modal ok");

  console.log("[5] debug workspace + run with stdin");
  await evaluate("document.querySelector('#wsbar button[data-ws=\"debug\"]').click()");
  await waitFor(`document.querySelector('#wsDebug').classList.contains('active')`, 5000, "debug workspace");
  await evaluate("document.querySelector('#btnDbgLoad').click()");
  await waitFor(`!document.querySelector('#dbgStatus').textContent.includes('未连接')`, 30000, "debug loaded");
  // 载入刚完成时，一次较早发出的状态轮询可能把“运行”短暂刷成禁用，等它恢复可点再点
  await waitFor(`!document.querySelector('#btnDbgRun').disabled`, 30000, "run button enabled");
  await evaluate(`(() => {
    document.querySelector('#dbgStdin').value = ${JSON.stringify(STDIN)};
    document.querySelector('#btnDbgRun').click();
    return true;
  })()`);
  await waitFor(`document.querySelectorAll('#regTable .regrow, #regTable tr').length > 4 || [...document.querySelectorAll('#toasts .toast')].some((e) => /stdin 文件|调试目标失败|运行失败|禁止|路径必须|路径不存在/.test(e.textContent))`, 45000, "registers after main stop");
  const dbgError = await evaluate(`([...document.querySelectorAll('#toasts .toast')].map((e) => e.textContent).find((t) => /stdin 文件|调试目标失败|运行失败|禁止|路径必须|路径不存在/.test(t)) || '')`);
  if (dbgError && !(await evaluate("document.querySelectorAll('#regTable .regrow, #regTable tr').length > 4"))) {
    throw new Error("debug run rejected: " + dbgError);
  }
  await sleep(800);
  const dbg = await evaluate(`({
    chip: document.querySelector('#dbgStatus').textContent.trim(),
    pc: document.querySelector('#dbgPc').textContent.trim(),
    regs: document.querySelectorAll('#regTable .regrow, #regTable tr').length,
    frames: document.querySelectorAll('#frameList .frame').length,
    consoleChars: (document.querySelector('#console')?.textContent || '').length,
    ws: [...document.querySelectorAll('#wsbar button.active')].map((b) => b.dataset.ws)
  })`);
  console.log("    debug state:", JSON.stringify(dbg));
  await evaluate(`(() => {
    document.querySelector('#bpInput').value = 'verify';
    document.querySelector('#btnBpAdd').click();
    document.querySelector('#watchInput').value = '*(int*)$rsp';
    document.querySelector('#btnWatchAdd').click();
    return true;
  })()`);
  await waitFor(`document.querySelectorAll('#bpList .bpitem').length > 0 && document.querySelectorAll('#bpList .bpitem .bpkind').length > 0`, 20000, "breakpoint + watchpoint rows");
  console.log("    bps:", await evaluate(`[...document.querySelectorAll('#bpList .bpitem')].map((e) => e.textContent.replace(/\\s+/g, ' ').trim().slice(0, 60))`));
  await shot("ui_debug.png");

  console.log("[5a] emulator panel (qemu-user)");
  await waitFor(`document.querySelector('#emuHint').textContent.trim().length > 0`, 15000, "emulator status");
  const emu = await evaluate(`({
    chip: document.querySelector('#emuChip').textContent.trim(),
    hint: document.querySelector('#emuHint').textContent.replace(/\\s+/g, ' ').trim().slice(0, 140),
    options: document.querySelectorAll('#emuQemu option').length,
    buttons: ['btnEmuStart', 'btnEmuConnect', 'btnEmuStop'].every((id) => !!document.getElementById(id))
  })`);
  console.log("    emulator:", JSON.stringify(emu));
  if (!emu.buttons) throw new Error("emulator controls missing");
  if (!emu.hint) throw new Error("emulator hint empty");

  console.log("[5b] condition editor survives debug polling");
  const editOpen = await evaluate(`(() => {
    const item = [...document.querySelectorAll('#bpList .bpitem')].find((e) => e.textContent.includes('verify') && !e.textContent.includes('观察'));
    if (!item) return false;
    item.querySelector('[data-edit]').click();
    const box = item.querySelector('.bpedit');
    const inp = box.querySelector('[data-cond]');
    inp.value = '1==1';
    inp.focus();
    return !box.classList.contains('hidden');
  })()`);
  if (!editOpen) throw new Error("breakpoint condition editor did not open");
  await sleep(1500);
  const editKept = await evaluate(`(() => {
    const item = [...document.querySelectorAll('#bpList .bpitem')].find((e) => e.textContent.includes('verify') && !e.textContent.includes('观察'));
    const box = item && item.querySelector('.bpedit');
    return !!box && !box.classList.contains('hidden') && box.querySelector('[data-cond]').value === '1==1';
  })()`);
  if (!editKept) throw new Error("polling wiped breakpoint condition editor");
  await evaluate(`(() => {
    const item = [...document.querySelectorAll('#bpList .bpitem')].find((e) => e.textContent.includes('verify') && !e.textContent.includes('观察'));
    item.querySelector('[data-apply]').click();
    return true;
  })()`);
  await waitFor(`[...document.querySelectorAll('#bpList .bpitem')].some((e) => e.textContent.includes('条件 1==1'))`, 10000, "breakpoint condition applied");
  console.log("    condition edit kept across poll and applied");

  console.log("[6] follow PC (switch to static workspace)");
  const followVisible = await evaluate(`!document.querySelector('#btnFollowPc').classList.contains('hidden')`);
  if (followVisible) {
    await evaluate("document.querySelector('#btnFollowPc').click()");
    await sleep(1200);
    const sync = await evaluate(`({
      ws: [...document.querySelectorAll('#wsbar button.active')].map((b) => b.dataset.ws),
      addr: document.querySelector('#gotoAddr')?.value || ''
    })`);
    console.log("    synced:", JSON.stringify(sync));
    if (sync.ws[0] !== "static") throw new Error("follow-pc did not switch to static workspace");
  } else {
    console.log("    follow-pc not visible");
  }

  console.log("[7] firmware workspace scan");
  await evaluate("document.querySelector('#btnFwScan').click()");
  await waitFor(`document.querySelector('#wsFirmware').classList.contains('active')`, 5000, "fw workspace");
  await evaluate(`(() => {
    document.querySelector('#fwPath').value = ${JSON.stringify(FW_PKG)};
    document.querySelector('#btnFwGo').click();
    return true;
  })()`);
  await waitFor(`document.querySelectorAll('#fwResults button[data-fw]').length > 0`, 60000, "fw scan hits");
  const fw = await evaluate(`({
    summary: document.querySelector('#fwSummary').textContent.trim(),
    btns: document.querySelectorAll('#fwResults button[data-fw]').length,
    text: (document.querySelector('#fwResults').textContent || '').replace(/\\s+/g, ' ').slice(0, 160)
  })`);
  console.log("    fw:", JSON.stringify(fw));
  await shot("ui_firmware.png");

  console.log("[7-2] firmware health check (固件体检)");
  const FW_ROOT = path.join(ROOT, "data", "fw_test_rootfs");
  fs.rmSync(FW_ROOT, { recursive: true, force: true });
  fs.mkdirSync(path.join(FW_ROOT, "etc", "init.d"), { recursive: true });
  fs.writeFileSync(path.join(FW_ROOT, "etc", "shadow"), "root::0:0:99999:7:::\n", "utf8");
  fs.writeFileSync(path.join(FW_ROOT, "etc", "init.d", "rcS"),
    "#!/bin/sh\ntelnetd -l /bin/sh\nPASSWORD=\"TopSecret123\"\n", "utf8");
  fs.writeFileSync(path.join(FW_ROOT, "etc", "hosts"), "127.0.0.1 localhost\n", "utf8");
  await evaluate(`(() => {
    document.querySelector('#fwPath').value = ${JSON.stringify(FW_ROOT)};
    document.querySelector('#btnFwHealth').click();
    return true;
  })()`);
  await waitFor(`(document.querySelector('#fwText').textContent || '').includes('固件解包体检报告')`, 30000, "fw health report");
  const fwH = await evaluate(`({
    info: document.querySelector('#fwTextInfo').textContent.trim(),
    text: (document.querySelector('#fwText').textContent || '').slice(0, 800),
    revealHidden: document.querySelector('#btnFwReveal').classList.contains('hidden'),
  })`);
  if (!fwH.info.includes("体检") || !fwH.text.includes("telnetd") || !fwH.text.includes("口令为空")) {
    throw new Error("fw health unexpected: " + JSON.stringify(fwH));
  }
  if (fwH.text.includes("TopSecret123") || !fwH.text.includes("已打码")) {
    throw new Error("fw health credentials not masked by default: " + JSON.stringify(fwH));
  }
  if (fwH.revealHidden) throw new Error("reveal button should be visible when credentials are masked");
  console.log("    health:", fwH.info);
  await evaluate(`(() => {
    window.__lastConfirm = '';
    window.confirm = (m) => { window.__lastConfirm = m; return true; };
    document.querySelector('#btnFwReveal').click();
    return true;
  })()`);
  await waitFor(`(document.querySelector('#fwText').textContent || '').includes('TopSecret123')`, 30000, "fw reveal");
  const fwR = await evaluate(`({
    confirmMsg: window.__lastConfirm,
    text: (document.querySelector('#fwText').textContent || '').slice(0, 1200),
    revealHidden: document.querySelector('#btnFwReveal').classList.contains('hidden'),
  })`);
  if (!fwR.text.includes("TopSecret123") || !fwR.revealHidden) {
    throw new Error("fw reveal unexpected: " + JSON.stringify(fwR));
  }
  if (!String(fwR.confirmMsg).includes("明文")) throw new Error("reveal confirm prompt missing: " + fwR.confirmMsg);
  console.log("    reveal: plaintext shown after confirm, button hidden");

  console.log("[7a] agent workspace quick analysis");
  await evaluate("document.querySelector('#wsbar button[data-ws=\"agent\"]').click()");
  await waitFor(`document.querySelector('#wsAgent').classList.contains('active')`, 5000, "agent workspace");
  await waitFor(`(document.querySelector('#agToolCount').textContent || '').includes('个')`, 15000, "agent tools loaded");
  const agTools = await evaluate("document.querySelectorAll('#agTools .agtoolrow').length");
  const agBrain = await evaluate("document.querySelector('#agBrain').textContent.trim()");
  console.log("    tools:", agTools, "| brain:", agBrain);
  if (agTools < 10) throw new Error("agent tool list not rendered");
  await evaluate("document.querySelector('#btnAgQuick').click()");
  await waitFor(`document.querySelectorAll('#agChat .agmsg.assistant .agbubble').length > 0`, 120000, "quick overview bubble");
  await waitFor(`document.querySelector('#btnAgQuick').textContent.trim() === '快速剖析'`, 60000, "quick overview finished");
  const agText = await evaluate("document.querySelector('#agChat .agmsg.assistant .agbubble').textContent || ''");
  if (!agText.includes("保护属性")) throw new Error("quick overview content unexpected: " + agText.slice(0, 120));
  const agPendHidden = await evaluate("document.querySelector('#agPendCard').classList.contains('hidden')");
  if (!agPendHidden) throw new Error("unexpected pending approval card");
  const agCountTxt = await evaluate("document.querySelector('#agToolCount').textContent || ''");
  if (!agCountTxt.includes("写操作")) throw new Error("agent tool count missing write info: " + agCountTxt);
  await sleep(500);
  await shot("ui_agent.png");
  console.log("    quick overview chars:", agText.length, "|", agCountTxt.trim());

  console.log("[7b] agent settings: connection test (mock selected in form, not saved)");
  await evaluate("document.querySelector('#btnAgSettings').click()");
  await waitFor(`!document.querySelector('#agentModal').classList.contains('hidden')`, 5000, "agent modal");
  await evaluate(`(() => {
    const s = document.querySelector('#agProvider');
    s.value = 'mock';
    s.dispatchEvent(new Event('change'));
    document.querySelector('#btnAgTest').click();
    return true;
  })()`);
  await waitFor(`(document.querySelector('#agTestMsg').textContent || '').includes('模拟后端可用')`, 15000, "brain test result");
  const testCls = await evaluate("document.querySelector('#agTestMsg').className");
  if (!String(testCls).includes("agtestok")) throw new Error("brain test status class: " + testCls);
  console.log("    connection test ok");
  await evaluate("document.querySelector('[data-close=\"agentModal\"]').click()");

  console.log("[7c] agent helper rendering");
  const pdesc = await evaluate("agPendingDesc('patch_bytes', {ea:'0x140001000', bytes:'90 90'})");
  if (!String(pdesc).includes("0x140001000") || !String(pdesc).includes("<code>")) {
    throw new Error("pending summary unexpected: " + pdesc);
  }
  const pendRaw = await evaluate(`(() => {
    S.agent.pending = { name: 'patch_bytes', args: { ea: '0x140001000', bytes: '90 90' }, ts: '12:00:00', reason: '写操作' };
    renderAgentPending();
    const card = document.querySelector('#agPendCard');
    const res = {
      visible: !card.classList.contains('hidden'),
      raw: (card.querySelector('.agraw pre') || {}).textContent || '',
      note: (card.querySelector('.agraw') || {}).textContent || '',
      text: (card.textContent || ''),
      btns: !!document.querySelector('#btnAgAllow') && !!document.querySelector('#btnAgDeny'),
      clearBtn: !!document.querySelector('#btnAgClearSessions'),
    };
    S.agent.pending = null;
    renderAgentPending();
    return res;
  })()`);
  if (!pendRaw.visible || !pendRaw.raw.includes('"ea": "0x140001000"') || !pendRaw.raw.includes('"bytes": "90 90"') ||
      !pendRaw.note.includes("原始参数") || !pendRaw.btns || !pendRaw.text.includes("需要确认的原因：写操作") ||
      !pendRaw.clearBtn) {
    throw new Error("approval card raw args unexpected: " + JSON.stringify(pendRaw));
  }
  const plabel = await evaluate("agToolLabel('decompile')");
  if (plabel !== "反编译") throw new Error("tool label unexpected: " + plabel);
  await evaluate("renderAgentThinking({running:true, steps:3, pending:null})");
  await waitFor(`(() => {
    const t = document.querySelector('#agThink');
    return !!t && t.textContent.includes('第 3 步');
  })()`, 5000, "thinking indicator");
  await evaluate("renderAgentThinking({running:false})");
  const thinkGone = await evaluate("!document.querySelector('#agThink')");
  if (!thinkGone) throw new Error("thinking indicator not removed when idle");
  console.log("    human summary / tool label / step animation ok");

  console.log("[9] chat DOM cap + workspace switching");
  const dom = await evaluate(`(() => {
    const box = document.querySelector('#agChat');
    const before = box.children.length;
    for (let i = 0; i < 700; i++) {
      agAppend({ kind: i % 3 === 0 ? 'assistant' : 'tool', name: 'recon', ok: true,
                 dur: 0.1, ts: '12:00:00', args: { path: 'a' }, text: 'x'.repeat(2000) });
    }
    const after = box.children.length;
    agClearChat(false);
    return { before, after };
  })()`);
  if (dom.after > 300) throw new Error("chat DOM not capped: " + JSON.stringify(dom));
  const buttons = await evaluate(`[...document.querySelectorAll('#wsbar button')].map((b) => b.dataset.ws)`);
  for (let round = 0; round < 3; round++) {
    for (const ws of buttons) {
      await evaluate(`setWorkspace(${JSON.stringify(ws)})`);
      await sleep(80);
    }
  }
  await evaluate("setWorkspace('agent')");
  await send("HeapProfiler.collectGarbage");
  const heapMB = await evaluate("performance.memory ? Math.round(performance.memory.usedJSHeapSize / 1048576) : 0");
  if (heapMB > 220) throw new Error("JS heap too large after GC: " + heapMB + " MB");
  console.log("    chat nodes:", JSON.stringify(dom), "| workspaces:", buttons.length, "| heap:", heapMB, "MB");

  console.log("[8] errors:", errors.length ? errors : "none");
  if (errors.length) throw new Error("page errors detected");
  console.log("WEBUI TEST: PASS");
}

main().catch((e) => { console.error("WEBUI TEST FAILED:", e.message); process.exitCode = 1; })
  .finally(async () => {
    try { ws?.close(); } catch {}
    try {
      await fetch(`http://127.0.0.1:${PORT_SRV}/api/debug/stop`, { method: "POST", headers: { "X-TakeApart-Token": TOKEN } });
    } catch { /* ignore */ }
    if (process.platform === "win32") {
      // Edge 的启动器 PID 会先退出，只按 PID 杀不全；按本次独有的 profile 名匹配进程树
      const tag = path.basename(PROFILE);
      try {
        spawnSync("powershell", ["-NoProfile", "-Command",
          `Get-CimInstance Win32_Process -Filter "Name='msedge.exe'" | Where-Object { $_.CommandLine -like '*${tag}*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }`,
        ], { stdio: "ignore" });
      } catch { /* ignore */ }
      if (edge.pid) {
        try { spawnSync("taskkill", ["/PID", String(edge.pid), "/T", "/F"], { stdio: "ignore" }); } catch { /* ignore */ }
      }
    } else {
      edge.kill();
    }
    await sleep(500);
    try { fs.rmSync(STDIN, { force: true }); } catch { /* ignore */ }
    try { fs.rmSync(PROFILE, { recursive: true, force: true, maxRetries: 10, retryDelay: 300 }); } catch { /* ignore */ }
  });
