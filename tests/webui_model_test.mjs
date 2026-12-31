// 模型分析工作区界面实测：打开 → 自检 → 编辑另存（原文件不动）→ 字节补丁 → 试跑（默认关闭）
// 先启动服务（vendor\python\python.exe run.py --no-browser），再执行：node tests\webui_model_test.mjs
// 样例模型由本脚本临时生成（最小 GGUF / safetensors / 未知格式），不依赖任何外部文件。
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
// Parallel UI suites can provide their own CDP and service ports. Keep the
// historic defaults for the documented single-run command.
const PORT = configuredPort("TAKEAPART_MODEL_CDP_PORT", 9233);
const PORT_SRV = configuredPort("TAKEAPART_PORT", 8721);
const TOKEN = (() => { try { return fs.readFileSync(path.join(ROOT, "data", "session.token"), "utf8").trim(); } catch { return ""; } })();
const URL = `http://127.0.0.1:${PORT_SRV}/?v=${Date.now()}&token=${encodeURIComponent(TOKEN)}`;
const BASE = `http://127.0.0.1:${PORT_SRV}`;
const DEFAULT_CFG = { enabled: false, command: "", threads: 4, ctx: 512, max_tokens: 64, timeout: 120 };
const PROFILE = fs.mkdtempSync(path.join(os.tmpdir(), "takeapart_model_edge_"));
const FIX = fs.mkdtempSync(path.join(os.tmpdir(), "takeapart_model_fix_"));
// 截图会进入公开的 README：拍之前把本机路径换成相对写法（见 ui_mask.mjs）
const SHOT_MASKS = [[ROOT, "TakeApart"], [path.dirname(ROOT), ".."], [FIX, "samples\\models"]];

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---------------- 最小样例模型 ----------------
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32LE(n); return b; };
const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b; };
const f32 = (n) => { const b = Buffer.alloc(4); b.writeFloatLE(n); return b; };
const gStr = (s) => { const b = Buffer.from(s, "utf8"); return Buffer.concat([u64(b.length), b]); };
const GGUF_STRING = 8, GGUF_UINT32 = 4, GGUF_FLOAT32 = 6;

function buildGguf() {
  const kv = Buffer.concat([
    Buffer.concat([gStr("general.name"), u32(GGUF_STRING), gStr("fixture-a")]),
    Buffer.concat([gStr("test.score"), u32(GGUF_FLOAT32), f32(0.5)]),
  ]);
  const tensor = (name, dims, offset) =>
    Buffer.concat([gStr(name), u32(dims.length), ...dims.map(u64), u32(0), u64(offset)]);
  let head = Buffer.concat([
    Buffer.from("GGUF"), u32(3), u64(2), u64(2), kv,
    tensor("alpha", [2, 2], 0), tensor("beta", [3], 32),
  ]);
  head = Buffer.concat([head, Buffer.alloc((32 - (head.length % 32)) % 32)]);
  const data = Buffer.alloc(64);
  [1, 2, 3, 4].forEach((v, i) => data.writeFloatLE(v, i * 4));
  [7, 8, 9].forEach((v, i) => data.writeFloatLE(v, 32 + i * 4));
  return Buffer.concat([head, data]);
}

function buildSafetensors() {
  const header = JSON.stringify({
    weight: { dtype: "F32", shape: [2, 2], data_offsets: [0, 16] },
    __metadata__: { name: "fixture" },
  });
  const pad = " ".repeat((8 - (header.length + 8) % 8) % 8);
  const data = Buffer.alloc(16);
  [0.5, 1.5, 2.5, 3.5].forEach((v, i) => data.writeFloatLE(v, i * 4));
  return Buffer.concat([u64(header.length + pad.length), Buffer.from(header + pad), data]);
}

function buildBlob() {
  const b = Buffer.alloc(512);
  for (let i = 0; i < b.length; i++) b[i] = (0x41 + i) & 0xff;
  return b;
}

const GGUF = path.join(FIX, "toy.gguf");
const SAFETENSORS = path.join(FIX, "toy.safetensors");
const BLOB = path.join(FIX, "blob.bin");
const ggufBytes = buildGguf();
fs.writeFileSync(GGUF, ggufBytes);
fs.writeFileSync(SAFETENSORS, buildSafetensors());
const blobBytes = buildBlob();
fs.writeFileSync(BLOB, blobBytes);

const sha = (b) => crypto.createHash("sha256").update(b).digest("hex");

// 上次异常退出可能留下无头 Edge 占着调试端口，新实例就绑不上端口、CDP 会连到旧页面
function killStaleEdge() {
  if (process.platform !== "win32") return;
  try {
    spawnSync("powershell", ["-NoProfile", "-Command",
      `Get-CimInstance Win32_Process -Filter "Name='msedge.exe' OR Name='chrome.exe'" | Where-Object { $_.CommandLine -like '*takeapart_model_edge_*' -or $_.CommandLine -like '*--remote-debugging-port=${PORT}*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }`,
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
let expectedRunnerRejection = false;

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
  // 超时时带上界面现场，方便定位是哪一步没走通
  let hint = "";
  try {
    hint = await evaluate(`JSON.stringify({
      editMsg: document.querySelector('#mdlEditMsg')?.textContent,
      detail: document.querySelector('#mdlDetailTitle')?.textContent,
      toasts: [...document.querySelectorAll('#toasts .toast')].map((e) => e.textContent).join(' | ').slice(0, 300),
    })`);
  } catch { /* ignore */ }
  throw new Error("timeout waiting: " + label + (hint ? " | " + hint : ""));
}
async function shot(name) {
  // 等右上角的提示条自动消失，避免截图里堆着一串操作提示
  await waitFor(`document.querySelectorAll('#toasts .toast').length === 0`, 8000).catch(() => {});
  await maskPaths(evaluate, SHOT_MASKS);
  const r = await send("Page.captureScreenshot", { format: "png" });
  await restorePaths(evaluate);
  const file = path.join(DOCS, name);
  fs.writeFileSync(file, Buffer.from(r.data, "base64"));
  console.log("screenshot:", file);
}
async function api(method, p, body) {
  const r = await fetch(BASE + p, {
    method,
    headers: body ? { "Content-Type": "application/json", "X-TakeApart-Token": TOKEN } : { "X-TakeApart-Token": TOKEN },
    body: body ? JSON.stringify(body) : undefined,
  });
  return r.json();
}
function must(cond, msg) { if (!cond) throw new Error(msg); }
const modalOpen = (id) => `!document.querySelector('#${id}').classList.contains('hidden')`;

async function openModel(file) {
  const base = path.basename(file).toLowerCase();
  await evaluate(`(() => {
    const el = document.querySelector('#mdlPath');
    el.value = ${JSON.stringify(file)};
    document.querySelector('#btnMdlOpen').click();
    return true;
  })()`);
  await waitFor(`!mdlIsBusy() && MDL.path && MDL.path.toLowerCase().endsWith(${JSON.stringify(base)})`,
    30000, "model opened: " + base);
  await waitFor(`document.querySelectorAll('#mdlHex .hexline').length > 0`, 15000, "hex pane: " + base);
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
      // 保存前的 probe 探测用 404 表示“输出文件不存在”，属正常流程；网站图标缺失与功能无关
      if (/\/api\/model\/probe\?|favicon\.ico/.test(e.url || "")) return;
      if (expectedRunnerRejection && /\/api\/model\/run(?:\?|$)/.test(e.url || "")) return;
      errors.push("log: " + e.text + (e.url ? " <" + e.url.slice(0, 80) + ">" : ""));
    }
  };

  await send("Page.enable");
  await send("Runtime.enable");
  await send("Log.enable");
  await send("Emulation.setDeviceMetricsOverride", { width: 1600, height: 1000, deviceScaleFactor: 1, mobile: false });

  console.log("[0] reset runner config to defaults (off)");
  await api("POST", "/api/model/testcfg", DEFAULT_CFG);
  await send("Page.navigate", { url: URL });
  // MDL 由 model.js 顶层声明：它出现即表示该脚本（含事件绑定）已执行完
  await waitFor(`typeof MDL !== 'undefined' && document.querySelector('#mdlPath') !== null`, 20000, "index loaded");

  console.log("[1] open GGUF");
  await openModel(GGUF);
  const g = await evaluate(`({ format: MDL.data.format, tensors: document.querySelectorAll('#mdlTensorList .mdlrow').length,
    chip: document.querySelector('#mdlFormatChip').textContent.trim() })`);
  console.log("    gguf:", JSON.stringify(g));
  must(g.format === "gguf" && g.tensors === 2, "gguf not parsed as expected");
  await evaluate(`document.querySelector('#mdlTabs button[data-mtab="tensors"]').click()`);
  await evaluate(`document.querySelector('#mdlTensorList .mdlrow').click()`);
  await waitFor(`document.querySelector('#mdlDetailTitle').textContent.startsWith('张量：')`, 5000, "tensor detail");

  console.log("[2] structural self-test");
  await evaluate(`document.querySelector('#btnMdlSelfTest').click()`);
  await waitFor(`document.querySelector('#mdlDetailTitle').textContent === '结构自检'`, 30000, "selftest detail");
  const st = await evaluate(`document.querySelector('#mdlDetail').textContent`);
  must(st.includes("✓ 通过") && st.includes("结构"), "selftest detail unexpected: " + st.slice(0, 120));
  console.log("    selftest ok");

  console.log("[3] edit + save as new file (original untouched)");
  await evaluate(`document.querySelector('#btnMdlEdit').click()`);
  await waitFor(`${modalOpen("mdlEditModal")} && document.querySelector('#mdlEditStruct').style.display !== 'none'`, 5000, "edit modal");
  await waitFor(`document.querySelectorAll('#mdlEditMeta .mdleditrow').length > 0 && document.querySelectorAll('#mdlEditTensors .mdleditrow').length === 2`, 5000, "edit rows");
  const editable = await evaluate(`(() => {
    const row = document.querySelector('#mdlEditMeta .mdleditrow[data-key="general.name"]');
    const input = row.querySelector('[data-mval]');
    input.value = 'fixture-edited';
    return { disabled: input.disabled, out: document.querySelector('#mdlEditOut').value };
  })()`);
  must(!editable.disabled, "general.name should be editable");
  must(editable.out.toLowerCase().endsWith("toy.edited.gguf"), "default output path unexpected: " + editable.out);
  await evaluate(`(() => {
    document.querySelector('#mdlEditTensors .mdleditrow[data-tensor="beta"] [data-mrename]').value = 'gamma';
    return true;
  })()`);
  await shot("ui_model_edit.png");
  await evaluate(`document.querySelector('#btnMdlEditSave').click()`);
  await waitFor(`document.querySelector('#mdlEditModal').classList.contains('hidden') && document.querySelector('#mdlDetailTitle').textContent === '编辑结果自检'`,
    60000, "auto selftest after save");
  const edited = path.join(FIX, "toy.edited.gguf");
  const detail = await evaluate(`document.querySelector('#mdlDetail').textContent`);
  must(fs.existsSync(edited), "edited file missing");
  must(sha(fs.readFileSync(GGUF)) === sha(ggufBytes), "ORIGINAL FILE WAS MODIFIED");
  for (const part of ["✓ 通过", "新增张量", "gamma", "删除张量", "beta", "元数据 general.name", "fixture-edited"]) {
    must(detail.includes(part), "selftest detail missing '" + part + "': " + detail.slice(0, 200));
  }
  const names = await evaluate(`MDL.data.tensors.map((t) => t.name).join(',')`);
  must(names === "alpha,gamma", "edited tensors unexpected: " + names);
  console.log("    original untouched, edited re-parsed as", names, "|", Math.round(fs.statSync(edited).size), "bytes");
  await shot("ui_model.png");

  console.log("[4] output == original is rejected");
  await evaluate(`(() => {
    document.querySelector('#btnMdlEdit').click();
    return true;
  })()`);
  await waitFor(modalOpen("mdlEditModal"), 5000, "edit modal again");
  await evaluate(`(() => {
    document.querySelector('#mdlEditOut').value = MDL.path;
    document.querySelector('#btnMdlEditSave').click();
    return true;
  })()`);
  await waitFor(`document.querySelector('#mdlEditMsg').textContent.includes('不能与原文件相同')`, 5000, "same-path message");
  must(await evaluate(modalOpen("mdlEditModal")), "modal should stay open after rejection");
  await evaluate(`document.querySelector('#btnMdlEditCancel').click()`);
  console.log("    same path rejected in form");

  console.log("[5] safetensors rename");
  await openModel(SAFETENSORS);
  await evaluate(`document.querySelector('#btnMdlEdit').click()`);
  await waitFor(`${modalOpen("mdlEditModal")} && document.querySelector('#mdlEditStruct').style.display !== 'none'`, 5000, "st edit modal");
  await evaluate(`(() => {
    document.querySelector('#mdlEditTensors .mdleditrow[data-tensor="weight"] [data-mrename]').value = 'weight2';
    document.querySelector('#mdlEditOut').value = ${JSON.stringify(path.join(FIX, "toy.st.safetensors"))};
    document.querySelector('#btnMdlEditSave').click();
    return true;
  })()`);
  await waitFor(`document.querySelector('#mdlEditModal').classList.contains('hidden') && document.querySelector('#mdlDetailTitle').textContent === '编辑结果自检'`, 60000, "st saved");
  const stNames = await evaluate(`MDL.data.tensors.map((t) => t.name).join(',')`);
  must(stNames === "weight2", "safetensors rename unexpected: " + stNames);
  console.log("    safetensors tensor:", stNames);

  console.log("[6] unknown format: byte patch, save as new file");
  await openModel(BLOB);
  must(await evaluate(`MDL.data.format`) === "unknown", "blob should be unknown format");
  await evaluate(`document.querySelector('#btnMdlEdit').click()`);
  await waitFor(modalOpen("mdlEditModal"), 5000, "blob edit modal");
  const hiddenStruct = await evaluate(`document.querySelector('#mdlEditStruct').style.display === 'none'`);
  must(hiddenStruct, "structural section should be hidden for unknown format");
  await evaluate(`(() => {
    const row = document.querySelector('#mdlEditPatches .mdleditrow');
    row.querySelector('[data-poff]').value = '0x0';
    row.querySelector('[data-phex]').value = '90 90 90 90';
    document.querySelector('#mdlEditOut').value = ${JSON.stringify(path.join(FIX, "patch.bin"))};
    document.querySelector('#btnMdlEditSave').click();
    return true;
  })()`);
  await waitFor(`document.querySelector('#mdlEditModal').classList.contains('hidden') && document.querySelector('#mdlDetailTitle').textContent === '编辑结果自检'`, 60000, "patch saved");
  const patched = fs.readFileSync(path.join(FIX, "patch.bin"));
  must(patched.subarray(0, 4).equals(Buffer.from([0x90, 0x90, 0x90, 0x90])), "patched bytes wrong");
  must(patched.subarray(4).equals(blobBytes.subarray(4)), "bytes after patch offset changed");
  must(sha(fs.readFileSync(BLOB)) === sha(blobBytes), "BLOB ORIGINAL WAS MODIFIED");
  console.log("    patched bytes 90 90 90 90, rest identical, original untouched");

  console.log("[7] runner tab: default off, enable, run, disable");
  await evaluate(`document.querySelector('#mdlTabs button[data-mtab="run"]').click()`);
  await waitFor(`MDL_RUN.loaded`, 15000, "runner config loaded");
  const off = await evaluate(`({
    hint: document.querySelector('#mdlRunHint').textContent,
    disabled: document.querySelector('#btnMdlRun').disabled,
    checked: document.querySelector('#mdlRunEnable').checked })`);
  must(off.hint.includes("未启用（默认关闭）") && off.disabled && !off.checked, "runner should default to off: " + JSON.stringify(off));
  console.log("    default:", off.hint.slice(0, 40));
  await shot("ui_model_run.png");
  await evaluate(`(() => {
    const c = document.querySelector('#mdlRunEnable');
    c.checked = true;
    c.dispatchEvent(new Event('change', { bubbles: true }));
    return true;
  })()`);
  await waitFor(`document.querySelector('#mdlRunHint').textContent.includes('已启用') && !document.querySelector('#btnMdlRun').disabled`, 10000, "runner enabled");
  await sleep(600);
  must((await api("GET", "/api/model/runtimes")).cfg.enabled === true, "enabled state not persisted");
  // The production server deliberately accepts only a detected one-shot
  // llama.cpp CLI. Older versions used cmd.exe as an echo fixture, which is
  // rejected by design now and made this test wait for a success string until
  // it timed out. Keep a real-run path opt-in for machines with a trusted
  // runner, and otherwise verify the rejection completes in the UI.
  const runtimes = await api("GET", "/api/model/runtimes");
  const detected = runtimes.detected || {};
  const runE2E = process.env.TAKEAPART_RUNNER_E2E === "1" && detected.llama_cli;
  if (runE2E) {
    const runner = String(detected.llama_cli).replace(/\\/g, "\\\\").replace(/"/g, '\\"');
    await evaluate(`(() => {
      document.querySelector('#mdlRunCmd').value = '"${runner}" -m "{model}" -p "RB-RUN" -n 1 -c 64 -t 1';
      document.querySelector('#btnMdlRun').click();
      return true;
    })()`);
    await waitFor(`document.querySelector('#btnMdlRun').dataset.runState !== 'running'`, 60000, "runner finished");
    const run = await evaluate(`({
      out: document.querySelector('#mdlRunOut').textContent,
      info: document.querySelector('#mdlRunInfo').textContent })`);
    must(run.out.includes("RB-RUN") && run.info.includes("退出码 0"), "runner output unexpected: " + JSON.stringify(run));
    console.log("    run:", run.info, "|", run.out.slice(0, 24));
  } else {
    expectedRunnerRejection = true;
    await evaluate(`(() => {
      document.querySelector('#mdlRunCmd').value = 'cmd.exe /c echo RB-RUN {model}';
      document.querySelector('#btnMdlRun').click();
      return true;
    })()`);
    await waitFor(`document.querySelector('#btnMdlRun').dataset.runState === 'error' && !document.querySelector('#btnMdlRun').disabled`, 10000, "runner rejection");
    const rejected = await evaluate(`({
      out: document.querySelector('#mdlRunOut').textContent,
      info: document.querySelector('#mdlRunInfo').textContent })`);
    expectedRunnerRejection = false;
    must(rejected.info === "失败" && rejected.out.includes("只允许本地一次性"), "runner rejection unexpected: " + JSON.stringify(rejected));
    console.log("    no trusted llama-cli; unsafe runner rejected without hanging");
  }
  await evaluate(`(() => {
    const c = document.querySelector('#mdlRunEnable');
    c.checked = false;
    c.dispatchEvent(new Event('change', { bubbles: true }));
    return true;
  })()`);
  await waitFor(`document.querySelector('#btnMdlRun').disabled`, 10000, "runner disabled again");
  await sleep(600);
  must((await api("GET", "/api/model/runtimes")).cfg.enabled === false, "disabled state not persisted");
  console.log("    disabled again, state persisted");

  console.log("[8] errors:", errors.length ? errors : "none");
  if (errors.length) throw new Error("page errors detected");
  console.log("MODEL WEBUI TEST: PASS");
}

main().catch((e) => { console.error("MODEL WEBUI TEST FAILED:", e.message); process.exitCode = 1; })
  .finally(async () => {
    try { ws?.close(); } catch {}
    await api("POST", "/api/model/testcfg", DEFAULT_CFG).catch(() => {});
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
      await new Promise((res) => { edge.once("exit", res); setTimeout(res, 5000); });
    }
    await sleep(500);
    for (const d of [PROFILE, FIX]) {
      // Edge 退出后仍可能短暂占用 profile 里的文件，重试几次即可
      try { fs.rmSync(d, { recursive: true, force: true, maxRetries: 10, retryDelay: 300 }); } catch { /* 留给系统清理 */ }
    }
  });
