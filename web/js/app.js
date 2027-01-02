"use strict";

/* 每次启动随机生成的本地会话令牌，推荐通过一次性短时启动码 ?code= 换取令牌，
   同时兼容 ?token= 与短期小窗票据 ?launch= / ?path=。读出后立刻从地址栏抹掉所有参数，
   避免本机绝对路径或令牌残留在历史记录/地址栏/截图里；后续 API 只走请求头 */
const _BOOT_URL = (() => {
  const out = { token: "", code: "", path: "", launch: "", role: "", popup: "" };
  try {
    const params = new URLSearchParams(location.search);
    out.token = params.get("token") || "";
    out.code = params.get("code") || "";
    out.path = params.get("path") || "";
    out.launch = params.get("launch") || "";
    out.role = (params.get("role") || "").toLowerCase();
    out.popup = (params.get("popup") || "").toLowerCase();
    let dirty = false;
    for (const key of ["token", "code", "path", "launch"]) {
      if (params.has(key)) {
        params.delete(key);
        dirty = true;
      }
    }
    if (dirty) {
      const qs = params.toString();
      history.replaceState(null, "", location.pathname + (qs ? "?" + qs : "") + (location.hash || ""));
    }
  } catch (e) { /* ignore */ }
  return out;
})();
let API_TOKEN = _BOOT_URL.token;
let _BOOT_CODE = _BOOT_URL.code;
let _BOOT_EXCHANGE_PROMISE = null;
window.POPUP_SCRUBBED_PATH = _BOOT_URL.path;
window.POPUP_LAUNCH_ID = _BOOT_URL.launch;
window.POPUP_URL_ROLE = _BOOT_URL.role;

const SESSION_ID = (() => {
  try {
    const prefix = _BOOT_URL.popup ? `popup-${_BOOT_URL.popup}` : "main";
    if (!_BOOT_URL.popup) return "main";
    const rnd = (typeof crypto !== "undefined" && crypto.randomUUID)
      ? crypto.randomUUID().slice(0, 8)
      : Math.random().toString(16).slice(2, 10);
    return `${prefix}-${rnd}`;
  } catch (_) {
    return "main";
  }
})();

/* ============================ state ============================ */
const S = {
  meta: null,
  funcs: [],
  funcsTruncated: false,
  funcMap: new Map(),
  symMap: new Map(),
  imports: [],
  ws: "static",
  curEA: 0,
  curFuncEA: 0,
  curFuncName: "",
  view: "disasm",
  disasmCtx: null,          // {ea, any, max}
  debug: { active: false },
  delta: null,
  settings: {},
  strings: [],
  stringsTruncated: false,
  searchResults: [],
  searchBusy: false,
  stringsLoaded: false,
  importsLoaded: false,
  segmentsLoaded: false,
  entriesLoaded: false,
  namesLoaded: false,
  names: [],
  bookmarks: [],
  watches: [],
  dbgCur: 0,
  runToBp: null,
  watchSeq: -1,
  dbgDisasmSig: "",
  dbgDetailSig: "",
  // A stopped MI event can arrive just before GDB has answered the first
  // register query.  Keep a bounded retry budget for that stop sequence so a
  // transient empty snapshot cannot leave the register pane empty forever.
  dbgDetailRetrySeq: -1,
  dbgDetailRetryCount: 0,
  dbgView: "asm",
  dbgPseudoSig: "",
  dbgPseudoSeq: 0,
  fwText: "",
  fwPath: "",
  fwHits: [],
  fwHitsPath: "",
  fwBusy: false,
  fwLastDir: "",
  fwDirSrc: "",
  proj: { list: [], id: "", doc: null },
  hw: {
    state: null, busy: false, zoom: 1, mode: "vector", debug: null, audit: null, cross: null, pipeline: null,
    crossRunSeq: 0, resumeSeq: 0, toolSeq: 0, openSeq: 0, viewSeq: 0, serialSeq: 0, debugSeq: 0, closeBusy: false,
    showHiddenText: false,
    evidenceFilter: { query: "", layer: "", provenance: "", verification: "", minConfidence: "", expanded: false }, evidenceZoom: 1,
    hiddenLayers: new Set(), activeLayer: null, activeComp: null, activeNet: null,
    tool: "", pending: null, markers: [], measures: [], activeMark: null, annPath: null,
  },
  openBusy: false,
  polling: false,
  lastConsoleSeq: -1,
  lastDebugStop: -1,
  agent: {
    since: 0, running: false, pending: null, polling: false,
    cfg: null, brain: null, local: null, toolSig: "",
    approving: false, quickBusy: false, mcp: null, mcpBusy: false,
  },
  resources: { last: null, busy: false, requestSeq: 0 },
  tasks: { last: null, busy: false },
};

const $ = (s) => document.querySelector(s);
const $$ = (s) => Array.from(document.querySelectorAll(s));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// Keep the workbench feeling like a desktop IDE across reloads while staying
// safe in privacy-restricted webviews where storage access can throw.
const WORKSPACE_ORDER = Object.freeze(["static", "debug", "firmware", "hardware", "model", "agent"]);
const WORKSPACE_MAP = Object.freeze({
  static: "wsStatic", debug: "wsDebug", firmware: "wsFirmware",
  hardware: "wsHardware", model: "wsModel", agent: "wsAgent",
});
function uiSessionGet(key) {
  try { return window.sessionStorage.getItem(key) || ""; } catch (_) { return ""; }
}
function uiSessionSet(key, value) {
  try { window.sessionStorage.setItem(key, String(value)); } catch (_) { /* private webview */ }
}

/* ============================ helpers ============================ */
function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));
}
function hx(n) { return "0x" + Number(n).toString(16); }
function basename(p) { return String(p || "").split(/[\\/]/).pop() || ""; }
function fmtSize(n) {
  if (n < 1024) return n + " B";
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
  if (n < 1024 * 1024 * 1024) return (n / 1024 / 1024).toFixed(1) + " MB";
  return (n / 1024 / 1024 / 1024).toFixed(2) + " GB";
}
function resourceText(n) {
  n = Number(n) || 0;
  if (!n) return "未知";
  return fmtSize(n);
}
function status(msg, isErr) {
  const el = $("#statusMsg");
  el.textContent = msg;
  el.className = isErr ? "err" : "";
}

async function refreshResources() {
  const chip = $("#resourceChip");
  if (!chip || S.resources.busy) return;
  const requestSeq = ++S.resources.requestSeq;
  S.resources.busy = true;
  try {
    const r = await api("/api/resources");
    if (requestSeq !== S.resources.requestSeq) return;
    S.resources.last = r;
    chip.className = "ghost small";
    chip.textContent = `资源 ${resourceText(r.total_rss)} · 子进程 ${r.children || 0}`;
    chip.title = `主进程 ${resourceText(r.rss)}，进程树 ${resourceText(r.total_rss)}。点击清理空闲缓存，不关闭当前会话`;
    if (Number(r.total_rss || 0) >= 8 * 1024 * 1024 * 1024) chip.classList.add("resource-warn");
  } catch (e) {
    if (requestSeq !== S.resources.requestSeq) return;
    chip.textContent = "资源：不可用";
    chip.title = e.message || "资源接口不可用";
  } finally {
    if (requestSeq === S.resources.requestSeq) S.resources.busy = false;
  }
}
async function refreshTasks() {
  const chip = $("#taskChip");
  if (!chip || S.tasks.busy) return;
  S.tasks.busy = true;
  try {
    const result = await api("/api/tasks");
    const rows = Array.isArray(result.tasks) ? result.tasks : [];
    S.tasks.last = result;
    const active = rows.filter((row) => row && (row.state === "queued" || row.state === "running"));
    const failed = rows.filter((row) => row && (row.state === "failed" || row.state === "timeout"));
    chip.className = "ghost small";
    chip.textContent = active.length ? `任务 ${active.length} 运行中` : (failed.length ? `任务 ${failed.length} 需查看` : "任务：空闲");
    chip.title = failed.length ? "有失败或超时任务，请查看 /api/tasks 返回的错误原因" : "统一生命周期状态：静态、调试、探针、MCP、流水线和扩展";
    if (failed.length) chip.classList.add("resource-warn");
  } catch (e) {
    chip.textContent = "任务：不可用";
    chip.title = e.message || "任务状态接口不可用";
  } finally {
    S.tasks.busy = false;
  }
}

async function releaseResources() {
  const chip = $("#resourceChip");
  if (!chip || S.resources.busy) return;
  if (!confirm("只清理固件/流水线等空闲缓存，不会关闭当前静态、调试或硬件会话。继续？")) return;
  S.resources.busy = true;
  chip.className = "ghost small resource-busy";
  chip.textContent = "资源：释放中…";
  try {
    const r = await api("/api/resources/release", { method: "POST" });
    const reclaimed = Number(r.reclaimed || 0);
    toast(`已清理空闲缓存${reclaimed ? `，回收约 ${resourceText(reclaimed)}` : ""}`, "ok", 4500);
  } catch (e) {
    toast(e.message, "error", 5000);
  } finally {
    S.resources.busy = false;
    await refreshResources();
  }
}
function toast(msg, type = "", ms = 3800) {
  const box = $("#toasts");
  const div = document.createElement("div");
  div.className = "toast " + type;
  div.textContent = msg;
  box.appendChild(div);
  setTimeout(() => { div.style.opacity = "0"; div.style.transition = "opacity .3s"; }, ms - 320);
  setTimeout(() => div.remove(), ms);
}
function debounce(fn, ms = 140) {
  let timer = 0;
  return function (...args) {
    clearTimeout(timer);
    timer = setTimeout(() => fn.apply(this, args), ms);
  };
}

// Each launch has its own ID. A delayed close cannot stop a newer task.
// Popup roles: "owner" may reserve/claim/cancel its own tasks; "observer" is
// strictly read-only synced from the main window.
const popupKind = (new URLSearchParams(location.search).get("popup") || "").toLowerCase();
const popupRole = (() => {
  if (!popupKind) return "main";
  const urlRole = (new URLSearchParams(location.search).get("role")
    || (typeof window !== "undefined" && window.POPUP_URL_ROLE) || "").toLowerCase();
  return urlRole === "observer" ? "observer" : "owner";
})();
const popupTasks = new Map();
let popupGeneration = 0;

function isObserverPopup() {
  return Boolean(popupKind && popupRole === "observer");
}

function forgetPopupTask(id) {
  const entry = popupTasks.get(id);
  clearInterval(entry?.timer);
  popupTasks.delete(id);
}

function _appendQueryParam(url, key, value) {
  const sep = url.includes("?") ? "&" : "?";
  return `${url}${sep}${encodeURIComponent(key)}=${encodeURIComponent(value)}`;
}

async function launchTask(path, opts = {}) {
  if (!popupKind) return api(path, opts);
  if (isObserverPopup()) {
    throw Error("观察者小窗仅可只读查看，不能执行该任务");
  }
  const generation = popupGeneration;
  const reserveRes = await api("/api/ui/popup-reserve", {
    method: "POST",
    body: {
      role: popupRole,
      owner_id: typeof SESSION_ID === "string" ? SESSION_ID : "",
      kind: String(path || "").split("?")[0].slice(0, 48),
    },
  });
  const id = reserveRes && reserveRes.popup_task;
  if (!id || generation !== popupGeneration) {
    if (id) void cancelPopupTask(id);
    throw Error("小窗任务已取消");
  }
  const controller = typeof AbortController === "function" ? new AbortController() : null;
  const basePath = String(path || "").split("?")[0];
  const isChatLike = basePath === "/api/agent/chat" || basePath === "/api/agent/quick";
  const task = {
    chat: isChatLike,
    asyncServer: basePath === "/api/agent/chat",
    role: popupRole,
    running: false,
    renewing: false,
    controller,
  };
  popupTasks.set(id, task);
  task.timer = setInterval(async () => {
    if (task.renewing) return;
    task.renewing = true;
    try {
      const r = await api("/api/ui/popup-heartbeat", {
        method: "POST", body: { popup_task: id }, signal: AbortSignal.timeout(10000),
      });
      if (!r.active) forgetPopupTask(id);
    } catch (_) { /* a transient failure can recover on the next tick */ }
    finally { task.renewing = false; }
  }, 15000);
  try {
    const method = (opts.method || (opts.body !== undefined ? "POST" : "GET")).toUpperCase();
    const nextHeaders = { ...(opts.headers || {}), "X-TakeApart-Popup-Task": id };
    let reqPath = path;
    let nextOpts;
    if (method === "GET" && opts.body === undefined) {
      reqPath = _appendQueryParam(path, "popup_task", id);
      nextOpts = { ...opts, method: "GET", headers: nextHeaders };
    } else {
      nextOpts = { ...opts, headers: nextHeaders, body: { ...(opts.body || {}), popup_task: id } };
    }
    if (controller && !nextOpts.signal) {
      nextOpts.signal = controller.signal;
    }
    const result = await api(reqPath, nextOpts);
    // Chat returns on admission (background server thread). Quick overview and
    // model operations return on completion.
    if (task.asyncServer) task.running = true;
    return result;
  } catch (error) {
    // The server may have accepted the request before the response was lost.
    if (popupTasks.has(id)) void cancelPopupTask(id);
    throw error;
  } finally {
    if (!task.running) forgetPopupTask(id);
  }
}

async function cancelPopupTask(id) {
  const headers = { "Content-Type": "application/json" };
  if (API_TOKEN) headers["X-TakeApart-Token"] = API_TOKEN;
  if (typeof SESSION_ID === "string" && SESSION_ID) headers["X-TakeApart-Session"] = SESSION_ID;
  headers["X-TakeApart-Popup-Role"] = popupRole;
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const response = await fetch("/api/ui/popup-stop", {
        method: "POST", headers, keepalive: true, body: JSON.stringify({ popup_task: id }),
        signal: AbortSignal.timeout(3000),
      });
      if (response.ok) return true;
    } catch (_) { /* closing a page can interrupt the response */ }
    if (attempt < 2) await new Promise(resolve => setTimeout(resolve, 200 * (attempt + 1)));
  }
  // No further heartbeats. The server will expire this task even after a crash.
  return false;
}

async function stopPopupTasks(chatOnly = false) {
  if (!chatOnly) popupGeneration++;
  const requests = [];
  for (const [id, task] of popupTasks) {
    if (chatOnly && !task.chat) continue;
    forgetPopupTask(id);
    if (task.controller) {
      try { task.controller.abort(); } catch (_) { /* ignore */ }
    }
    requests.push(cancelPopupTask(id));
  }
  return (await Promise.all(requests)).every(Boolean);
}

function ownsPopupChat() {
  return [...popupTasks.values()].some(task => task.chat && (task.running || !task.asyncServer));
}

const API_TIMEOUT_DEFAULT_MS = 30000;
const API_TIMEOUT_LONG_MS = 300000;
const LONG_API_PREFIXES = [
  "/api/static/open", "/api/static/native-analyze", "/api/static/native-compare",
  "/api/static/export_c", "/api/fw/scan", "/api/fw/deep", "/api/fw/extract",
  "/api/fw/diff", "/api/fw/health", "/api/hw/open", "/api/hw/view",
  "/api/hw/cross", "/api/hw/audit", "/api/hwmap/load", "/api/hwmap/apply",
  "/api/model/open", "/api/model/strings", "/api/model/edit", "/api/model/patch",
  "/api/model/selftest", "/api/model/run", "/api/pipeline/run",
  "/api/agent/quick", "/api/agent/local/prepare", "/api/upload",
];
const _wsControllers = new Map();
const _netState = { offline: false, lastMessage: "" };

function _inferWorkspace(path) {
  const p = String(path || "");
  if (p.startsWith("/api/static/")) return "static";
  if (p.startsWith("/api/debug/") || p.startsWith("/api/emu/")) return "debug";
  if (p.startsWith("/api/fw/")) return "firmware";
  if (p.startsWith("/api/hw")) return "hardware";
  if (p.startsWith("/api/model/")) return "model";
  if (p.startsWith("/api/agent/") || p.startsWith("/api/mcp/")) return "agent";
  if (p.startsWith("/api/pipeline/")) return "pipeline";
  return "";
}

function _isLongApi(path, opts) {
  if (opts && opts.longTask) return true;
  const clean = String(path || "").split("?")[0];
  return LONG_API_PREFIXES.some((prefix) => clean === prefix || clean.startsWith(prefix + "/"));
}

function _trackWorkspaceController(ws, ctrl) {
  if (!ws || !ctrl) return;
  let bag = _wsControllers.get(ws);
  if (!bag) {
    bag = new Set();
    _wsControllers.set(ws, bag);
  }
  bag.add(ctrl);
}

function _untrackWorkspaceController(ws, ctrl) {
  const bag = ws && _wsControllers.get(ws);
  if (!bag) return;
  bag.delete(ctrl);
  if (!bag.size) _wsControllers.delete(ws);
}

function abortWorkspaceRequests(workspace, reason = "workspace-reset") {
  const bag = _wsControllers.get(workspace);
  if (!bag) return 0;
  let count = 0;
  for (const ctrl of Array.from(bag)) {
    bag.delete(ctrl);
    try { ctrl.abort(reason); count++; } catch (_) { /* ignore */ }
  }
  _wsControllers.delete(workspace);
  return count;
}

function abortAllRequests(reason = "teardown") {
  let count = 0;
  for (const ws of Array.from(_wsControllers.keys())) {
    count += abortWorkspaceRequests(ws, reason);
  }
  return count;
}

function _setNetworkStatus(offline, message) {
  _netState.offline = Boolean(offline);
  _netState.lastMessage = message || "";
  try {
    const el = typeof $ === "function" ? $("#statusMsg") : null;
    if (!el) return;
    if (offline) {
      el.textContent = message || "本地服务连接已断开，请检查服务后重试";
      el.className = "err";
      el.dataset.netState = "disconnected";
    } else if (el.dataset.netState === "disconnected") {
      el.textContent = "已恢复连接";
      el.className = "";
      delete el.dataset.netState;
    }
  } catch (_) { /* headless VM */ }
}

async function _ensureBootToken() {
  if (API_TOKEN || typeof _BOOT_CODE !== "string" || !_BOOT_CODE) return;
  if (!_BOOT_EXCHANGE_PROMISE) {
    const code = _BOOT_CODE;
    _BOOT_CODE = "";
    _BOOT_EXCHANGE_PROMISE = fetch("/api/auth/exchange", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code }),
    }).then(async (res) => {
      if (!res.ok) return;
      const data = await res.json().catch(() => ({}));
      if (data && data.token) API_TOKEN = String(data.token);
    }).catch(() => { /* ignore */ }).finally(() => { _BOOT_EXCHANGE_PROMISE = null; });
  }
  await _BOOT_EXCHANGE_PROMISE;
}

async function api(path, opts = {}) {
  if (!API_TOKEN && typeof _BOOT_CODE === "string" && _BOOT_CODE && path !== "/api/auth/exchange") {
    await _ensureBootToken();
  }
  const init = { method: opts.method || "GET", headers: { ...(opts.headers || {}) } };
  if (API_TOKEN) init.headers["X-TakeApart-Token"] = API_TOKEN;
  if (typeof SESSION_ID === "string" && SESSION_ID) init.headers["X-TakeApart-Session"] = SESSION_ID;
  init.headers["X-TakeApart-Popup-Role"] = popupRole;
  if (opts.body !== undefined) {
    init.headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(opts.body);
  }
  const ws = opts.workspace !== undefined ? opts.workspace : _inferWorkspace(path);
  const timeoutMs = Number.isFinite(Number(opts.timeoutMs)) && Number(opts.timeoutMs) > 0
    ? Number(opts.timeoutMs)
    : (_isLongApi(path, opts) ? API_TIMEOUT_LONG_MS : API_TIMEOUT_DEFAULT_MS);
  const ctrl = typeof AbortController === "function" ? new AbortController() : null;
  let timedOut = false;
  let timer = 0;
  let onExternalAbort = null;
  if (ctrl) {
    init.signal = ctrl.signal;
    if (opts.signal) {
      if (opts.signal.aborted) {
        ctrl.abort(opts.signal.reason || "aborted");
      } else {
        onExternalAbort = () => ctrl.abort(opts.signal.reason || "aborted");
        opts.signal.addEventListener("abort", onExternalAbort, { once: true });
      }
    }
    if (ws && !opts.noWorkspaceAbort) _trackWorkspaceController(ws, ctrl);
    timer = setTimeout(() => {
      timedOut = true;
      try { ctrl.abort("timeout"); } catch (_) { /* ignore */ }
    }, timeoutMs);
  } else if (opts.signal) {
    init.signal = opts.signal;
  }
  let r;
  try {
    r = await fetch(path, init);
  } catch (err) {
    if (timedOut) {
      const msg = `请求超时（>${Math.round(timeoutMs / 1000)}s），可重试`;
      _setNetworkStatus(true, msg);
      const e = new Error(msg);
      e.code = "TIMEOUT";
      e.retryable = true;
      throw e;
    }
    if (err && err.name === "AbortError") {
      const e = new Error("请求已取消");
      e.code = "ABORTED";
      throw e;
    }
    const msg = "与本地服务断开连接，请确认服务运行后重试";
    _setNetworkStatus(true, msg);
    const e = new Error(msg);
    e.code = "NETWORK";
    e.retryable = true;
    throw e;
  } finally {
    if (timer) clearTimeout(timer);
    if (ctrl && ws) _untrackWorkspaceController(ws, ctrl);
    if (onExternalAbort && opts.signal) {
      try { opts.signal.removeEventListener("abort", onExternalAbort); } catch (_) { /* ignore */ }
    }
  }
  if (_netState.offline) _setNetworkStatus(false, "");
  let data = null;
  try { data = await r.json(); } catch (e) { data = null; }
  if (!r.ok) {
    const rawDetail = data && (data.detail || data.error) ? (data.detail || data.error) : `HTTP ${r.status}`;
    const detailText = typeof rawDetail === "string" ? rawDetail : JSON.stringify(rawDetail);
    const cid = (data && data.correlation_id)
      || (r.headers && typeof r.headers.get === "function" ? r.headers.get("X-TakeApart-Correlation-Id") : "")
      || "";
    const msg = r.status >= 500 && cid ? `${detailText}（追踪号: ${cid}）` : detailText;
    const err = new Error(msg);
    err.status = r.status;
    err.errorCode = (data && data.error_code) || "";
    err.correlationId = cid;
    err.payload = data;
    err.retryable = r.status >= 500 || r.status === 408 || r.status === 429;
    throw err;
  }
  return data;
}

/* ============================ syntax coloring ============================ */
const ASM_RE = new RegExp(
  "(;[^\\n]*)" +                                                   // 1 comment
  "|(\"(?:[^\"\\\\]|\\\\.)*\"|'(?:[^'\\\\]|\\\\.)*')" +            // 2 string
  "|(0x[0-9a-fA-F]+|\\b\\d+\\b)" +                                 // 3 number
  "|\\b(call|jmp|j[a-z]{1,3}|loop[a-z]*|ret[fn]?|leave|enter|push|pop[a-z]*|" +
  "mov[a-z]*|lea|add[a-z]*|adc|sub[a-z]*|sbb|mul[a-z]*|imul|div[a-z]*|idiv|and[a-z]*|or[a-z]*|xor[a-z]*|eor[a-z]*|not|neg|" +
  "shl|shr|sar|sal|sll[a-z]*|srl[a-z]*|sra[a-z]*|rol|ror|rcl|rcr|inc|dec|cmp[a-z]*|cmn|tst|test|nop|int3?|syscall|sysenter|hlt|" +
  "ud2|xchg|cmpxchg|set[a-z]{1,3}|cmov[a-z]{1,3}|endbr64|endbr32|" +
  "blx?|bx|b\\.[a-z]{2}|b(?:eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le|al|eqz|nez|ltz|gez|gtz|lez|ltu|geu)|" +
  "cbn?z|tbn?z|ldr[a-z]*|str[a-z]*|ldp|stp|ldm[a-z]*|stm[a-z]*|adrp?|svc|mrs|msr|dmb|dsb|isb|" +
  "jalr?|jr|auipc|lui|lw|lh|lhu|lb|lbu|ld|lwu|sw|sh|sb|sd|slt[a-z]*|ecall|ebreak|mret|sret|csrr[a-z]*|" +
  "align|db|dw|dd|dq|ptr|offset|short|near|far|large|extrn|public|assume|byte|word|dword|qword|tbyte|" +
  "xmmword|ymmword|real4|real8|real10|code|data|proc|endp|struct|ends|union|enum|" +
  "segment|equ|org|include|model|stack|low|high)\\b" +             // 4 keyword
  "|(\\$?(?:zero|at|v[01]|k[01]|gp|tp|fp|ra|lr|pc|cpsr|spsr|xpsr)|" +
  "\\b(?:r(?:ax|bx|cx|dx|si|di|bp|sp|ip|[0-9]|1[0-5])[dwb]?|" +
  "e(?:ax|bx|cx|dx|si|di|bp|sp|ip|flags)|[xw](?:[0-9]|[12][0-9]|30)|" +
  "a[0-7]|t[0-9]|s(?:[0-9]|1[01])|[abcd][lh]|al|ah|bl|bh|cl|ch|dl|dh|" +
  "sil|dil|spl|bpl|sp|xmm\\d+|ymm\\d+|zmm\\d+|st\\d*|cs|ds|es|fs|gs|ss)\\b)" +  // 5 register
  "|([A-Za-z_$?@][A-Za-z0-9_$?@]*)",                               // 6 identifier
  "gi"
);

function colorAsm(text, links) {
  text = text || "";
  let out = "", last = 0, m;
  ASM_RE.lastIndex = 0;
  while ((m = ASM_RE.exec(text)) !== null) {
    out += esc(text.slice(last, m.index));
    let cls = "num";
    if (m[1]) cls = "cmt";
    else if (m[2]) cls = "str";
    else if (m[3]) cls = "num";
    else if (m[4]) cls = "kw";
    else if (m[5]) cls = "reg";
    else if (m[6]) {
      const name = m[6];
      const glued = m.index > 0 && /[0-9A-Za-z_$?@]/.test(text[m.index - 1]);
      if (links && !glued) {
        const ea = (S.symMap && S.symMap.get(name)) || 0;
        out += `<span class="sym" data-sym="${esc(name)}"${ea ? ` data-ea="${ea}"` : ""} title="跳转到 ${esc(name)}">${esc(name)}</span>`;
      } else {
        out += esc(name);
      }
      last = m.index + m[0].length;
      continue;
    }
    out += `<span class="${cls}">${esc(m[0])}</span>`;
    last = m.index + m[0].length;
    if (m[0].length === 0) { ASM_RE.lastIndex++; }
  }
  return out + esc(text.slice(last));
}

const C_RE = new RegExp(
  "(\\/\\*[\\s\\S]*?\\*\\/|\\/\\/[^\\n]*)" +                        // 1 comment
  "|(\"(?:[^\"\\\\]|\\\\.)*\"|'(?:[^'\\\\]|\\\\.)*')" +             // 2 string
  "|(0x[0-9a-fA-F]+|\\b\\d+\\b)" +                                  // 3 number
  "|\\b(if|else|for|while|do|return|break|continue|switch|case|default|goto|" +
  "sizeof|typedef|struct|union|enum|static|const|extern|volatile|register|inline|" +
  "__fastcall|__thiscall|__cdecl|__stdcall|void|int|char|short|long|float|double|" +
  "unsigned|signed|__int64|__int32|__int16|__int8|_QWORD|_DWORD|_WORD|_BYTE|_BOOL|" +
  "bool|true|false|NULL|nullptr)\\b" +                              // 4 keyword
  "|([A-Za-z_$][A-Za-z0-9_$]*)",                                   // 5 identifier
  "g"
);

const AUTO_NAME_RE = /^(?:j_)?(?:sub|loc|locret|byte|word|dword|qword|xmmword|ymmword|off|unk|stru|asc|algn|flt|dbl|nullsub|unknown_libname|def)_[0-9a-f]+$/i;

function cSymInfo(name) {
  if (!name) return null;
  const ea = S.symMap && S.symMap.get(name);
  if (ea) return { ea };
  if (AUTO_NAME_RE.test(name)) return { ea: 0 };
  return null;
}

function colorC(text, links) {
  text = text || "";
  let out = "", last = 0, m;
  C_RE.lastIndex = 0;
  while ((m = C_RE.exec(text)) !== null) {
    out += esc(text.slice(last, m.index));
    let cls = "num";
    if (m[1]) cls = "cmt";
    else if (m[2]) cls = "str";
    else if (m[3]) cls = "num";
    else if (m[4]) cls = "kw";
    else if (m[5]) {
      const name = m[5];
      const glued = m.index > 0 && /[0-9A-Za-z_$]/.test(text[m.index - 1]);
      const sym = links && !glued ? cSymInfo(name) : null;
      if (sym) {
        out += `<span class="sym" data-sym="${esc(name)}"${sym.ea ? ` data-ea="${sym.ea}"` : ""} title="跳转到 ${esc(name)}">${esc(name)}</span>`;
      } else {
        out += esc(name);
      }
      last = m.index + m[0].length;
      continue;
    }
    out += `<span class="${cls}">${esc(m[0])}</span>`;
    last = m.index + m[0].length;
    if (m[0].length === 0) { C_RE.lastIndex++; }
  }
  return out + esc(text.slice(last));
}

/* ============================ file open ============================ */
const HW_EXT = /\.(schdoc|pcbdoc|pcblib|schlib|prjpcb|kicad_sch|kicad_pcb|kicad_pro|pdf)$/i;
function hwIsFile(path) { return HW_EXT.test(String(path || "").trim()); }
const MODEL_EXT = /\.(gguf|ggml|safetensors|onnx|pt|pth|ckpt|pkl|pickle|joblib|pdmodel|pdparams|rknn|rkllm|tflite|mlmodel|h5|hdf5|npz|npy|ncnn|param)$/i;
function mdlIsFile(path) { return MODEL_EXT.test(String(path || "").trim()); }

function setOpenBusy(busy) {
  S.openBusy = busy;
  const btn = $("#btnOpen");
  btn.disabled = busy;
  btn.textContent = busy ? "分析中…" : "打开";
  const closeBtn = $("#btnStaticClose");
  if (closeBtn && busy) closeBtn.classList.remove("hidden");
  if (!busy) { $("#jobChip").classList.add("hidden"); }
}

function hwmapIsFile(path) {
  return /\.(?:dtb|dts|dtsi|svd)(?:$|\?)/i.test(String(path || "").trim());
}

// Static opening spans several requests. Closing the target while Ghidra is
// still starting must invalidate the whole workflow before a late poll can
// repopulate the closed view.
let openRequestSeq = 0;
let stringsRequestSeq = 0;
let staticViewEpoch = 0;
let decompRequestSeq = 0;
let pseudoRequestSeq = 0;
let hexRequestSeq = 0;
let xrefRequestSeq = 0;
let segmentsRequestSeq = 0;
let entriesRequestSeq = 0;
let disasmRequestSeq = 0;

function invalidateStaticPaneRequests() {
  staticViewEpoch += 1;
  decompRequestSeq += 1;
  pseudoRequestSeq += 1;
  hexRequestSeq += 1;
  xrefRequestSeq += 1;
  segmentsRequestSeq += 1;
  entriesRequestSeq += 1;
  disasmRequestSeq += 1;
}

async function openFile(path) {
  if (S.openBusy) return;
  path = (path || "").trim().replace(/^"|"$/g, "");
  if (!path) { toast("请输入文件路径", "error"); return; }
  if (hwmapIsFile(path) && window.taLoadHwmap) {
    await window.taLoadHwmap(path);
    return;
  }
  if (hwIsFile(path)) {
    $("#hwPath").value = path;
    setWorkspace("hardware");
    await openHardware(path);
    return;
  }
  if (mdlIsFile(path) && window.mdlOpen) {
    $("#mdlPath").value = path;
    setWorkspace("model");
    await window.mdlOpen(path);
    return;
  }
  const requestSeq = ++openRequestSeq;
  stringsRequestSeq += 1;
  invalidateStaticPaneRequests();
  abortWorkspaceRequests("static", "switch-file");
  if (S.meta && S.meta.path !== path) {
    // 切换静态目标：先关闭旧目标并结束 Ghidra worker，避免 JVM 原生内存累积
    await staticClose(true, false);
  }
  if (requestSeq !== openRequestSeq) return;
  setOpenBusy(true);
  S.stringsLoaded = S.importsLoaded = S.segmentsLoaded = S.entriesLoaded = false;
  S.strings = [];
  S.searchResults = [];
  try {
    const body = { path };
    const proc = ($("#fwArch") && $("#fwArch").value || "").trim();
    const base = ($("#fwBase") && $("#fwBase").value || "").trim();
    const entry = ($("#fwEntry") && $("#fwEntry").value || "").trim();
    if (proc) body.proc = proc;
    if (base) body.base = base;
    if (entry) body.entry = entry;
    await api("/api/static/open", { method: "POST", body });
    if (requestSeq !== openRequestSeq) return;
    const completed = await pollOpenJob(requestSeq);
    if (!completed || requestSeq !== openRequestSeq) return;
    setWorkspace("static");
  } catch (e) {
    if (requestSeq !== openRequestSeq) return;
    setOpenBusy(false);
    status(e.message, true);
    toast(e.message, "error", 6000);
    $("#jobChip").classList.add("hidden");
  }
}

function uploadDroppedFile(file, onProgress) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open("POST", `/api/upload?name=${encodeURIComponent(file.name || "drop.bin")}`);
    xhr.setRequestHeader("Content-Type", "application/octet-stream");
    if (API_TOKEN) xhr.setRequestHeader("X-TakeApart-Token", API_TOKEN);
    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable && onProgress) onProgress(e.loaded / e.total);
    };
    xhr.onload = () => {
      let d = null;
      try { d = JSON.parse(xhr.responseText || "null"); } catch (e) { d = null; }
      if (xhr.status >= 200 && xhr.status < 300 && d && d.path) resolve(d);
      else reject(new Error((d && (d.detail || d.error)) || `HTTP ${xhr.status}`));
    };
    xhr.onerror = () => reject(new Error("上传失败：本地服务不可达"));
    xhr.send(file);
  });
}

async function dropOpenFile(file) {
  if ((S.ws === "static" && S.openBusy) || (S.ws === "firmware" && S.fwBusy) ||
      (S.ws === "hardware" && S.hw.busy) ||
      (S.ws === "model" && window.mdlIsBusy && window.mdlIsBusy())) {
    toast("当前任务还没结束，稍后再拖入文件", "error", 3500);
    return;
  }
  const ov = $("#dropOverlay");
  const msg = ov.querySelector(".dropmsg");
  const bar = ov.querySelector(".dropbar span");
  ov.classList.remove("hidden");
  ov.classList.add("busy");
  bar.style.width = "0%";
  msg.textContent = `正在接收 ${file.name}（0%）`;
  try {
    const r = await uploadDroppedFile(file, (p) => {
      const pct = Math.round(p * 100);
      msg.textContent = `正在接收 ${file.name}（${pct}%）`;
      bar.style.width = pct + "%";
    });
    ov.classList.add("hidden");
    ov.classList.remove("busy");
    toast(`已接收 ${r.name} · ${fmtSize(r.size)}`, "ok", 2600);
    if (hwmapIsFile(r.path) && window.taLoadHwmap) {
      await window.taLoadHwmap(r.path);
      return;
    }
    if (S.ws === "firmware") {
      $("#fwPath").value = r.path;
      setWorkspace("firmware");
      await runFwScan();
      return;
    }
    if (S.ws === "hardware" || hwIsFile(r.path)) {
      $("#hwPath").value = r.path;
      setWorkspace("hardware");
      await openHardware(r.path);
      return;
    }
    if ((r.hint || mdlIsFile(r.path)) && window.mdlOpen) {
      $("#mdlPath").value = r.path;
      setWorkspace("model");
      await window.mdlOpen(r.path);
      return;
    }
    $("#filePath").value = r.path;
    setWorkspace("static");
    await openFile(r.path);
  } catch (e) {
    ov.classList.add("hidden");
    ov.classList.remove("busy");
    status(e.message, true);
    toast(e.message, "error", 6000);
  }
}

function wireDrop() {
  const ov = $("#dropOverlay");
  if (!ov) return;
  let depth = 0;
  const hasFiles = (e) => !!(e.dataTransfer && Array.from(e.dataTransfer.types || []).includes("Files"));
  const show = () => ov.classList.remove("hidden");
  window.addEventListener("dragenter", (e) => {
    if (!hasFiles(e)) return;
    e.preventDefault();
    depth++;
    show();
  });
  window.addEventListener("dragover", (e) => {
    if (!hasFiles(e)) return;
    e.preventDefault();
    e.dataTransfer.dropEffect = "copy";
    show();
  });
  window.addEventListener("dragleave", (e) => {
    if (!hasFiles(e)) return;
    depth = Math.max(0, depth - 1);
    if (!depth) ov.classList.add("hidden");
  });
  window.addEventListener("drop", async (e) => {
    if (!hasFiles(e)) return;
    e.preventDefault();
    depth = 0;
    const files = Array.from(e.dataTransfer.files || []);
    ov.classList.add("hidden");
    if (!files.length) return;
    if (files.length > 1) toast("一次只打开一个文件，已取第一个", "", 3000);
    await dropOpenFile(files[0]);
  });
}

async function pollOpenJob(requestSeq = openRequestSeq) {
  const chip = $("#jobChip");
  if (requestSeq !== openRequestSeq) return false;
  chip.classList.remove("hidden");
  for (;;) {
    const st = await api("/api/static/status");
    if (requestSeq !== openRequestSeq) return false;
    const job = st.job || {};
    if (job.state === "running") {
      chip.className = "chip busy";
      chip.textContent = `Ghidra 分析中… ${job.elapsed || 0}s` + (job.note ? ` · ${job.note}` : "");
      chip.title = job.note || "";
      await sleep(500);
      continue;
    }
    if (job.state === "error") {
      chip.className = "chip err";
      chip.textContent = "分析失败";
      throw new Error(job.error || "静态分析失败");
    }
    if (job.state === "done" && job.meta) {
      chip.classList.add("hidden");
      await onOpened(job.meta, requestSeq);
      return requestSeq === openRequestSeq;
    }
    chip.classList.add("hidden");
    return true;
  }
}

function cnFormat(f) {
  if (!f) return "未知格式";
  return f
    .replace(/^Portable executable for (.+?) \(PE\)$/i, "PE 可执行文件（$1）")
    .replace(/^Executable file \(ELF\)$/i, "ELF 可执行文件")
    .replace(/^ELF(\d+) for (.+)$/i, "ELF$1（$2）")
    .replace(/^Binary file$/i, "原始二进制")
    .replace(/^PE64$/, "PE32+ 可执行文件").replace(/^PE32$/, "PE32 可执行文件")
    .replace(/^ELF64$/, "ELF64 可执行文件").replace(/^ELF32$/, "ELF32 可执行文件")
    .replace(/^RAW$/, "原始二进制（裸镜像）")
    .replace(/^Mach-O/i, "Mach-O 可执行文件")
    .replace(/^MS-DOS executable$/i, "DOS 可执行文件");
}

async function staticClose(silent = false, invalidate = true) {
  if (invalidate) openRequestSeq += 1;
  if (invalidate) stringsRequestSeq += 1;
  if (invalidate) invalidateStaticPaneRequests();
  const had = !!(S.meta || S.openBusy);
  if (had) {
    try { await api("/api/static/close", { method: "POST" }); }
    catch (e) { if (!silent) toast(e.message, "error", 5000); }
  }
  S.meta = null;
  S.curEA = 0; S.curFuncEA = 0; S.curFuncName = "";
  S.disasmCtx = null;
  S.lastDisasmLines = [];
  S.funcs = []; S.imports = []; S.names = []; S.strings = []; S.searchResults = [];
  S.funcMap = new Map(); S.symMap = new Map();
  S.stringsLoaded = S.importsLoaded = S.segmentsLoaded = S.entriesLoaded = false;
  S.namesLoaded = false;
  if (window.taNavClear) window.taNavClear();
  if (window.taOnStaticClosed) window.taOnStaticClosed();
  const chip = $("#fileChip");
  chip.className = "chip gray";
  chip.textContent = "未打开文件";
  chip.title = "";
  $("#statusRight").textContent = "";
  $("#jobChip").classList.add("hidden");
  $("#funcList").innerHTML = `<div class="panehint">先打开一个文件</div>`;
  $("#funcCount").textContent = "";
  $("#nameList").innerHTML = ""; $("#nameCount").textContent = "";
  $("#strList").innerHTML = ""; $("#strCount").textContent = "";
  $("#searchList").innerHTML = ""; $("#searchCount").textContent = "";
  $("#impList").innerHTML = ""; $("#segList").innerHTML = "";
  const entryList = $("#entryList"); if (entryList) entryList.innerHTML = "";
  const entryCount = $("#entryCount"); if (entryCount) entryCount.textContent = "";
  $("#disasm").innerHTML = ""; $("#disasm").classList.add("hidden");
  const cfgBox = $("#cfgGraph");
  if (cfgBox) cfgBox.innerHTML = "";
  $("#decomp").innerHTML = ""; $("#pseudo").innerHTML = ""; $("#hex").innerHTML = "";
  $("#welcome").classList.remove("hidden");
  $("#editbar").classList.add("hidden");
  $("#xrefBox").classList.add("hidden");
  $("#curLoc").textContent = "";
  const closeBtn = $("#btnStaticClose");
  if (closeBtn) closeBtn.classList.add("hidden");
  setOpenBusy(false);
  if (had) status("已关闭静态目标，Ghidra 内存已释放");
}

async function onOpened(meta, requestSeq = openRequestSeq) {
  if (requestSeq !== openRequestSeq) return false;
  S.meta = meta;
  const chip = $("#fileChip");
  chip.className = "chip ok";
  chip.textContent = `${basename(meta.path)} · ${cnFormat(meta.format)} · ${meta.bits} 位`;
  chip.title = meta.path;
  const closeBtn = $("#btnStaticClose");
  if (closeBtn) closeBtn.classList.remove("hidden");
  $("#statusRight").textContent = `${cnFormat(meta.format)} | ${meta.proc || ""} | ${meta.func_count} 个函数` + (meta.analysis_partial ? "（仅入口）" : "");
  status(`已打开 ${meta.path}（${meta.func_count} 个函数）` + (meta.analysis_note ? ` · ${meta.analysis_note}` : ""));
  if (meta.analysis_partial && meta.analysis_note) toast(meta.analysis_note, "busy", 9000);
  $("#welcome").classList.add("hidden");
  $("#disasm").classList.remove("hidden");
  S.funcs = [];
  S.imports = [];
  S.names = [];
  S.strings = [];
  S.searchResults = [];
  S.stringsTruncated = false;
  S.funcMap = new Map();
  S.symMap = new Map();
  S.stringsLoaded = S.importsLoaded = S.segmentsLoaded = S.entriesLoaded = false;
  S.namesLoaded = false;
  S.dbgCur = 0;
  $("#nameList").innerHTML = "";
  $("#nameCount").textContent = "";
  $("#strList").innerHTML = "";
  $("#strCount").textContent = "";
  if ($("#strFilter")) $("#strFilter").value = "";
  $("#searchList").innerHTML = "";
  $("#searchCount").textContent = "";
  if ($("#searchHint")) $("#searchHint").textContent = "在已初始化段中搜索；?? 为通配字节，文本会自动转十六进制，点击结果跳转十六进制视图";
  S.curEA = 0; S.curFuncEA = 0; S.curFuncName = "";
  loadBookmarks();
  await loadFunctions(requestSeq);
  if (requestSeq !== openRequestSeq) return false;
  loadImports(requestSeq);
  loadNames(requestSeq);
  let start = 0;
  if (meta.entry) {
    const hit = S.funcs.find((f) => f.ea === meta.entry);
    start = hit ? hit.ea : meta.entry;
  }
  if (!start && S.funcs.length) start = S.funcs[0].ea;
  if (start) {
    const f = S.funcs.find((x) => x.ea === start);
    if (f) await openFunction(start, f.name, requestSeq);
    else await gotoEA(start, requestSeq);
  }
  if (requestSeq !== openRequestSeq) return false;
  try {
    S.settings.last_path = meta.path;
    await api("/api/settings", { method: "POST", body: { last_path: meta.path } });
  } catch (e) { /* ignore */ }
  if (requestSeq !== openRequestSeq) return false;
  setOpenBusy(false);
  return true;
}

function rebuildSymMap() {
  const funcs = new Map();
  for (const f of S.funcs || []) {
    if (f.name) funcs.set(f.name, f.ea);
  }
  const syms = new Map(funcs);
  for (const im of S.imports || []) {
    if (im.name && im.ea) syms.set(im.name, im.ea);
  }
  for (const x of S.names || []) {
    if (x.name && x.ea) syms.set(x.name, x.ea);
  }
  S.funcMap = funcs;
  S.symMap = syms;
}

async function loadFunctions(requestSeq = openRequestSeq) {
  try {
    const data = await api("/api/static/functions?max=60000");
    if (requestSeq !== openRequestSeq) return false;
    S.funcs = data.functions || [];
    S.funcsTruncated = !!data.truncated;
    rebuildSymMap();
    renderFunctions("");
    return true;
  } catch (e) {
    if (requestSeq !== openRequestSeq) return false;
    toast("读取函数列表失败: " + e.message, "error");
    return false;
  }
}

function renderFunctions(filter) {
  filter = (filter || "").toLowerCase().trim();
  const list = $("#funcList");
  let arr = S.funcs;
  if (filter) {
    arr = arr.filter((f) =>
      (f.name || "").toLowerCase().includes(filter) ||
      hx(f.ea).includes(filter) ||
      String(f.ea).includes(filter));
  }
  const CAP = 4000;
  const shown = arr.slice(0, CAP);
  const rows = shown.map((f) => {
    const cls = ["item"];
    if (f.ea === S.curFuncEA) cls.push("active");
    if (f.lib) cls.push("lib");
    return `<div class="${cls.join(" ")}" data-ea="${f.ea}">
      <span class="fname" title="${esc(f.name)}">${esc(f.name || "sub_" + Number(f.ea).toString(16))}</span>
      ${f.thunk ? '<span class="badge">thunk</span>' : ""}
      <span class="faddr">${hx(f.ea)}</span>
    </div>`;
  });
  list.innerHTML = rows.join("") || `<div class="panehint">${S.meta ? "没有匹配的函数" : "先打开一个文件"}</div>`;
  const count = $("#funcCount");
  count.textContent = S.meta
    ? `共 ${S.funcs.length} 个函数${S.funcsTruncated ? "（已截断）" : ""}${arr.length > CAP ? `，显示前 ${CAP}` : filter ? `，匹配 ${arr.length}` : ""}`
    : "";
}

function markActiveFunc() {
  $$("#funcList .item").forEach((el) => {
    el.classList.toggle("active", Number(el.dataset.ea) === S.curFuncEA);
  });
}

/* ============================ disassembly ============================ */
async function openFunction(ea, name, requestSeq = openRequestSeq) {
  S.curFuncEA = ea;
  S.curFuncName = name || "";
  const loaded = await loadDisasmCtx({ ea, any: 0, max: 4000 }, { select: ea, scroll: true, requestSeq });
  if (!loaded) return;
  if (requestSeq !== openRequestSeq) return;
  markActiveFunc();
  if (S.view === "decomp") loadDecomp(ea);
  if (S.view === "pseudo") loadPseudo(ea);
}

async function gotoEA(ea, requestSeq = null) {
  const opts = { select: ea, scroll: true };
  if (requestSeq != null) opts.requestSeq = requestSeq;
  const loaded = await loadDisasmCtx({ ea, any: 1, max: 300 }, opts);
  if (!loaded) return;
  if (requestSeq != null && requestSeq !== openRequestSeq) return;
  showView("disasm");
}

async function loadDisasmCtx(ctx, opts = {}) {
  const url = `/api/static/disasm?ea=${ctx.ea}&any=${ctx.any}&max=${ctx.max}`;
  const requestSeq = ++disasmRequestSeq;
  status("读取反汇编…");
  try {
    const data = await api(url);
    if (requestSeq !== disasmRequestSeq || (opts.requestSeq != null && opts.requestSeq !== openRequestSeq)) return false;
    S.disasmCtx = ctx;
    if (ctx.any === 0) { S.curFuncEA = data.start; if (!S.curFuncName) S.curFuncName = data.name || ""; }
    else { S.curFuncEA = 0; S.curFuncName = data.name || ""; }
    renderDisasm(data.lines || [], opts.select ?? ctx.ea, ctx);
    S.curEA = opts.select ?? ctx.ea;
    syncEditbar();
    updateCurLoc(data.name, data.start);
    $("#gotoAddr").value = hx(S.curEA);
    status(`已载入 ${data.name || hx(ctx.ea)}（${(data.lines || []).length} 行）`);
    return true;
  } catch (e) {
    if (requestSeq !== disasmRequestSeq || (opts.requestSeq != null && opts.requestSeq !== openRequestSeq)) return false;
    status(e.message, true);
    toast(e.message, "error", 5000);
    return false;
  }
}

function renderDisasm(lines, selectEA, ctx) {
  S.lastDisasmLines = lines || [];
  const pcStatic = (S.debug && S.debug.stopped && !S.debug.exited && S.delta != null && S.debug.pc != null)
    ? S.debug.pc - S.delta : null;
  const html = lines.map((l) => {
    const cls = ["line"];
    if (l.ea === selectEA) cls.push("selected");
    if (pcStatic != null && l.ea === pcStatic) cls.push("pc");
    const ref = (l.ref != null)
      ? `<span class="refchip" data-ref="${l.ref}" title="跳转到 ${hx(l.ref)}">→ ${esc(l.ref_name || hx(l.ref))}</span>`
      : "";
    const cmt = l.cmt ? `<span class="cmt">  ; ${esc(l.cmt)}</span>` : "";
    return `<div class="${cls.join(" ")}" data-ea="${l.ea}" data-cmt="${esc(l.cmt || "")}">
      <span class="addr">${hx(l.ea)}</span>
      <span class="bytes">${esc(l.bytes)}</span>
      <span class="txt">${colorAsm(l.text, true)}${ref}${cmt}</span>
    </div>`;
  });
  const box = $("#disasm");
  $("#welcome").classList.add("hidden");
  box.classList.remove("hidden");
  box.innerHTML = html.join("") || `<div class="panehint">此处没有可反汇编的内容</div>`;
  if (selectEA) {
    const row = box.querySelector(`.line[data-ea="${selectEA}"]`);
    if (row) row.scrollIntoView({ block: "center" });
  }
  if (S.view === "cfg" && window.taRenderCfg) window.taRenderCfg();
  if (window.taNavRecord) window.taNavRecord();
  if (window.taSyncUiContext) window.taSyncUiContext();
}

function selectLine(row) {
  if (!row) return;
  S.curEA = Number(row.dataset.ea);
  $$("#disasm .line.selected").forEach((el) => el.classList.remove("selected"));
  row.classList.add("selected");
  $("#gotoAddr").value = hx(S.curEA);
  syncEditbar();
  updateCurLoc(S.curFuncName, S.curFuncEA || S.curEA);
}

function syncEditbar() {
  $("#editbar").classList.remove("hidden");
  $("#selAddr").textContent = hx(S.curEA);
  const row = $(`#disasm .line[data-ea="${S.curEA}"]`);
  $("#commentInput").value = row ? (row.dataset.cmt || "") : "";
  $("#renameInput").value = (S.curFuncEA && S.curEA === S.curFuncEA) ? (S.curFuncName || "") : "";
  syncBmBtn();
}

function updateCurLoc(name, start) {
  const parts = [];
  if (name) parts.push(name);
  if (start) parts.push("@" + hx(start));
  $("#curLoc").textContent = parts.join(" ");
}

function syncPcRow() {
  const pcStatic = (S.debug && S.debug.stopped && !S.debug.exited && S.delta != null && S.debug.pc != null)
    ? S.debug.pc - S.delta : null;
  $$("#disasm .line").forEach((el) => {
    el.classList.toggle("pc", pcStatic != null && Number(el.dataset.ea) === pcStatic);
  });
}

/* ============================ decompile ============================ */
async function loadDecomp(ea) {
  if (!S.meta) { toast("先打开文件", "error"); return; }
  if (!ea) ea = S.curEA;
  if (!ea) return;
  const epoch = staticViewEpoch;
  const requestSeq = ++decompRequestSeq;
  const path = S.meta.path;
  $("#decomp").innerHTML = `<pre class="dim">反编译中…</pre>`;
  try {
    const data = await api(`/api/static/decompile?ea=${ea}`);
    if (epoch !== staticViewEpoch || requestSeq !== decompRequestSeq || !S.meta || S.meta.path !== path) return;
    $("#decomp").innerHTML = `<pre>${colorC(data.text, true)}</pre>`;
    $("#decomp").dataset.ea = data.ea;
    updateCurLoc(data.name, data.ea);
  } catch (e) {
    if (epoch !== staticViewEpoch || requestSeq !== decompRequestSeq || !S.meta || S.meta.path !== path) return;
    try {
      const p = await api(`/api/static/pseudo?ea=${ea}`);
      if (epoch !== staticViewEpoch || requestSeq !== decompRequestSeq || !S.meta || S.meta.path !== path) return;
      $("#decomp").innerHTML =
        `<pre><span class="cmt">// 反编译器未生成函数级 C（${esc(e.message)}）。以下为反汇编启发式伪 C，仅供阅读；可切到“伪C”页签单独查看。</span></pre>` +
        `<pre>${colorC(p.text, true)}</pre>`;
      $("#decomp").dataset.ea = p.ea;
      updateCurLoc(p.name, p.ea);
    } catch (e2) {
      if (epoch !== staticViewEpoch || requestSeq !== decompRequestSeq || !S.meta || S.meta.path !== path) return;
      $("#decomp").innerHTML = `<pre><span class="cmt">// ${esc(e.message)}</span></pre>`;
    }
  }
}

async function loadPseudo(ea) {
  if (!S.meta) { toast("先打开文件", "error"); return; }
  if (!ea) ea = S.curEA;
  if (!ea) return;
  const epoch = staticViewEpoch;
  const requestSeq = ++pseudoRequestSeq;
  const path = S.meta.path;
  $("#pseudo").innerHTML = `<pre class="dim">生成伪 C…</pre>`;
  try {
    const data = await api(`/api/static/pseudo?ea=${ea}`);
    if (epoch !== staticViewEpoch || requestSeq !== pseudoRequestSeq || !S.meta || S.meta.path !== path) return;
    $("#pseudo").innerHTML = `<pre>${colorC(data.text, true)}</pre>`;
    $("#pseudo").dataset.ea = data.ea;
    updateCurLoc(data.name, data.ea);
  } catch (e) {
    if (epoch !== staticViewEpoch || requestSeq !== pseudoRequestSeq || !S.meta || S.meta.path !== path) return;
    $("#pseudo").innerHTML = `<pre><span class="cmt">// ${esc(e.message)}</span></pre>`;
  }
}

/* ============================ hex view ============================ */
async function readHex(ea, size) {
  if (!S.meta) { toast("先打开文件", "error"); return; }
  ea = Number(ea);
  if (!ea) ea = S.curEA;
  size = Number(size) || 512;
  size = Math.max(16, Math.min(size, 65536));
  const epoch = staticViewEpoch;
  const requestSeq = ++hexRequestSeq;
  const path = S.meta.path;
  try {
    const data = await api(`/api/static/hex?ea=${ea}&size=${size}`);
    if (epoch !== staticViewEpoch || requestSeq !== hexRequestSeq || !S.meta || S.meta.path !== path) return;
    $("#hexAddr").value = hx(data.ea);
    $("#hexLen").value = size;
    $("#patchAddr").value = hx(data.ea);
    $("#hex").innerHTML = (data.lines || []).map((l) => {
      const hex = esc(l.hex);
      const ascii = esc(l.ascii).replace(/\./g, '<span class="hz">.</span>');
      return `<div class="hexline"><span class="ha">${hx(l.addr)}</span><span class="hb">${hex}</span><span class="hc">${ascii}</span></div>`;
    }).join("") || `<div class="panehint">无法读取</div>`;
  } catch (e) {
    if (epoch !== staticViewEpoch || requestSeq !== hexRequestSeq || !S.meta || S.meta.path !== path) return;
    toast(e.message, "error");
  }
}

/* ============================ xrefs ============================ */
async function toggleXrefs() {
  const box = $("#xrefBox");
  if (!S.curEA) { toast("先选中一个地址", "error"); return; }
  if (!box.classList.contains("hidden") && Number(box.dataset.ea) === S.curEA) {
    xrefRequestSeq += 1;
    box.classList.add("hidden");
    return;
  }
  const ea = S.curEA;
  const epoch = staticViewEpoch;
  const requestSeq = ++xrefRequestSeq;
  const path = S.meta.path;
  box.dataset.ea = ea;
  box.classList.remove("hidden");
  box.innerHTML = `<div class="xrefempty">查询引用…</div>`;
  try {
    const [to, from] = await Promise.all([
      api(`/api/static/xrefs?ea=${ea}&dir=to`),
      api(`/api/static/xrefs?ea=${ea}&dir=from`),
    ]);
    if (epoch !== staticViewEpoch || requestSeq !== xrefRequestSeq || !S.meta || S.meta.path !== path) return;
    const sec = (title, items) => {
      if (!items.length) return `<div class="xrefsec">${title}</div><div class="xrefempty">无</div>`;
      return `<div class="xrefsec">${title}（${items.length}）</div>` + items.map((x) =>
        `<div class="xrefrow" data-ea="${x.ea}" title="跳转到 ${hx(x.ea)}">
          <span class="xa">${hx(x.ea)}</span>
          <span class="xf">${esc(x.func || "")}</span>
          <span class="xt">${esc(x.text || "")}</span>
        </div>`).join("");
    };
    box.innerHTML = sec(`← 引用到此 ${hx(ea)}`, to.items || []) + sec(`由此引用`, from.items || []);
  } catch (e) {
    if (epoch !== staticViewEpoch || requestSeq !== xrefRequestSeq || !S.meta || S.meta.path !== path) return;
    box.innerHTML = `<div class="xrefempty">${esc(e.message)}</div>`;
  }
}

/* ============================ rename / comment ============================ */
async function doRename() {
  if (!S.curEA) return;
  const epoch = staticViewEpoch;
  const path = S.meta && S.meta.path;
  const ea = S.curEA;
  const name = $("#renameInput").value.trim();
  if (!name) { toast("请输入新名称", "error"); return; }
  try {
    const r = await api("/api/static/rename", { method: "POST", body: { ea, name } });
    if (epoch !== staticViewEpoch || !S.meta || S.meta.path !== path || S.curEA !== ea) return;
    toast(`已重命名为 ${r.name}`, "ok");
    if (S.curFuncEA && r.ea === S.curFuncEA) S.curFuncName = r.name;
    await loadFunctions();
    if (S.disasmCtx) await loadDisasmCtx(S.disasmCtx, { select: S.curEA, scroll: false });
    if (S.view === "decomp") loadDecomp(S.curFuncEA || S.curEA);
    if (S.view === "pseudo") loadPseudo(S.curFuncEA || S.curEA);
  } catch (e) {
    toast(e.message, "error");
  }
}

async function doComment() {
  if (!S.curEA) return;
  const epoch = staticViewEpoch;
  const path = S.meta && S.meta.path;
  const ea = S.curEA;
  const text = $("#commentInput").value;
  try {
    await api("/api/static/comment", { method: "POST", body: { ea, text } });
    if (epoch !== staticViewEpoch || !S.meta || S.meta.path !== path || S.curEA !== ea) return;
    toast("注释已写入", "ok", 1800);
    if (S.disasmCtx) await loadDisasmCtx(S.disasmCtx, { select: ea, scroll: false });
  } catch (e) {
    toast(e.message, "error");
  }
}

async function saveDb() {
  if (!S.meta) { toast("先打开文件", "error"); return; }
  try {
    const r = await api("/api/static/save", { method: "POST", body: {} });
    toast("数据库已保存: " + r.path, "ok", 6000);
    status("数据库已保存: " + r.path);
  } catch (e) {
    toast(e.message, "error", 6000);
  }
}

/* ============================ goto ============================ */
async function doGoto(q) {
  q = (q || "").trim();
  if (!q) return;
  if (/^0x[0-9a-f]+$/i.test(q)) return gotoAddress(parseInt(q, 16));
  if (/^\d+$/.test(q)) return gotoAddress(parseInt(q, 10));
  try {
    const r = await api(`/api/static/lookup?name=${encodeURIComponent(q)}`);
    if (r.exact) {
      await openFunction(r.ea, r.name);
    } else {
      toast(`匹配到 ${r.name} @ ${hx(r.ea)}`, "", 2500);
      await openFunction(r.ea, r.name);
    }
  } catch (e) {
    toast(e.message, "error");
  }
}

async function gotoAddress(ea) {
  const f = S.funcs.find((x) => x.ea === ea);
  if (f) return openFunction(ea, f.name);
  const inside = S.funcs.find((x) => x.ea <= ea && ea < x.end);
  if (inside) {
    await openFunction(inside.ea, inside.name);
    const row = $(`#disasm .line[data-ea="${ea}"]`);
    if (row) selectLine(row);
    else await gotoEA(ea);
    return;
  }
  await gotoEA(ea);
}

async function jumpToSymbol(name, eaHint) {
  name = String(name || "").trim();
  if (!name) return;
  let ea = Number(eaHint) || 0;
  if (!ea && S.funcMap) ea = S.funcMap.get(name) || 0;
  if (!ea && S.symMap) ea = S.symMap.get(name) || 0;
  if (ea) {
    const fn = S.funcs.find((x) => x.ea === ea);
    if (fn) return openFunction(ea, fn.name || name);
    return gotoAddress(ea);
  }
  try {
    const r = await api(`/api/static/lookup?name=${encodeURIComponent(name)}`);
    const target = Number(r.ea) || 0;
    if (!target) throw new Error("无地址");
    const fn = S.funcs.find((x) => x.ea === target);
    if (fn) await openFunction(target, fn.name || r.name || name);
    else await gotoAddress(target);
    status(`跳转 ${r.name || name} @ ${hx(target)}`);
  } catch (e) {
    toast(`找不到符号：${name}`, "error", 3000);
  }
}

/* ============================ views & tabs ============================ */
function showView(v) {
  S.view = v;
  $$("#viewTabs button").forEach((b) => b.classList.toggle("active", b.dataset.view === v));
  $$(".viewpane").forEach((p) => p.classList.remove("active"));
  const map = { disasm: "#paneDisasm", cfg: "#paneCfg", decomp: "#paneDecomp", pseudo: "#panePseudo", hex: "#paneHex" };
  if (map[v] && $(map[v])) $(map[v]).classList.add("active");
  if (v === "cfg" && window.taRenderCfg) window.taRenderCfg();
  if (v === "decomp" && S.meta && (S.curFuncEA || S.curEA)) loadDecomp(S.curFuncEA || S.curEA);
  if (v === "pseudo" && S.meta && (S.curFuncEA || S.curEA)) loadPseudo(S.curFuncEA || S.curEA);
  if (v === "hex" && S.meta) readHex($("#hexAddr").value || S.curEA, $("#hexLen").value);
  if (window.taSyncUiContext) window.taSyncUiContext();
}

function wireTabs() {
  $("#leftTabs").addEventListener("click", (e) => {
    const b = e.target.closest("button"); if (!b) return;
    $$("#leftTabs button").forEach((x) => x.classList.toggle("active", x === b));
    const id = b.dataset.tab;
    $$("#left .tabbody .pane").forEach((p) => p.classList.remove("active"));
    const targetPane = $("#pane" + id[0].toUpperCase() + id.slice(1));
    if (targetPane) targetPane.classList.add("active");
    if (id === "entries") loadEntries();
    if (id === "names") loadNames();
    if (id === "strings") loadStrings();
    if (id === "search") setTimeout(() => { const el = $("#searchPattern"); if (el) el.focus(); }, 20);
    if (id === "imports") loadImports();
    if (id === "segments") loadSegments();
    if (id === "bookmarks") renderBookmarks();
  });
  $("#viewTabs").addEventListener("click", (e) => {
    const b = e.target.closest("button"); if (!b) return;
    showView(b.dataset.view);
  });
  $("#dbgTabs").addEventListener("click", (e) => {
    const b = e.target.closest("button"); if (!b) return;
    $$("#dbgTabs button").forEach((x) => x.classList.toggle("active", x === b));
    const id = b.dataset.dtab;
    $$(".dbgbody .dpane").forEach((p) => p.classList.remove("active"));
    const map = { regs: "#dpRegs", threads: "#dpThreads", console: "#dpConsole" };
    if (map[id]) $(map[id]).classList.add("active");
  });
}

function setWorkspace(name) {
  if (!WORKSPACE_MAP[name]) return;
  if (name === "agent" && document.body.classList.contains("agent-docked")) {
    document.body.classList.remove("agent-docked");
    const db = $("#btnAgentDock");
    if (db) db.classList.remove("on");
  }
  if (name === "model" && document.body.classList.contains("model-floating")) {
    document.body.classList.remove("model-floating");
    const mb = $("#btnModelFloat");
    if (mb) mb.classList.remove("on");
  }
  S.ws = name;
  $$("#wsbar button").forEach((b) => {
    const active = b.dataset.ws === name;
    b.classList.toggle("active", active);
    b.setAttribute("aria-current", active ? "page" : "false");
  });
  $$(".workspace").forEach((w) => w.classList.toggle("active", w.id === WORKSPACE_MAP[name]));
  if (!document.body.dataset.popup) uiSessionSet("takeapart.workspace", name);
  if (name === "debug") { refreshDebug(true); emuRefresh(); }
  if (name === "firmware") setTimeout(() => $("#fwPath").focus(), 30);
  if (name === "hardware") {
    hwSyncState();
    setTimeout(() => $("#hwPath").focus(), 30);
  }
  if (name === "model") {
    setTimeout(() => $("#mdlPath").focus(), 30);
  }
  if (name === "agent") {
    setTimeout(() => $("#agInput").focus(), 30);
    agentPoll();
    agMcpRefresh();
  }
  if (window.taSyncUiContext) window.taSyncUiContext();
}

/* ============================ left data panes ============================ */
const STR_CAP = 4000;

async function loadStrings() {
  if (S.stringsLoaded || !S.meta) return;
  const requestSeq = ++stringsRequestSeq;
  S.stringsLoaded = true;
  const path = S.meta.path;
  $("#strList").innerHTML = `<div class="panehint">读取中…</div>`;
  try {
    const data = await api("/api/static/strings?min_len=4&max=20000");
    if (requestSeq !== stringsRequestSeq || !S.meta || S.meta.path !== path) return;
    S.strings = data.strings || [];
    S.stringsTruncated = !!data.truncated;
    if (S.stringsTruncated) toast("字符串列表已截断", "");
    renderStrings($("#strFilter").value);
  } catch (e) {
    if (requestSeq !== stringsRequestSeq) return;
    S.stringsLoaded = false;
    toast(e.message, "error");
  }
}

function renderStrings(filter) {
  filter = (filter || "").toLowerCase().trim();
  let arr = S.strings;
  if (filter) {
    arr = arr.filter((s) =>
      String(s.text || "").toLowerCase().includes(filter) || hx(s.ea).includes(filter));
  }
  const shown = arr.slice(0, STR_CAP);
  $("#strList").innerHTML = shown.map((s) =>
    `<div class="sitem" data-ea="${s.ea}" title="${esc(s.text)}">
      <span class="sa">${hx(s.ea)}</span>${esc(s.text).replace(/\n/g, "\\n").replace(/\r/g, "\\r")}
    </div>`).join("") || `<div class="panehint">${S.meta ? "没有匹配的字符串" : "先打开一个文件"}</div>`;
  $("#strCount").textContent = S.meta
    ? `共 ${S.strings.length} 条${S.stringsTruncated ? "（已截断）" : ""}${arr.length > STR_CAP ? `，显示前 ${STR_CAP}` : filter ? `，匹配 ${arr.length}` : ""}`
    : "";
}

/* 字节 / 文本搜索：复用后端 /api/static/search（十六进制 token + ?? 通配） */
const SEARCH_HINT = "在已初始化段中搜索；?? 为通配字节，文本会自动转十六进制，点击结果跳转十六进制视图";

function searchToPattern(raw) {
  const s = String(raw || "").trim();
  if (!s) return "";
  // 1) 显式十六进制 token：48 8b ?? 90 / 0x48,0x8b / 48 ?? 90
  if (/^(?:0x[0-9a-f]{1,2}|[0-9a-f]{2}|[?*]{1,2})(?:[\s,]+(?:0x[0-9a-f]{1,2}|[0-9a-f]{2}|[?*]{1,2}))*$/i.test(s)) {
    return s.replace(/\*/g, "?").replace(/0x/gi, "");
  }
  // 2) 带通配符或 0x 前缀的连续写法：488b??90 / 0x488b90 → 48 8b ?? 90
  const compact = s.replace(/^0x/i, "").replace(/\*/g, "?");
  if (/^[0-9a-f?]+$/i.test(compact) && compact.length % 2 === 0 &&
      (compact.includes("?") || /^0x/i.test(s))) {
    const out = [];
    for (let i = 0; i < compact.length; i += 2) out.push(compact.slice(i, i + 2));
    return out.join(" ");
  }
  // 3) 普通文本 → UTF-8 十六进制
  const bytes = new TextEncoder().encode(s);
  return Array.from(bytes).map((b) => b.toString(16).padStart(2, "0")).join(" ");
}

async function runSearch() {
  if (!S.meta) { toast("先打开文件", "error"); return; }
  if (S.searchBusy) return;
  const pattern = searchToPattern($("#searchPattern").value);
  if (!pattern) { toast("请输入要搜索的字节或文本", "error"); return; }
  S.searchBusy = true;
  const path = S.meta.path;
  $("#searchHint").textContent = "搜索中…";
  $("#searchList").innerHTML = "";
  $("#searchCount").textContent = "";
  try {
    const r = await api(`/api/static/search?pattern=${encodeURIComponent(pattern)}&max=500`);
    if (!S.meta || S.meta.path !== path) return;
    S.searchResults = r.results || [];
    const rows = S.searchResults.map((ea) =>
      `<div class="sitem" data-ea="${ea}" title="点击跳转十六进制 ${hx(ea)}">
        <span class="sa">${hx(ea)}</span>匹配
      </div>`);
    $("#searchList").innerHTML = rows.join("") || `<div class="panehint">没有匹配</div>`;
    $("#searchCount").textContent = `模式 ${pattern} · 命中 ${S.searchResults.length} 处${r.truncated ? "（已达上限）" : ""}`;
    $("#searchHint").textContent = SEARCH_HINT;
  } catch (e) {
    $("#searchHint").textContent = "搜索失败：" + e.message;
    toast(e.message, "error", 5000);
  } finally {
    S.searchBusy = false;
  }
}

async function loadImports(requestSeq = openRequestSeq) {
  if (S.importsLoaded || !S.meta) return;
  S.importsLoaded = true;
  const path = S.meta.path;
  $("#impList").innerHTML = `<div class="panehint">读取中…</div>`;
  try {
    const data = await api("/api/static/imports");
    if (requestSeq !== openRequestSeq || !S.meta || S.meta.path !== path) return;
    S.imports = data.imports || [];
    rebuildSymMap();
    const groups = new Map();
    for (const im of data.imports || []) {
      const mod = im.module || "(unknown)";
      if (!groups.has(mod)) groups.set(mod, []);
      groups.get(mod).push(im);
    }
    const parts = [];
    for (const [mod, arr] of groups) {
      parts.push(`<div class="sgroup">${esc(mod)} · ${arr.length}</div>`);
      for (const im of arr) {
        parts.push(`<div class="sitem" data-ea="${im.ea}" title="${esc(im.name)}">
          <span class="sa">${im.ea ? hx(im.ea) : "ord"}</span>${esc(im.name)}
        </div>`);
      }
    }
    $("#impList").innerHTML = parts.join("") || `<div class="panehint">没有导入表</div>`;
  } catch (e) {
    S.importsLoaded = false;
    toast(e.message, "error");
  }
}

async function loadEntries() {
  if (S.entriesLoaded || !S.meta) return;
  S.entriesLoaded = true;
  const epoch = staticViewEpoch;
  const requestSeq = ++entriesRequestSeq;
  const path = S.meta.path;
  const box = $("#entryList");
  const foot = $("#entryCount");
  if (box) box.innerHTML = `<div class="panehint">读取入口与导出…</div>`;
  try {
    const data = await api("/api/static/entries");
    if (epoch !== staticViewEpoch || requestSeq !== entriesRequestSeq || !S.meta || S.meta.path !== path) return;
    const rows = data.entries || [];
    if (box) {
      box.innerHTML = rows.map((en) =>
        `<div class="sitem" data-ea="${en.ea}" title="${esc(en.name || hx(en.ea))}">
          <span class="sa">${hx(en.ea)}</span>${esc(en.name || "(entry)")}
        </div>`).join("") || `<div class="panehint">没有入口点或导出表</div>`;
    }
    if (foot) foot.textContent = rows.length ? `共 ${rows.length} 项${data.truncated ? "（已截断）" : ""}` : "";
  } catch (e) {
    if (epoch !== staticViewEpoch || requestSeq !== entriesRequestSeq || !S.meta || S.meta.path !== path) return;
    S.entriesLoaded = false;
    if (box) box.innerHTML = `<div class="panehint">读取入口失败：${esc(e.message)}</div>`;
    toast(e.message, "error");
  }
}

async function loadSegments() {
  if (S.segmentsLoaded || !S.meta) return;
  S.segmentsLoaded = true;
  const epoch = staticViewEpoch;
  const requestSeq = ++segmentsRequestSeq;
  const path = S.meta.path;
  try {
    const data = await api("/api/static/segments");
    if (epoch !== staticViewEpoch || requestSeq !== segmentsRequestSeq || !S.meta || S.meta.path !== path) return;
    $("#segList").innerHTML = (data.segments || []).map((s) =>
      `<div class="sitem" data-ea="${s.start}" title="${esc(s.name)}">
        <span class="sa">${hx(s.start)}</span>${esc(s.name)} <span class="sa">${hx(s.end - s.start)}</span>
      </div>`).join("") || `<div class="panehint">没有段信息</div>`;
  } catch (e) {
    if (epoch !== staticViewEpoch || requestSeq !== segmentsRequestSeq || !S.meta || S.meta.path !== path) return;
    S.segmentsLoaded = false;
    toast(e.message, "error");
  }
}

/* ============================ names window ============================ */
async function loadNames(requestSeq = openRequestSeq) {
  if (!S.meta) return;
  if (S.namesLoaded) { renderNames($("#nameFilter").value); return; }
  const path = S.meta.path;
  $("#nameList").innerHTML = `<div class="panehint">读取名称…</div>`;
  try {
    const data = await api("/api/static/names?max=60000");
    if (requestSeq !== openRequestSeq || !S.meta || S.meta.path !== path) return;
    S.names = data.names || [];
    S.namesLoaded = true;
    S.namesTruncated = !!data.truncated;
    rebuildSymMap();
    renderNames($("#nameFilter").value);
  } catch (e) {
    toast(e.message, "error");
  }
}

function renderNames(filter) {
  filter = (filter || "").toLowerCase().trim();
  let arr = S.names;
  if (filter) {
    arr = arr.filter((x) => (x.name || "").toLowerCase().includes(filter) || hx(x.ea).includes(filter));
  }
  const CAP = 5000;
  $("#nameList").innerHTML = arr.slice(0, CAP).map((x) => `
    <div class="item${x.func ? "" : " lib"}" data-ea="${x.ea}" title="${esc(x.name)} @ ${hx(x.ea)}">
      <span class="fname">${esc(x.name)}</span>
      ${x.func ? '<span class="badge">函数</span>' : ""}
      <span class="faddr">${hx(x.ea)}</span>
    </div>`).join("") || `<div class="panehint">${S.meta ? "没有匹配的名称" : "先打开一个文件"}</div>`;
  $("#nameCount").textContent = S.meta
    ? `共 ${S.names.length} 个名称${S.namesTruncated ? "（已截断）" : ""}${arr.length > CAP ? `，显示前 ${CAP}` : filter ? `，匹配 ${arr.length}` : ""}`
    : "";
}

/* ============================ bookmarks ============================ */
function bmKey() { return "takeapart.bm:" + (S.meta ? S.meta.path : ""); }
function loadBookmarks() {
  S.bookmarks = [];
  if (!S.meta) { renderBookmarks(); return; }
  try {
    const arr = JSON.parse(localStorage.getItem(bmKey()) || "[]");
    if (Array.isArray(arr)) S.bookmarks = arr.filter((x) => x && Number.isFinite(Number(x.ea)));
  } catch (e) { /* ignore */ }
  renderBookmarks();
  syncBmBtn();
}
function saveBookmarks() {
  if (!S.meta) return;
  try { localStorage.setItem(bmKey(), JSON.stringify(S.bookmarks)); } catch (e) { /* ignore */ }
  renderBookmarks();
  syncBmBtn();
}
function toggleBookmark() {
  if (!S.meta) { toast("先打开文件", "error"); return; }
  if (!S.curEA) { toast("先在反汇编里选中一行", "error"); return; }
  const idx = S.bookmarks.findIndex((x) => Number(x.ea) === S.curEA);
  if (idx >= 0) {
    S.bookmarks.splice(idx, 1);
    toast("已移除书签", "", 1600);
  } else {
    const fn = S.curFuncName || "";
    const label = S.curEA === S.curFuncEA ? (fn || hx(S.curEA))
      : (fn ? `${fn}+${hx(S.curEA - S.curFuncEA)}` : hx(S.curEA));
    S.bookmarks.push({ ea: S.curEA, name: label, ts: Date.now() });
    toast("已加入书签", "ok", 1600);
  }
  saveBookmarks();
}
function renderBookmarks() {
  const list = $("#bmList");
  if (!list) return;
  const rows = S.bookmarks.slice().sort((a, b) => a.ea - b.ea).map((b) => `
    <div class="item" data-bm="${b.ea}" title="${hx(b.ea)}">
      <span class="fname">${esc(b.name || hx(b.ea))}</span>
      <span class="faddr">${hx(b.ea)}</span>
      <button class="ghost small danger" data-bmdel="${b.ea}">×</button>
    </div>`);
  list.innerHTML = rows.join("") || `<div class="panehint">${S.meta ? "还没有书签；选中地址后点“☆ 书签”" : "先打开一个文件"}</div>`;
}
function syncBmBtn() {
  const btn = $("#btnBmToggle");
  if (!btn) return;
  const has = S.curEA && S.bookmarks.some((x) => Number(x.ea) === S.curEA);
  btn.textContent = has ? "★ 已书签" : "☆ 书签";
  btn.classList.toggle("active", !!has);
}

/* ============================ call relations ============================ */
async function showRelations() {
  if (!S.meta) { toast("先打开文件", "error"); return; }
  const ea = S.curFuncEA || S.curEA;
  if (!ea) { toast("先选中函数或地址", "error"); return; }
  openModal("relModal");
  $("#relSummary").textContent = "查询中…";
  $("#relCallers").innerHTML = "";
  $("#relCallees").innerHTML = "";
  try {
    const r = await api(`/api/static/rel?ea=${ea}`);
    $("#relSummary").textContent = `${r.func.name} @ ${hx(r.func.ea)} · 调用者 ${r.callers.length} · 被调用 ${r.callees.length}`;
    const rows = (items) => items.map((x) => `
      <div class="xrefrow" data-rel="${x.ea}" title="跳转到 ${hx(x.ea)}">
        <span class="xa">${hx(x.ea)}</span><span class="xf">${esc(x.name)}</span>
      </div>`).join("") || `<div class="xrefempty">无</div>`;
    $("#relCallers").innerHTML = rows(r.callers || []);
    $("#relCallees").innerHTML = rows(r.callees || []);
  } catch (e) {
    $("#relSummary").textContent = e.message;
  }
}

/* ============================ export / patch ============================ */
async function exportCurrent() {
  if (!S.meta) { toast("先打开文件", "error"); return; }
  const fn = (S.curFuncName || "function").replace(/[^\w.@$-]/g, "_");
  let name, text = "";
  if (S.view === "decomp") {
    const pre = $("#decomp pre");
    text = pre ? pre.textContent : "";
    name = fn + ".c";
  } else if (S.view === "pseudo") {
    const pre = $("#pseudo pre");
    text = pre ? pre.textContent : "";
    name = fn + ".pseudo.c";
  } else if (S.view === "hex") {
    text = $("#hex").innerText;
    name = fn + "_hex.txt";
  } else {
    const lines = $$("#disasm .line").map((row) => {
      const addr = row.querySelector(".addr")?.textContent || "";
      const bytes = row.querySelector(".bytes")?.textContent || "";
      const txt = row.querySelector(".txt")?.textContent || "";
      return `${addr}  ${bytes}  ${txt}`;
    });
    text = lines.join("\n");
    name = fn + ".asm";
  }
  if (!text.trim()) { toast("当前视图没有可导出的内容", "error"); return; }
  try {
    const r = await api("/api/export", { method: "POST", body: { name, text } });
    toast(`已导出 → ${r.path}`, "ok", 7000);
    status(`已导出 ${r.path}`);
  } catch (e) { toast(e.message, "error"); }
}

async function exportDecompiledC() {
  if (!S.meta) { toast("先打开文件", "error"); return; }
  const btn = $("#btnExportC");
  const label = btn.textContent;
  btn.disabled = true;
  btn.textContent = "导出中…";
  status("正在反编译全部函数…（大程序可能需要一些时间）");
  try {
    const r = await api("/api/static/export_c", { method: "POST" });
    const extra = r.fallback ? `，${r.fallback} 个用启发式兜底` : "";
    const cut = r.truncated ? "（已达上限，其余未导出）" : "";
    toast(`已导出 ${r.count} 个函数的 C${extra}${cut} → ${r.path}`, "ok", 9000);
    status(`反编译导出：${r.count} 个函数${extra}${cut} → ${r.path}`);
  } catch (e) {
    toast(e.message, "error", 6000);
    status(e.message, true);
  } finally {
    btn.disabled = false;
    btn.textContent = label;
  }
}

async function doPatch(toFile) {
  if (!S.meta) { toast("先打开文件", "error"); return; }
  const ea = parseInt($("#patchAddr").value, 16);
  const bytes = $("#patchBytes").value.trim();
  if (!ea || !bytes) { toast("填写补丁地址与十六进制字节", "error"); return; }
  try {
    const r = await api("/api/static/patch", { method: "POST", body: { ea, bytes, file: !!toFile } });
    toast(`补丁已写入数据库（${r.size} 字节）` + (r.file ? `；副本：${r.file}` : ""), "ok", 7000);
    status(`补丁 @ ${hx(r.ea)} · ${r.size} 字节${r.file ? " · " + r.file : ""}`);
    if (r.file && r.offset != null) $("#patchAddr").value = hx(ea);
    const hexEA = parseInt($("#hexAddr").value, 16) || ea;
    if (S.view === "hex") await readHex(hexEA, parseInt($("#hexLen").value, 10));
    if (S.disasmCtx) await loadDisasmCtx(S.disasmCtx, { select: S.curEA, scroll: false });
  } catch (e) { toast(e.message, "error", 6000); }
}

/* ============================ debug UI ============================ */
function updateGdbLabel() {
  $("#gdbPath").textContent = S.settings.gdb_cmd || "未配置";
  $("#gdbPath").title = S.settings.gdb_cmd || "";
}

const REASON_CN = {
  "breakpoint-hit": "断点命中",
  "end-stepping-range": "单步完成",
  "function-finished": "函数返回",
  "signal-received": "收到信号",
  "watchpoint-trigger": "观察点触发",
  "location-reached": "到达指定位置",
  "exited-normally": "正常退出",
  "exited-signalled": "异常终止",
};

function cnReason(r) {
  return REASON_CN[r] || r;
}

function renderDebug(st, force) {
  if (!st) return;
  const prevStop = S.debug && S.debug.stop_seq;
  const prevFile = S.debug && S.debug.file;
  S.debug = st;
  window.renderProbe?.(st);
  if (prevFile !== st.file) {
    S.dbgCur = 0;
    S.dbgPseudoSig = "";
    S.dbgDisasmSig = "";
  }
  S.delta = (st.delta != null) ? st.delta : null;
  const statusEl = $("#dbgStatus");
  let cls = "chip gray", text = "未连接";
  if (st.active) {
    if (st.running) { cls = "chip busy"; text = "运行中"; }
    else if (st.exited) { cls = "chip err"; text = "已退出"; }
    else if (st.stopped) { cls = "chip ok"; text = st.reason ? `已暂停 · ${cnReason(st.reason)}` : "已暂停"; }
    else { cls = "chip"; text = "已加载"; }
  }
  statusEl.className = cls;
  statusEl.textContent = text;

  const pcEl = $("#dbgPc");
  if (st.stopped && st.pc != null) {
    const f = (st.frames && st.frames[0]) ? st.frames[0].func : "";
    pcEl.textContent = `PC ${hx(st.pc)}${f ? " · " + f : ""}`;
  } else if (st.active) {
    pcEl.textContent = basename(st.file || "");
  } else {
    pcEl.textContent = "";
  }

  const canMap = st.stopped && !st.exited && S.delta != null && st.pc != null;
  $("#btnFollowPc").classList.toggle("hidden", !canMap);

  $("#btnDbgRun").disabled = !st.active || st.running;
  $("#btnDbgPause").disabled = !st.running;
  $("#btnDbgStepIn").disabled = !st.stopped || st.exited;
  $("#btnDbgStepOver").disabled = !st.stopped || st.exited;
  const btnStepInI = $("#btnDbgStepInI");
  if (btnStepInI) btnStepInI.disabled = !st.stopped || st.exited;
  const btnStepOverI = $("#btnDbgStepOverI");
  if (btnStepOverI) btnStepOverI.disabled = !st.stopped || st.exited;
  $("#btnDbgStepOut").disabled = !st.stopped || st.exited;
  $("#btnDbgStop").disabled = !st.active;
  $("#btnAttach").disabled = !st.active;
  $("#btnRunTo").disabled = !st.stopped || st.exited;

  // 轮询时只有状态签名变化才重建明细，避免打断断点条件编辑和文本选择
  const detailSig = [
    st.active, st.running, st.stopped, st.exited, st.pid,
    st.stop_seq, st.frame_level, st.thread,
    Array.isArray(st.regs) ? st.regs.length : -1,
    Array.isArray(st.frames) ? st.frames.length : -1,
    st.pc == null ? "" : st.pc,
    JSON.stringify(st.breakpoints || []),
  ].join("|");
  if (force || detailSig !== S.dbgDetailSig) {
    S.dbgDetailSig = detailSig;
    if (st.stopped && !st.exited) {
      renderRegs(st);
      renderFrames(st);
      renderThreads(st);
    } else {
      if (!st.active) {
        $("#regTable").innerHTML = `<div class="panehint">未连接调试器</div>`;
        $("#frameList").innerHTML = "";
        $("#stackHex").textContent = "";
        $("#threadList").innerHTML = "";
        $("#modList").innerHTML = "";
      } else if (st.running) {
        $("#regTable").innerHTML = `<div class="panehint">运行中…</div>`;
      } else if (st.exited) {
        $("#regTable").innerHTML = `<div class="panehint">程序已退出</div>`;
      }
    }
    renderBreakpoints(st);
  }
  renderConsole(st);
  renderDbgDisasm(st, force);
  if (st.stopped && !st.exited) refreshWatches(false);
  else if (!st.active) { S.watchSeq = -1; renderWatchList({}); }
  if (S.runToBp != null && st.stopped && prevStop !== st.stop_seq) {
    const num = S.runToBp;
    S.runToBp = null;
    api(`/api/debug/break/${num}`, { method: "DELETE" }).catch(() => {});
  }
  if (prevStop !== st.stop_seq) syncPcRow();
}

function setDbgView(view) {
  S.dbgView = view === "pseudo" ? "pseudo" : "asm";
  $$("#dbgViewTabs button").forEach((b) => {
    b.classList.toggle("active", b.dataset.dview === S.dbgView);
  });
  const asm = S.dbgView === "asm";
  $("#dbgDisasm").classList.toggle("hidden", !asm);
  $("#dbgPseudo").classList.toggle("hidden", asm);
  if (asm) {
    S.dbgDisasmSig = "";
    renderDbgDisasm(S.debug, true);
  } else {
    S.dbgPseudoSig = "";
    renderDbgPseudo(S.debug, true);
  }
}

function renderDbgPseudo(st, force) {
  const box = $("#dbgPseudo");
  if (!box) return;
  if (!st || !st.active) { box.innerHTML = `<div class="panehint">未连接调试器</div>`; return; }
  if (st.exited) { box.innerHTML = `<div class="panehint">程序已退出</div>`; return; }
  if (st.running) { box.innerHTML = `<div class="panehint">运行中…（暂停后生成伪 C）</div>`; return; }
  const target = S.dbgCur || st.pc;
  if (!target) { box.innerHTML = `<div class="panehint">没有可反编译的地址</div>`; return; }
  const sig = `${st.stop_seq}|${target}`;
  if (!force && sig === S.dbgPseudoSig) return;
  S.dbgPseudoSig = sig;
  const seq = ++S.dbgPseudoSeq;
  box.innerHTML = `<div class="panehint">正在反编译 ${hx(target)}…（首次会载入内置 Ghidra 分析）</div>`;
  api("/api/debug/decompile", { method: "POST", body: { addr: hx(target) } })
    .then((r) => {
      if (seq !== S.dbgPseudoSeq) return;
      const meta = [];
      meta.push(r.method === "decompiler" ? "Ghidra 反编译" :
        (r.method === "static-pseudo" ? "静态启发式伪 C" : "动态反汇编启发式伪 C"));
      if (r.name) meta.push(`函数 ${r.name}`);
      if (r.addr != null) meta.push(`运行时 ${hx(r.addr)}`);
      if (r.mapped_to != null) meta.push(`静态 ${hx(r.mapped_to)}`);
      const note = r.note ? `<span class="cmt">// ${esc(r.note)}</span>\n` : "";
      box.innerHTML = `<pre><span class="cmt">// ${esc(meta.join(" · "))}</span>\n${note}${colorC(r.text || "")}</pre>`;
    })
    .catch((e) => {
      if (seq !== S.dbgPseudoSeq) return;
      box.innerHTML = `<pre><span class="cmt">// ${esc(e.message)}</span></pre>`;
    });
}

function renderDbgDisasm(st, force) {
  if (S.dbgView === "pseudo") { renderDbgPseudo(st, force); return; }
  const box = $("#dbgDisasm");
  if (!box) return;
  const sig = `${st.active}|${st.stopped}|${st.exited}|${st.stop_seq}|${S.dbgCur}`;
  if (!force && sig === S.dbgDisasmSig) return;
  S.dbgDisasmSig = sig;
  if (!st.active) { box.innerHTML = `<div class="panehint">未连接调试器</div>`; return; }
  if (st.exited) { box.innerHTML = `<div class="panehint">程序已退出</div>`; return; }
  if (st.running) { box.innerHTML = `<div class="panehint">运行中…（暂停后显示指令）</div>`; return; }
  const lines = st.disasm || [];
  if (!lines.length) { box.innerHTML = `<div class="panehint">没有可反汇编的内存（尝试“刷新”或单步）</div>`; return; }
  box.innerHTML = lines.map((l) => {
    const cls = ["line"];
    if (l.ea === st.pc) cls.push("pc");
    if (l.ea === S.dbgCur) cls.push("selected");
    return `<div class="${cls.join(" ")}" data-dbg-ea="${l.ea}">
      <span class="addr">${hx(l.ea)}</span>
      <span class="bytes">${esc(l.bytes)}</span>
      <span class="txt">${colorAsm(l.text)}</span>
    </div>`;
  }).join("");
}

async function refreshWatches(force) {
  const st = S.debug;
  if (!st || !st.stopped || st.exited) { renderWatchList({}); return; }
  if (!force && S.watchSeq === st.stop_seq) return;
  S.watchSeq = st.stop_seq;
  if (!S.watches.length) { renderWatchList({}); return; }
  const results = {};
  await Promise.all(S.watches.map(async (expr) => {
    try {
      const r = await api("/api/debug/eval", { method: "POST", body: { expr } });
      results[expr] = { value: r.value };
    } catch (e) {
      results[expr] = { error: e.message };
    }
  }));
  renderWatchList(results);
}

function renderWatchList(results) {
  const list = $("#watchList");
  if (!list) return;
  if (!S.watches.length) {
    list.innerHTML = `<div class="panehint">添加表达式后，每次暂停自动求值</div>`;
    return;
  }
  list.innerHTML = S.watches.map((expr) => {
    const r = results[expr] || {};
    const val = r.error
      ? `<span class="werr" title="${esc(r.error)}">${esc(r.error)}</span>`
      : `<span class="wval" title="${esc(r.value || "")}">${esc(r.value != null ? r.value : "—")}</span>`;
    return `<div class="watchrow"><span class="wexpr" title="${esc(expr)}">${esc(expr)}</span>${val}
      <button class="ghost small danger" data-wdel="${esc(expr)}">×</button></div>`;
  }).join("");
}

function renderRegs(st) {
  const regs = st.regs || [];
  $("#regTable").innerHTML = regs.map((r) => {
    const isPc = (r.name === "rip" || r.name === "pc" || r.name === "eip");
    const cls = ["regrow"];
    if (isPc) cls.push("pc");
    if (r.changed) cls.push("changed");
    const hint = r.hint ? `<span class="rh" title="${esc(r.hint)}">${esc(r.hint)}</span>` : "";
    return `<div class="${cls.join(" ")}" data-name="${esc(r.name)}" data-val="${esc(r.value)}">
      <span class="rn">${esc(r.name)}</span><span class="rv">${esc(r.value)}</span>${hint}
    </div>`;
  }).join("") || `<div class="panehint">无寄存器数据</div>`;
  const sp = (st.regs || []).find((r) => ["rsp", "sp", "esp"].includes(r.name));
  if (sp && ($("#memAddr").value === "0x0" || !$("#memAddr").value)) $("#memAddr").value = sp.value;
}

function renderFrames(st) {
  const frames = st.frames || [];
  const sel = Number(st.frame_level || 0);
  $("#frameList").innerHTML = frames.map((f) => {
    const cls = ["frame"];
    if (f.level === sel) cls.push("sel");
    if (f.level === 0) cls.push("cur");
    return `<div class="${cls.join(" ")}" data-level="${f.level}">
      <span class="fl">#${f.level}</span><span class="fa">${esc(f.addr)}</span>
      <span class="ff">${esc(f.func)}</span>
      <span class="fs">${esc(f.file || "")}${f.line ? ":" + esc(f.line) : ""}</span>
    </div>`;
  }).join("") || `<div class="panehint">无调用栈</div>`;
  $("#stackHex").textContent = (st.stack || []).join("\n");
}

function renderThreads(st) {
  const cur = String(st.thread || "");
  $("#threadList").innerHTML = (st.threads || []).map((t) => `
    <div class="item${String(t.id) === cur ? " sel" : ""}" data-tid="${esc(t.id)}">
      <span class="fname">线程 ${esc(t.id)} · ${esc(t.state)}</span>
      <span class="faddr">${esc(t.func || "")}</span></div>`).join("") || `<div class="panehint">无线程信息</div>`;
  $("#modList").innerHTML = (st.modules || []).slice(0, 200).map((m) => `
    <div class="item"><span class="fname" title="${esc(m.name)}">${esc(basename(m.name))}</span>
      <span class="faddr">${m.from ? hx(m.from) : ""}</span></div>`).join("") || "";
}

function findBp(num) {
  const arr = (S.debug && S.debug.breakpoints) || [];
  return arr.find((b) => String(b.number) === String(num));
}

function renderBreakpoints(st) {
  const list = $("#bpList");
  const bps = st.breakpoints || [];
  // 轮询可能只更新命中次数。重建列表前保存尚未提交的编辑内容，
  // 避免状态刷新把用户正在输入的条件和焦点一起丢掉。
  const pendingEdits = new Map();
  list.querySelectorAll(".bpedit").forEach((box) => {
    if (box.classList.contains("hidden")) return;
    const number = String(box.dataset.editbox || "");
    if (!number) return;
    const condEl = box.querySelector("[data-cond]");
    const ignoreEl = box.querySelector("[data-ignore]");
    const active = document.activeElement;
    const focusField = active === ignoreEl ? "ignore" : (active === condEl ? "cond" : "");
    let selStart = null, selEnd = null;
    if (focusField && active && typeof active.selectionStart === "number") {
      selStart = active.selectionStart;
      selEnd = active.selectionEnd;
    }
    pendingEdits.set(number, {
      cond: condEl ? condEl.value : "",
      ignore: ignoreEl ? ignoreEl.value : "",
      focusField,
      selStart,
      selEnd,
    });
  });
  list.innerHTML = bps.map((b) => {
    const cond = b.cond ? ` · 条件 ${esc(b.cond)}` : "";
    const ign = b.ignore && String(b.ignore) !== "0" ? ` · 忽略前 ${esc(b.ignore)} 次` : "";
    const kind = b.kind === "watch" ? '<span class="bpkind">观察</span>' : "";
    const tmp = b.temp ? '<span class="bpkind">临时</span>' : "";
    const loc = `${esc(b.addr || "?")}${b.func ? " in " + esc(b.func) : ""}${b.file ? " (" + esc(b.file) + ":" + esc(b.line) + ")" : ""}`;
    return `<div class="bpitem${b.enabled ? "" : " disabled"}" data-num="${esc(b.number)}">
      <div class="bpline">
        <button class="ghost small" data-toggle="${esc(b.number)}" title="${b.enabled ? "停用" : "启用"}">${b.enabled ? "●" : "○"}</button>
        <span class="bpdesc" title="${loc}${cond}${ign}">#${esc(b.number)} ${loc}${cond}${ign}</span>
        ${kind}${tmp}
        <span class="bphits">命中 ${esc(b.hits || "0")}</span>
        <button class="ghost small" data-edit="${esc(b.number)}">条件</button>
        <button class="ghost small danger" data-del="${esc(b.number)}">删除</button>
      </div>
      <div class="bpedit hidden" data-editbox="${esc(b.number)}">
        <input data-cond spellcheck="false" placeholder="条件表达式（空=清除），如 i==3" value="${esc(b.cond || "")}">
        <input data-ignore spellcheck="false" placeholder="忽略次数" value="${esc(b.ignore || "")}">
        <button class="ghost small" data-apply="${esc(b.number)}">应用</button>
      </div>
    </div>`;
  }).join("") || `<div class="panehint">没有断点。可在上方添加，或在静态页选中地址后点“断点”。</div>`;
  pendingEdits.forEach((edit, number) => {
    const box = [...list.querySelectorAll(".bpedit")]
      .find((item) => String(item.dataset.editbox || "") === number);
    if (!box) return;
    box.classList.remove("hidden");
    const cond = box.querySelector("[data-cond]");
    const ignore = box.querySelector("[data-ignore]");
    if (cond) cond.value = edit.cond;
    if (ignore) ignore.value = edit.ignore;
    const focusTarget = edit.focusField === "ignore" ? ignore : (edit.focusField === "cond" ? cond : null);
    if (focusTarget) {
      focusTarget.focus();
      if (typeof edit.selStart === "number" && typeof focusTarget.setSelectionRange === "function") {
        try { focusTarget.setSelectionRange(edit.selStart, edit.selEnd); } catch (_) {}
      }
    }
  });
}

function renderConsole(st) {
  if (st.console_seq === S.lastConsoleSeq) return;
  S.lastConsoleSeq = st.console_seq;
  const box = $("#console");
  const atBottom = box.scrollTop + box.clientHeight >= box.scrollHeight - 30;
  box.textContent = (st.console || []).join("\n");
  if (atBottom) box.scrollTop = box.scrollHeight;
}

let debugRequestSeq = 0;
async function refreshDebug(force) {
  const requestSeq = ++debugRequestSeq;
  try {
    const st = await api(`/api/debug/state${force ? "?force=1" : ""}`);
    // A slower poll or an earlier action must not overwrite the state returned
    // by a newer load/step/run request.  This is especially visible when GDB
    // is stopping at main while the 900 ms background poll is still pending.
    if (requestSeq !== debugRequestSeq) return null;
    renderDebug(st, force);
    // GDB may report the stop event before its first MI register response is
    // ready.  Force at most two follow-up snapshots for that same stop.  The
    // sequence guard prevents this retry from resurrecting an older target.
    if (st.stopped && !st.exited && (!Array.isArray(st.regs) || st.regs.length === 0)) {
      if (S.dbgDetailRetrySeq !== st.stop_seq) {
        S.dbgDetailRetrySeq = st.stop_seq;
        S.dbgDetailRetryCount = 0;
      }
      if (S.dbgDetailRetryCount < 2) {
        S.dbgDetailRetryCount += 1;
        setTimeout(() => {
          if (requestSeq === debugRequestSeq && S.debug?.stop_seq === st.stop_seq) {
            refreshDebug(true);
          }
        }, 80);
      }
    } else if (st.stop_seq !== S.dbgDetailRetrySeq) {
      S.dbgDetailRetrySeq = st.stop_seq;
      S.dbgDetailRetryCount = 0;
    }
    return st;
  } catch (e) {
    /* polling must stay silent */
    return null;
  }
}

async function dbgAction(fn, okMsg) {
  try {
    const r = await fn();
    if (okMsg) status(okMsg);
    await refreshDebug(true);
    return r;
  } catch (e) {
    toast(e.message, "error", 5000);
    status(e.message, true);
    await refreshDebug(false);
  }
}

/* ============================ emulator ============================ */
function emuRenderStatus(st) {
  const chip = $("#emuChip");
  const hint = $("#emuHint");
  if (!chip || !hint) return;
  const det = st.detected || {};
  const sel = $("#emuQemu");
  const cur = sel.value;
  sel.innerHTML = (det.qemu || []).map((q) =>
    `<option value="${esc(q.path)}">${esc(q.name)}</option>`).join("")
    || `<option value="">未检测到 qemu-*</option>`;
  if (cur) sel.value = cur;
  const lines = [];
  if (st.running) {
    chip.className = "chip ok";
    chip.textContent = `运行中 :${st.port}`;
    lines.push(`已启动 ${basename(st.qemu)} · ${st.arch} · 端口 ${st.port} · PID ${st.pid}`);
    if ((st.output || []).length) lines.push(st.output.slice(-6).join("\n"));
  } else {
    // 缺少可选组件不是错误：用中性灰色状态，只有真正的启动/退出错误才标红
    chip.className = "chip gray";
    chip.textContent = det.count ? `已检测 ${det.count} 个` : "可选组件未安装";
    if (det.hint) lines.push(det.hint);
    if (st.error) lines.push(st.error);
    else if (st.exit_code) lines.push(`上次退出码 ${st.exit_code}`);
    lines.push(det.gdb_multiarch
      ? `gdb-multiarch: ${det.gdb_multiarch}`
      : "未安装 gdb-multiarch（ARM/MIPS/ARM64 远程调试需要；可点上方按钮一键安装到 vendor/gdb/multiarch）");
  }
  hint.textContent = lines.filter(Boolean).join("\n");
  hint.classList.toggle("err", !!st.error);
  const inst = st.install || {};
  const row = $("#emuInstallRow");
  if (row) {
    const show = (!st.running && !det.gdb_multiarch && det.gdb_installable !== false) || !!inst.running;
    row.classList.toggle("hidden", !show);
    const btn = $("#btnEmuInstallGdb");
    if (btn) {
      btn.disabled = !!inst.running;
      btn.textContent = inst.running ? "安装中…" : "安装 gdb-multiarch";
    }
    const info = $("#emuInstallInfo");
    if (info) {
      if (inst.running) info.textContent = inst.message || "正在下载…";
      else if (inst.error) info.textContent = "安装失败：" + inst.error;
      else if (inst.done) info.textContent = "已安装";
      else info.textContent = "";
    }
  }
  if (inst.running && !emuInstallPoll._busy) emuInstallPoll();
}

async function emuRefresh() {
  const chip = $("#emuChip");
  const hint = $("#emuHint");
  if (!chip || !hint) return;
  try {
    emuRenderStatus(await api("/api/emu/status"));
  } catch (e) {
    chip.className = "chip gray";
    chip.textContent = "状态读取失败";
    hint.textContent = e.message;
    hint.classList.add("err");
  }
}

async function emuInstallPoll() {
  if (emuInstallPoll._busy) return;
  emuInstallPoll._busy = true;
  try {
    for (let i = 0; i < 900; i++) {
      await sleep(1000);
      let st = null;
      try { st = await api("/api/emu/status"); } catch (e) { break; }
      emuRenderStatus(st);
      const inst = st.install || {};
      if (inst.running) continue;
      if (inst.error) toast("gdb-multiarch 安装失败：" + inst.error, "error", 9000);
      else if (inst.done) toast("gdb-multiarch 已安装（vendor/gdb/multiarch）", "ok", 5000);
      break;
    }
  } finally {
    emuInstallPoll._busy = false;
  }
  await emuRefresh();
}

async function emuInstallGdb() {
  try {
    await api("/api/emu/install-gdb", { method: "POST", body: {} });
    toast("开始下载 gdb-multiarch（只写入 vendor/gdb/multiarch，不改系统环境）", "ok", 4000);
  } catch (e) {
    toast(e.message, "error", 8000);
  }
  await emuRefresh();
}

let emuInspectSeq = 0;

async function emuInspectElf(explicitPath) {
  const inp = $("#emuElf");
  const infoBox = $("#emuElfInfo") || $("#emuHint");
  const path = String(explicitPath != null ? explicitPath : (inp ? inp.value : "")).trim().replace(/^"|"$/g, "");
  if (!path) {
    emuInspectSeq += 1;
    if (infoBox && infoBox.id === "emuElfInfo") { infoBox.textContent = ""; infoBox.classList.add("hidden"); }
    toast("请先选择或输入 ELF 路径", "error");
    return null;
  }
  const seq = ++emuInspectSeq;
  if (infoBox) { infoBox.classList.remove("hidden", "err"); infoBox.textContent = "正在读取 ELF 头…"; }
  try {
    const info = await api(`/api/emu/elf?path=${encodeURIComponent(path)}`);
    const cur = (inp ? inp.value : "").trim().replace(/^"|"$/g, "");
    if (seq !== emuInspectSeq || (cur && cur !== path)) return null;
    const rec = (info.qemu || []).join(" / ") || "无默认 qemu-user";
    const sel = $("#emuQemu");
    if (sel && info.qemu && info.qemu.length) {
      const want = info.qemu.map((n) => n.toLowerCase());
      for (const opt of Array.from(sel.options || [])) {
        const val = String(opt.value || opt.textContent || "").toLowerCase();
        if (want.some((w) => val === w || val.endsWith("/" + w) || val.endsWith("\\" + w) || val.endsWith(w + ".exe"))) {
          sel.value = opt.value;
          break;
        }
      }
    }
    if (infoBox) {
      infoBox.classList.remove("hidden", "err");
      const msg = `ELF${info.bits} ${info.endian} · ${info.arch} (machine ${info.machine}) · 推荐 ${rec}` + (info.note ? ` · ${info.note}` : "");
      infoBox.textContent = msg;
    }
    return info;
  } catch (e) {
    if (seq !== emuInspectSeq) return null;
    if (infoBox) {
      infoBox.classList.remove("hidden");
      infoBox.classList.add("err");
      infoBox.textContent = "ELF 识别失败：" + e.message;
    }
    toast(e.message, "error", 4000);
    return null;
  }
}

async function emuStart() {
  const elf = ($("#emuElf").value || "").trim().replace(/^"|"$/g, "");
  if (!elf) { toast("请填写或选择固件里的 ELF", "error"); return null; }
  const body = {
    elf,
    qemu: $("#emuQemu").value || "",
    port: Number($("#emuPort").value) || 1234,
    sysroot: ($("#emuSysroot").value || "").trim().replace(/^"|"$/g, ""),
  };
  try {
    const st = await api("/api/emu/start", { method: "POST", body });
    $("#dbgRemote").value = `127.0.0.1:${st.port}`;
    toast(`模拟器已启动，等待 GDB 连接（${st.arch}）`, "ok", 6000);
    await emuRefresh();
    return st;
  } catch (e) {
    toast(e.message, "error", 8000);
    await emuRefresh();
    return null;
  }
}

async function emuConnect() {
  let st = null;
  try { st = await api("/api/emu/status"); } catch (e) { /* ignore */ }
  if (!st || !st.running) {
    st = await emuStart();
    if (!st) return;
  }
  const remote = `127.0.0.1:${st.port}`;
  $("#dbgRemote").value = remote;
  await dbgAction(async () => {
    const loaded = await api("/api/debug/load", {
      method: "POST",
      body: { path: st.elf, remote, arch: st.gdb_arch || "" },
    });
    S.settings.remote = loaded.remote;
    S.dbgCur = 0;
    S.dbgPseudoSig = "";
    S.dbgDisasmSig = "";
    renderDebug(loaded, true);
    return api("/api/debug/run", { method: "POST", body: { args: "", stdin: "" } });
  }, "已连接模拟器");
}

async function emuStop() {
  try {
    const r = await api("/api/emu/stop", { method: "POST" });
    if (r.stopped) toast("模拟器已停止", "ok");
    await emuRefresh();
  } catch (e) {
    toast(e.message, "error");
  }
}

/* ============================ attach events ============================ */
function wireEvents() {
  $("#btnOpen").addEventListener("click", () => openFile($("#filePath").value));
  $("#filePath").addEventListener("keydown", (e) => { if (e.key === "Enter") openFile($("#filePath").value); });
  wireDrop();
  $("#btnSaveDb").addEventListener("click", saveDb);
  $("#btnStaticClose").addEventListener("click", () => staticClose());
  $("#btnBrowse").addEventListener("click", openBrowse);
  $("#btnGoto").addEventListener("click", () => doGoto($("#gotoAddr").value));
  $("#gotoAddr").addEventListener("keydown", (e) => { if (e.key === "Enter") doGoto($("#gotoAddr").value); });
  $("#btnXrefs").addEventListener("click", toggleXrefs);
  $("#btnDecompSel").addEventListener("click", () => { showView("decomp"); });
  $("#btnBpSel").addEventListener("click", setBreakpointAtSelection);
  $("#btnRename").addEventListener("click", doRename);
  $("#btnComment").addEventListener("click", doComment);
  $("#btnHexRead").addEventListener("click", () => readHex(parseInt($("#hexAddr").value, 16) || S.curEA, parseInt($("#hexLen").value, 10)));

  $("#funcFilter").addEventListener("input", debounce((e) => renderFunctions(e.target.value)));
  $("#funcList").addEventListener("click", (e) => {
    const item = e.target.closest(".item"); if (!item) return;
    const ea = Number(item.dataset.ea);
    const name = item.querySelector(".fname").textContent;
    openFunction(ea, name);
  });
  $("#disasm").addEventListener("click", (e) => {
    const sym = e.target.closest(".sym");
    if (sym) { e.stopPropagation(); jumpToSymbol(sym.dataset.sym, sym.dataset.ea); return; }
    const ref = e.target.closest(".refchip");
    if (ref) { e.stopPropagation(); gotoEA(Number(ref.dataset.ref)); return; }
    const row = e.target.closest(".line");
    if (row) selectLine(row);
  });
  $("#decomp").addEventListener("click", (e) => {
    const sym = e.target.closest(".sym");
    if (sym) { e.stopPropagation(); jumpToSymbol(sym.dataset.sym, sym.dataset.ea); }
  });
  $("#pseudo").addEventListener("click", (e) => {
    const sym = e.target.closest(".sym");
    if (sym) { e.stopPropagation(); jumpToSymbol(sym.dataset.sym, sym.dataset.ea); }
  });
  $("#disasm").addEventListener("dblclick", (e) => {
    const row = e.target.closest(".line");
    if (!row) return;
    S.curEA = Number(row.dataset.ea);
    showView("decomp");
  });
  $("#xrefBox").addEventListener("click", (e) => {
    const row = e.target.closest(".xrefrow"); if (!row) return;
    gotoEA(Number(row.dataset.ea));
  });
  $("#strList").addEventListener("click", (e) => {
    const it = e.target.closest(".sitem"); if (!it) return;
    const ea = Number(it.dataset.ea);
    S.curEA = ea;
    $("#hexAddr").value = hx(ea);
    showView("hex");
  });
  $("#strFilter").addEventListener("input", debounce((e) => renderStrings(e.target.value)));
  $("#btnSearchGo").addEventListener("click", runSearch);
  $("#searchPattern").addEventListener("keydown", (e) => { if (e.key === "Enter") runSearch(); });
  $("#searchList").addEventListener("click", (e) => {
    const it = e.target.closest(".sitem"); if (!it) return;
    const ea = Number(it.dataset.ea);
    S.curEA = ea;
    $("#hexAddr").value = hx(ea);
    $("#hexLen").value = "64";
    showView("hex");
  });
  $("#impList").addEventListener("click", (e) => {
    const it = e.target.closest(".sitem"); if (!it) return;
    gotoEA(Number(it.dataset.ea));
  });
  const entryListEl = $("#entryList");
  if (entryListEl) {
    entryListEl.addEventListener("click", (e) => {
      const it = e.target.closest(".sitem"); if (!it) return;
      gotoEA(Number(it.dataset.ea));
    });
  }
  $("#segList").addEventListener("click", (e) => {
    const it = e.target.closest(".sitem"); if (!it) return;
    S.curEA = Number(it.dataset.ea);
    $("#hexAddr").value = hx(S.curEA);
    showView("hex");
  });

  $("#btnSettings").addEventListener("click", openSettings);
  $("#btnSaveSettings").addEventListener("click", saveSettings);
  $("#settingsModal").addEventListener("click", (e) => {
    if (e.target.id === "settingsModal" || e.target.dataset.close) closeModal("settingsModal");
  });
  $("#browseModal").addEventListener("click", (e) => {
    if (e.target.id === "browseModal" || e.target.dataset.close) closeModal("browseModal");
  });

  $("#btnDbgLoad").addEventListener("click", async () => {
    const path = (S.meta && S.meta.path) ? S.meta.path : $("#filePath").value.trim();
    if (!path) { toast("先选择要调试的可执行文件", "error"); return; }
    await dbgAction(async () => {
      const st = await api("/api/debug/load", {
        method: "POST",
        body: { path, remote: $("#dbgRemote").value.trim(), arch: "" },
      });
      S.settings.remote = st.remote;
      S.dbgCur = 0;
      S.dbgPseudoSig = "";
      S.dbgDisasmSig = "";
      renderDebug(st, true);
      return st;
    }, "调试目标已加载");
  });
  $("#btnDbgRun").addEventListener("click", () => dbgAction(() => api("/api/debug/run", { method: "POST", body: { args: $("#dbgArgs").value, stdin: ($("#dbgStdin").value || "").trim() } }), "已运行"));
  $("#btnDbgStdin").addEventListener("click", () => openBrowse("stdin"));
  $("#btnEmuBrowse").addEventListener("click", () => openBrowse("emu"));
  const btnEmuInspect = $("#btnEmuInspect");
  if (btnEmuInspect) btnEmuInspect.addEventListener("click", () => emuInspectElf());
  const emuElfInput = $("#emuElf");
  if (emuElfInput) emuElfInput.addEventListener("keydown", (e) => { if (e.key === "Enter") emuInspectElf(); });
  $("#btnEmuStart").addEventListener("click", emuStart);
  $("#btnEmuConnect").addEventListener("click", emuConnect);
  $("#btnEmuStop").addEventListener("click", emuStop);
  $("#btnEmuInstallGdb").addEventListener("click", emuInstallGdb);
  $("#emuPort").addEventListener("keydown", (e) => { if (e.key === "Enter") emuStart(); });
  $("#btnFwScan").addEventListener("click", openFwScan);
  $("#btnFwGo").addEventListener("click", runFwScan);
  $("#fwPath").addEventListener("keydown", (e) => { if (e.key === "Enter") runFwScan(); });
  $("#btnFwDeep").addEventListener("click", runFwDeep);
  $("#btnFwBrowse").addEventListener("click", () => openBrowse("fw"));
  $("#btnFwKeyBrowse").addEventListener("click", () => openBrowse("fw-key"));
  $("#btnFwKeyClear").addEventListener("click", () => { $("#fwKeyPath").value = ""; });
  $("#btnFwStrings").addEventListener("click", fwShowStrings);
  $("#btnFwHealth").addEventListener("click", () => fwRunHealth());
  $("#btnFwDiff").addEventListener("click", fwToggleDiff);
  const btnFwDiffBrowseA = $("#btnFwDiffBrowseA");
  if (btnFwDiffBrowseA) btnFwDiffBrowseA.addEventListener("click", () => openBrowse("dir", "#fwDiffA"));
  const btnFwDiffBrowseB = $("#btnFwDiffBrowseB");
  if (btnFwDiffBrowseB) btnFwDiffBrowseB.addEventListener("click", () => openBrowse("dir", "#fwDiffB"));
  $("#btnFwDiffRun").addEventListener("click", fwRunDiff);
  $("#btnFwDiffClose").addEventListener("click", () => $("#fwDiffBar").classList.add("hidden"));
  $("#btnFwReveal").addEventListener("click", fwRevealCreds);
  $("#btnFwSaveText").addEventListener("click", fwSaveText);
  $("#fwResults").addEventListener("click", async (e) => {
    const b = e.target.closest("button[data-fw]");
    if (!b) return;
    const h = (S.fwHits || [])[Number(b.dataset.fw)];
    if (!h) return;
    const act = b.dataset.act;
    if (act === "extract" || act === "open") {
      const r = await fwExtract(h);
      if (r && !r.truncated && act === "open") {
        setWorkspace("static");
        $("#filePath").value = r.path;
        await openFile(r.path);
      }
      return;
    }
    if (act === "uimage") return fwShowUimage(h);
    if (act === "dtb") return fwShowDtb(h);
    if (act === "dtb_inject" && window.taLoadHwmap) {
      return window.taLoadHwmap(S.fwPath, h.offset || 0);
    }
  });
  $("#btnDbgPause").addEventListener("click", () => dbgAction(() => api("/api/debug/interrupt", { method: "POST" }), "已暂停"));
  $("#btnDbgStepIn").addEventListener("click", () => dbgAction(() => api("/api/debug/step/in", { method: "POST" })));
  $("#btnDbgStepOver").addEventListener("click", () => dbgAction(() => api("/api/debug/step/over", { method: "POST" })));
  const btnDbgStepInI = $("#btnDbgStepInI");
  if (btnDbgStepInI) btnDbgStepInI.addEventListener("click", () => dbgAction(() => api("/api/debug/step/stepi", { method: "POST" })));
  const btnDbgStepOverI = $("#btnDbgStepOverI");
  if (btnDbgStepOverI) btnDbgStepOverI.addEventListener("click", () => dbgAction(() => api("/api/debug/step/nexti", { method: "POST" })));
  $("#btnDbgStepOut").addEventListener("click", () => dbgAction(() => api("/api/debug/step/out", { method: "POST" })));
  $("#btnDbgStop").addEventListener("click", () => dbgAction(() => api("/api/debug/stop", { method: "POST" }), "调试会话已结束"));
  $("#btnRefreshDbg").addEventListener("click", () => refreshDebug(true));
  $("#dbgViewTabs").addEventListener("click", (e) => {
    const b = e.target.closest("[data-dview]");
    if (b) setDbgView(b.dataset.dview);
  });
  $("#btnFollowPc").addEventListener("click", () => {
    if (!S.debug.stopped || S.delta == null || S.debug.pc == null) return;
    const ea = S.debug.pc - S.delta;
    status(`同步指令 → 静态地址 ${hx(ea)}`);
    setWorkspace("static");
    gotoAddress(ea);
  });

  $("#btnBpAdd").addEventListener("click", async () => {
    const spec = $("#bpInput").value.trim();
    if (!spec) return;
    await dbgAction(() => api("/api/debug/break", { method: "POST", body: { spec } }), "断点已设置");
    $("#bpInput").value = "";
  });
  $("#bpInput").addEventListener("keydown", (e) => { if (e.key === "Enter") $("#btnBpAdd").click(); });
  $("#btnWatchAdd").addEventListener("click", async () => {
    const expr = $("#watchInput").value.trim();
    if (!expr) return;
    const kind = $("#watchKind").value;
    await dbgAction(() => api("/api/debug/watch", { method: "POST", body: { expr, kind } }), "观察点已设置");
    $("#watchInput").value = "";
  });
  $("#watchInput").addEventListener("keydown", (e) => { if (e.key === "Enter") $("#btnWatchAdd").click(); });
  $("#bpList").addEventListener("click", async (e) => {
    const del = e.target.closest("[data-del]");
    if (del) {
      await dbgAction(() => api(`/api/debug/break/${Number(del.dataset.del)}`, { method: "DELETE" }), "断点已删除");
      return;
    }
    const toggle = e.target.closest("[data-toggle]");
    if (toggle) {
      const bp = findBp(toggle.dataset.toggle);
      if (!bp) return;
      await dbgAction(() => api("/api/debug/break/enable", {
        method: "POST", body: { number: Number(bp.number), enabled: !bp.enabled },
      }), bp.enabled ? "断点已停用" : "断点已启用");
      return;
    }
    const edit = e.target.closest("[data-edit]");
    if (edit) {
      const box = $(`[data-editbox="${edit.dataset.edit}"]`);
      if (box) box.classList.toggle("hidden");
      return;
    }
    const apply = e.target.closest("[data-apply]");
    if (apply) {
      const num = Number(apply.dataset.apply);
      const box = $(`[data-editbox="${apply.dataset.apply}"]`);
      if (!box) return;
      const cond = box.querySelector("[data-cond]").value.trim();
      const ignore = parseInt(box.querySelector("[data-ignore]").value, 10);
      await dbgAction(async () => {
        await api("/api/debug/break/condition", { method: "POST", body: { number: num, cond } });
        await api("/api/debug/break/ignore", { method: "POST", body: { number: num, count: Number.isFinite(ignore) ? ignore : 0 } });
      }, "断点条件已更新");
      return;
    }
  });

  $("#watchList").addEventListener("click", (e) => {
    const del = e.target.closest("[data-wdel]");
    if (del) {
      S.watches = S.watches.filter((x) => x !== del.dataset.wdel);
      renderWatchList({});
      refreshWatches(true).catch(() => {});
    }
  });
  $("#btnWatchExpr").addEventListener("click", () => {
    const expr = $("#watchExpr").value.trim();
    if (!expr) return;
    if (!S.watches.includes(expr)) S.watches.push(expr);
    $("#watchExpr").value = "";
    renderWatchList({});
    refreshWatches(true).catch(() => {});
  });
  $("#watchExpr").addEventListener("keydown", (e) => { if (e.key === "Enter") $("#btnWatchExpr").click(); });

  $("#frameList").addEventListener("click", (e) => {
    const f = e.target.closest(".frame");
    if (!f) return;
    const level = Number(f.dataset.level);
    if (!Number.isFinite(level)) return;
    dbgAction(() => api("/api/debug/frame", { method: "POST", body: { level } }), `已切换到栈帧 #${level}`);
  });
  $("#threadList").addEventListener("click", (e) => {
    const t = e.target.closest("[data-tid]");
    if (!t) return;
    dbgAction(() => api("/api/debug/thread", { method: "POST", body: { id: t.dataset.tid } }), `已切换到线程 ${t.dataset.tid}`);
  });
  $("#btnMemDis").addEventListener("click", async () => {
    const addr = $("#memAddr").value.trim() || "0x0";
    try {
      const r = await api("/api/debug/disasm", { method: "POST", body: { addr, count: 80 } });
      const box = $("#memDisasm");
      box.classList.add("show");
      box.innerHTML = (r.lines || []).map((l) => `
        <div class="line" data-mem-ea="${l.ea}">
          <span class="addr">${hx(l.ea)}</span>
          <span class="bytes">${esc(l.bytes)}</span>
          <span class="txt">${colorAsm(l.text)}</span>
        </div>`).join("") || `<div class="panehint">无法反汇编该地址</div>`;
      box.scrollTop = 0;
      status(`内存反汇编 @ ${hx(r.addr)} · ${(r.lines || []).length} 条`);
    } catch (e) { toast(e.message, "error"); }
  });

  $("#dbgDisasm").addEventListener("click", (e) => {
    const row = e.target.closest("[data-dbg-ea]");
    if (!row) return;
    S.dbgCur = Number(row.dataset.dbgEa);
    renderDbgDisasm(S.debug, true);
  });
  $("#btnRunTo").addEventListener("click", async () => {
    if (!S.debug || !S.debug.stopped || S.debug.exited) { toast("目标未暂停", "error"); return; }
    const ea = S.dbgCur || S.debug.pc;
    if (!ea) { toast("先动态反汇编里选中一行", "error"); return; }
    try {
      const r = await api("/api/debug/break", { method: "POST", body: { spec: hx(ea) } });
      S.runToBp = r.number != null ? r.number : null;
      await api("/api/debug/continue", { method: "POST" });
      status(`运行到 ${hx(ea)}…`);
      await refreshDebug(true);
    } catch (e) { toast(e.message, "error"); }
  });

  $("#btnRel").addEventListener("click", showRelations);
  $("#btnExport").addEventListener("click", exportCurrent);
  $("#btnExportC").addEventListener("click", exportDecompiledC);
  $("#btnPatch").addEventListener("click", () => doPatch(false));
  $("#btnPatchFile").addEventListener("click", () => doPatch(true));
  $("#btnBmToggle").addEventListener("click", toggleBookmark);
  $("#btnBmClear").addEventListener("click", () => {
    if (!S.bookmarks.length) return;
    if (!confirm("清空当前文件的所有书签？")) return;
    S.bookmarks = [];
    saveBookmarks();
    toast("已清空书签", "", 1600);
  });
  $("#nameFilter").addEventListener("input", debounce((e) => renderNames(e.target.value)));
  $("#nameList").addEventListener("click", (e) => {
    const it = e.target.closest(".item"); if (!it) return;
    gotoAddress(Number(it.dataset.ea));
  });
  $("#bmList").addEventListener("click", (e) => {
    const del = e.target.closest("[data-bmdel]");
    if (del) {
      S.bookmarks = S.bookmarks.filter((x) => Number(x.ea) !== Number(del.dataset.bmdel));
      saveBookmarks();
      return;
    }
    const it = e.target.closest("[data-bm]");
    if (!it) return;
    gotoAddress(Number(it.dataset.bm));
  });
  $("#relCallers").addEventListener("click", (e) => {
    const row = e.target.closest("[data-rel]"); if (!row) return;
    closeModal("relModal");
    gotoAddress(Number(row.dataset.rel));
  });
  $("#relCallees").addEventListener("click", (e) => {
    const row = e.target.closest("[data-rel]"); if (!row) return;
    closeModal("relModal");
    gotoAddress(Number(row.dataset.rel));
  });
  $("#relModal").addEventListener("click", (e) => {
    if (e.target.id === "relModal" || e.target.dataset.close) closeModal("relModal");
  });

  $("#btnAttach").addEventListener("click", openAttach);
  $("#btnProcRefresh").addEventListener("click", loadProcs);
  $("#procFilter").addEventListener("input", debounce(renderProcs));
  $("#procList").addEventListener("click", async (e) => {
    const it = e.target.closest("[data-pid]"); if (!it) return;
    if (!S.debug || !S.debug.active) { toast("先在调试页点“加载”启动 GDB", "error"); return; }
    const pid = Number(it.dataset.pid);
    closeModal("attachModal");
    await dbgAction(() => api("/api/debug/attach", { method: "POST", body: { pid } }), `已附加到 pid ${pid}`);
  });
  $("#attachModal").addEventListener("click", (e) => {
    if (e.target.id === "attachModal" || e.target.dataset.close) closeModal("attachModal");
  });
  $$("#wsbar button").forEach((b) => {
    const index = WORKSPACE_ORDER.indexOf(b.dataset.ws);
    if (index >= 0) {
      const shortcut = `Ctrl+${index + 1}`;
      b.setAttribute("aria-keyshortcuts", `Control+${index + 1}`);
      if (b.title && !b.title.includes(shortcut)) b.title += ` · ${shortcut}`;
    }
    b.addEventListener("click", () => setWorkspace(b.dataset.ws));
  });
  wireAgent();
  wireHardware();

  $("#regTable").addEventListener("dblclick", async (e) => {
    const row = e.target.closest(".regrow"); if (!row) return;
    const name = row.dataset.name;
    const cur = row.dataset.val;
    const val = prompt(`修改 ${name}（当前 ${cur}）`, cur);
    if (val == null) return;
    await dbgAction(() => api("/api/debug/reg/write", { method: "POST", body: { name, value: val.trim() } }), `${name} 已写入`);
  });

  $("#btnMemRead").addEventListener("click", async () => {
    const addr = $("#memAddr").value.trim() || "0x0";
    const len = parseInt($("#memLen").value, 10) || 256;
    try {
      let r;
      try {
        r = await api("/api/debug/mem/read", { method: "POST", body: { addr, len } });
      } catch (e) {
        if (e && e.status === 409 && e.payload && e.payload.requires_confirmation) {
          const regs = (e.payload.read_sensitive_registers || [])
            .map((x) => `${x.name} (${x.addr_hex}, ${x.read_action || "副作用"})：${x.read_side_effect || ""}`)
            .join("\n");
          if (!confirm(`⚠️ 该地址范围命中具有读取副作用的硬件寄存器：\n${regs}\n\n读取可能弹出 RX FIFO 或清除粘滞状态位。确定仍要读取？`)) {
            status("已取消读取敏感寄存器");
            return;
          }
          r = await api("/api/debug/mem/read", { method: "POST", body: { addr, len, confirm_side_effect: true } });
        } else {
          throw e;
        }
      }
      $("#memDump").textContent = (r.lines || []).join("\n");
      const warnSuffix = (r.side_effect_warnings && r.side_effect_warnings.length)
        ? ` · ⚠ 含 ${r.side_effect_warnings.length} 个读敏感寄存器` : "";
      status(`已读取 ${r.size} 字节 @ ${hx(r.addr)}${warnSuffix}`);
    } catch (e) { toast(e.message, "error"); }
  });
  $("#btnMemWrite").addEventListener("click", async () => {
    const addr = $("#memWrAddr").value.trim();
    const data = $("#memWrData").value.trim();
    if (!addr || !data) { toast("填写写入地址与十六进制数据", "error"); return; }
    try {
      const r = await api("/api/debug/mem/write", { method: "POST", body: { addr, data } });
      toast(`已写入 ${r.bytes} 字节`, "ok");
      await refreshDebug(true);
    } catch (e) { toast(e.message, "error"); }
  });

  // keyboard shortcuts
  document.addEventListener("keydown", (e) => {
    const tag = (document.activeElement && document.activeElement.tagName) || "";
    const typing = tag === "INPUT" || tag === "TEXTAREA";
    if (e.key === "Escape") {
      // 先关最上层弹窗（输入框聚焦时也生效），没有弹窗再交给硬件标记 / 测量模式
      const open = $$(".modal").filter((m) => !m.classList.contains("hidden"));
      if (open.length) {
        e.preventDefault();
        const id = open[open.length - 1].id;
        // Extended panels use this hook to invalidate an in-flight response
        // before the global Escape handler hides their modal. Without it a
        // slow task/skills/pipeline request could repopulate a closed dialog.
        if (typeof window.taInvalidatePanelModal === "function") window.taInvalidatePanelModal(id);
        closeModal(id);
        return;
      }
    }
    // Do not let global IDE shortcuts operate the hidden workspace behind a
    // dialog.  F5/F9/F10 and Ctrl+1…6 are especially surprising while a
    // settings, browse, attach, or project modal is open.  Modal-local
    // handlers still run first during the event's target/bubble phase.
    if ($$(".modal").some((m) => !m.classList.contains("hidden"))) return;
    if (e.ctrlKey && e.key.toLowerCase() === "g") {
      e.preventDefault(); $("#gotoAddr").focus(); $("#gotoAddr").select();
      return;
    }
    if (e.ctrlKey && !e.altKey && e.key.toLowerCase() === "f") {
      if (focusCurrentFilter()) e.preventDefault();
      return;
    }
    if (e.ctrlKey && !e.altKey && e.key.toLowerCase() === "m" && S.ws === "hardware" && S.hw.state) {
      e.preventDefault();
      hwSetTool("measure");
      return;
    }
    // Desktop-IDE workspace navigation.  Handle these before the typing guard
    // so Ctrl+1…6 remains a reliable escape from a busy filter field.
    if (e.ctrlKey && !e.altKey && !e.metaKey && !e.isComposing) {
      const digit = /^([1-6])$/.exec(e.key);
      if (digit) {
        e.preventDefault();
        setWorkspace(WORKSPACE_ORDER[Number(digit[1]) - 1]);
        return;
      }
      if (e.key === "Tab") {
        e.preventDefault();
        const step = e.shiftKey ? -1 : 1;
        const current = Math.max(0, WORKSPACE_ORDER.indexOf(S.ws));
        const next = (current + step + WORKSPACE_ORDER.length) % WORKSPACE_ORDER.length;
        setWorkspace(WORKSPACE_ORDER[next]);
        return;
      }
      if (!typing && !e.shiftKey && e.key.toLowerCase() === "s" && S.ws === "static") {
        e.preventDefault();
        const save = $("#btnSaveDb");
        if (save && !save.disabled) save.click();
        return;
      }
    }
    if (typing) return;
    if (e.key === "Escape" && S.ws === "hardware" && (S.hw.tool || S.hw.pending)) {
      e.preventDefault();
      hwSetTool("");
      $("#hwStatusLine").textContent = "已退出标记 / 测量模式";
      return;
    }
    if (e.key === "F5") { e.preventDefault(); $("#btnDbgRun").click(); }
    if (e.key === "F9") { e.preventDefault(); setBreakpointAtSelection(); }
    if (e.key === "F10") { e.preventDefault(); $("#btnDbgStepOver").click(); }
    if (e.key === "F11") { e.preventDefault(); $("#btnDbgStepIn").click(); }
  });
}

function focusCurrentFilter() {
  let sel = "";
  if (S.ws === "static") {
    const tab = document.querySelector("#leftTabs button.active");
    const map = { funcs: "#funcFilter", names: "#nameFilter", strings: "#strFilter", search: "#searchPattern" };
    sel = map[tab && tab.dataset.tab] || "";
  } else if (S.ws === "hardware") {
    const tab = document.querySelector("#hwTabs button.active");
    const map = { layers: "#hwLayerFilter", comps: "#hwCompFilter", nets: "#hwNetFilter" };
    sel = map[tab && tab.dataset.hwtab] || "";
  }
  const el = sel ? $(sel) : null;
  if (!el) return false;
  el.focus();
  if (el.select) el.select();
  return true;
}

async function setBreakpointAtSelection() {
  if (!S.curEA) { toast("先在反汇编里选中一行", "error"); return; }
  if (!S.debug || !S.debug.active) { toast("先加载调试会话（动态调试页“加载”）", "error"); return; }
  if (S.delta == null) {
    toast("还没有静态↔运行地址映射。先“运行”让程序在 main 暂停，或直接在断点输入框填运行时地址。", "error", 6500);
    return;
  }
  const runtime = S.curEA + S.delta;
  await dbgAction(() => api("/api/debug/break", { method: "POST", body: { spec: hx(runtime) } }), `断点 @ ${hx(runtime)}（静态 ${hx(S.curEA)}）`);
}

/* ============================ settings modal ============================ */
function openSettings() {
  $("#setGdb").value = S.settings.gdb_cmd || "";
  $("#setRemote").value = S.settings.remote || "";
  api("/api/health").then((h) => {
    $("#idaHint").textContent =
      `Ghidra 引擎: ${h.static_alive ? "运行中" : "待启动（首次打开文件时自动启动）"}\n` +
      `GDB: ${h.gdb || "未配置"}\n` + `静态分析日志: ${h.static_log}`;
  }).catch(() => {});
  openModal("settingsModal");
}

async function saveSettings() {
  try {
    const cfg = await api("/api/settings", {
      method: "POST",
      body: { gdb_cmd: $("#setGdb").value.trim(), remote: $("#setRemote").value.trim(), last_path: "" },
    });
    S.settings = Object.assign(S.settings, cfg);
    updateGdbLabel();
    closeModal("settingsModal");
    toast("设置已保存", "ok", 1800);
  } catch (e) { toast(e.message, "error"); }
}

/* ============================ file browser ============================ */
let browseCurrent = "";
let browseMode = "open";
let browseInputSelector = "";
let browseRequestSeq = 0;
async function openBrowse(mode = "open", targetSelector = "") {
  const requestSeq = ++browseRequestSeq;
  browseMode = mode;
  browseInputSelector = targetSelector || "";
  const selInput = $("#browseSelected");
  const openBtn = $("#btnBrowseOpen");
  if (selInput) {
    selInput.value = "";
    selInput.placeholder = mode === "dir" ? "留空则使用当前浏览目录" : "选中的文件";
  }
  if (openBtn) openBtn.textContent = mode === "dir" ? "选择此目录" : "打开";
  openModal("browseModal");
  let start = S.settings.last_path || "";
  if (start) start = start.replace(/[\\/][^\\/]*$/, "") || start;
  if (!start) start = "C:\\";
  await browseTo(start, requestSeq);
}
async function browseTo(path, requestSeq = ++browseRequestSeq) {
  try {
    const data = await api(`/api/fs?path=${encodeURIComponent(path || "")}`);
    if (requestSeq !== browseRequestSeq || $("#browseModal").classList.contains("hidden")) return;
    browseCurrent = data.path || "";
    $("#browsePath").value = browseCurrent;
    const drives = data.drives || [];
    $("#browseDrives").innerHTML = drives.map((d) => `<button class="ghost small" data-drive="${esc(d)}">${esc(d)}</button>`).join("");
    const parts = [];
    if (data.parent) parts.push(`<div class="bitem dir" data-dir="${esc(data.parent)}"><span class="bname">..</span></div>`);
    for (const d of data.dirs || []) {
      parts.push(`<div class="bitem dir" data-dir="${esc(d.path)}"><span class="bname">${esc(d.name)}</span></div>`);
    }
    for (const f of data.files || []) {
      parts.push(`<div class="bitem" data-file="${esc(f.path)}"><span class="bname">${esc(f.name)}</span><span class="bsize">${fmtSize(f.size)}</span></div>`);
    }
    $("#browseList").innerHTML = parts.join("") || `<div class="panehint">空目录</div>`;
  } catch (e) {
    if (requestSeq !== browseRequestSeq || $("#browseModal").classList.contains("hidden")) return;
    toast(e.message, "error");
  }
}
function wireBrowse() {
  $("#btnBrowseGo").addEventListener("click", () => browseTo($("#browsePath").value.trim()));
  $("#browsePath").addEventListener("keydown", (e) => { if (e.key === "Enter") browseTo($("#browsePath").value.trim()); });
  $("#browseDrives").addEventListener("click", (e) => {
    const b = e.target.closest("[data-drive]"); if (!b) return;
    browseTo(b.dataset.drive);
  });
  $("#browseList").addEventListener("click", (e) => {
    const dir = e.target.closest("[data-dir]");
    if (dir) { browseTo(dir.dataset.dir); return; }
    const file = e.target.closest("[data-file]");
    if (file) {
      $("#browseSelected").value = file.dataset.file;
      $$("#browseList .bitem").forEach((x) => x.classList.remove("active"));
      file.classList.add("active");
    }
  });
  $("#browseList").addEventListener("dblclick", (e) => {
    const file = e.target.closest("[data-file]");
    if (file) {
      closeModal("browseModal");
      if (browseMode === "stdin") {
        $("#dbgStdin").value = file.dataset.file;
        return;
      }
      if (browseMode === "emu") {
        $("#emuElf").value = file.dataset.file;
        emuInspectElf(file.dataset.file);
        return;
      }
      if (browseMode === "fw") {
        $("#fwPath").value = file.dataset.file;
        return;
      }
      if (browseMode === "fw-key") {
        $("#fwKeyPath").value = file.dataset.file;
        return;
      }
      if (browseMode === "hw") {
        $("#hwPath").value = file.dataset.file;
        openHardware(file.dataset.file);
        return;
      }
      if (browseMode === "model") {
        $("#mdlPath").value = file.dataset.file;
        if (window.mdlOpen) { setWorkspace("model"); window.mdlOpen(file.dataset.file); }
        return;
      }
      if (browseMode === "mdlout") {
        $("#mdlEditOut").value = file.dataset.file;
        return;
      }
      if (browseMode === "input" && browseInputSelector) {
        const inp = $(browseInputSelector);
        if (inp) inp.value = file.dataset.file;
        return;
      }
      if (browseMode === "hwmap") {
        $("#hwmapPath").value = file.dataset.file;
        if (window.taLoadHwmap) window.taLoadHwmap(file.dataset.file);
        return;
      }
      $("#filePath").value = file.dataset.file;
      openFile(file.dataset.file);
    }
  });
  $("#btnBrowseOpen").addEventListener("click", () => {
    const raw = $("#browseSelected").value.trim();
    const p = browseMode === "dir" ? (raw || browseCurrent) : raw;
    if (!p) { toast(browseMode === "dir" ? "先进入或输入目录" : "先选中文件", "error"); return; }
    closeModal("browseModal");
    if (browseMode === "dir" && browseInputSelector) {
      const inp = $(browseInputSelector);
      if (inp) inp.value = p;
      return;
    }
    if (browseMode === "stdin") {
      $("#dbgStdin").value = p;
      return;
    }
    if (browseMode === "emu") {
      $("#emuElf").value = p;
      emuInspectElf(p);
      return;
    }
    if (browseMode === "fw") {
      $("#fwPath").value = p;
      return;
    }
    if (browseMode === "fw-key") {
      $("#fwKeyPath").value = p;
      return;
    }
    if (browseMode === "hw") {
      $("#hwPath").value = p;
      openHardware(p);
      return;
    }
    if (browseMode === "model") {
      $("#mdlPath").value = p;
      if (window.mdlOpen) { setWorkspace("model"); window.mdlOpen(p); }
      return;
    }
    if (browseMode === "mdlout") {
      $("#mdlEditOut").value = p;
      return;
    }
    if (browseMode === "input" && browseInputSelector) {
      const inp = $(browseInputSelector);
      if (inp) inp.value = p;
      return;
    }
    if (browseMode === "hwmap") {
      $("#hwmapPath").value = p;
      if (window.taLoadHwmap) window.taLoadHwmap(p);
      return;
    }
    $("#filePath").value = p;
    openFile(p);
  });
}

/* ============================ hardware ============================ */
function hwKindLabel(kind) {
  if (kind === "project" && /\.kicad_sch$/i.test(S.hw.state?.path || "")) return "KiCad 工程";
  return ({ pinout: "PDF 引脚表", pcb: "PCB 板卡", sch: "原理图", project: "Altium 工程" })[kind] || (kind || "硬件文件");
}

function hwMetaLine(st) {
  const sm = st.summary || {};
  const stats = st.stats || {};
  const bits = [];
  if (sm.type === "PDF") return `${sm.pages} 页 · ${stats.pins} 条引脚记录`;
  if (sm.type === "PCB") {
    bits.push(`板框 ${sm.board || "?"}`);
    bits.push(`${stats.components || 0} 元件 · ${stats.nets || 0} 网络`);
    bits.push(`${stats.tracks || 0} 走线 · ${stats.vias || 0} 过孔 · ${stats.pads || 0} 焊盘`);
  } else if (sm.type === "SCH") {
    bits.push(`图幅 ${sm.sheet || "?"}`);
    bits.push(`${stats.components || 0} 器件 · ${stats.wires || 0} 导线 · ${stats.nets || 0} 网络`);
  } else if (sm.type === "PROJECT") {
    bits.push(`${(st.documents || []).length} 个文档 · ${sm.sheets || 0} 页原理图 · ${stats.components || 0} 器件 · ${stats.nets || 0} 网络`);
  }
  return bits.join(" · ");
}

async function openHardware(path) {
  path = (path || "").trim().replace(/^"|"$/g, "");
  if (!path) { toast("请输入硬件文件路径", "error"); return; }
  if (S.hw.busy) return;
  const openSeq = ++S.hw.openSeq;
  const viewSeq = ++S.hw.viewSeq;
  S.hw.busy = true;
  const btn = $("#btnHwOpen");
  btn.disabled = true;
  btn.textContent = "解析中…";
  $("#hwStatusLine").textContent = `正在解析 ${basename(path)} …`;
  try {
    const st = await api("/api/hw/open", { method: "POST", body: { path } });
    if (openSeq !== S.hw.openSeq) return;
    S.hw.state = st;
    S.hw.zoom = 1;
    S.hw.hiddenLayers = new Set();
    S.hw.activeLayer = null;
    S.hw.activeComp = null;
    S.hw.activeNet = null;
    S.hw.debug = null;
    S.hw.audit = null;
    S.hw.cross = null;
    S.hw.pipeline = null;
    S.hw.evidenceFilter = { query: "", layer: "", provenance: "", verification: "", minConfidence: "", expanded: false };
    S.hw.evidenceZoom = 1;
    S.hw.crossRunSeq = (S.hw.crossRunSeq || 0) + 1;
    S.hw.resumeSeq = (S.hw.resumeSeq || 0) + 1;
    S.hw.toolSeq = (S.hw.toolSeq || 0) + 1;
    S.hw.showHiddenText = false;
    S.hw.mode = st.has_preview ? "preview" : "vector";
    $("#hwPath").value = st.path || path;
    await hwRenderAll(st, openSeq, viewSeq);
    if (openSeq !== S.hw.openSeq) return;
    setWorkspace("hardware");
    toast(`已解析 ${st.name || basename(path)}`, "ok");
  } catch (e) {
    status(e.message, true);
    toast(e.message, "error", 7000);
    $("#hwStatusLine").textContent = e.message;
  } finally {
    S.hw.busy = false;
    btn.disabled = false;
    btn.textContent = "打开";
  }
}

async function hwRenderAll(st, openSeq = S.hw.openSeq, viewSeq = S.hw.viewSeq) {
  if (openSeq !== S.hw.openSeq || viewSeq !== S.hw.viewSeq) return false;
  hwSyncAnnotations(st);
  const chip = $("#hwKindChip");
  chip.className = "chip ok";
  chip.textContent = hwKindLabel(st.kind) + " · " + fmtSize(st.size || 0);
  $("#hwSummary").textContent = hwMetaLine(st);
  $("#hwViewTitle").textContent = st.name || "板卡视图";
  $("#hwViewInfo").textContent = hwMetaLine(st);
  if (window.taSyncHwViews) window.taSyncHwViews(st);
  $("#hwEmpty").classList.add("hidden");
  $("#hwStatusLine").textContent = (st.warnings && st.warnings.length)
    ? "提示：" + st.warnings.join("；")
    : hwMetaLine(st);
  hwPinoutMode(st.kind === "pinout");
  const canAnnotate = !!(st.has_svg && st.kind !== "project" && st.kind !== "pinout");
  $("#btnHwMark").disabled = !canAnnotate;
  $("#btnHwMeasure").disabled = !canAnnotate;
  $("#btnHwHiddenText").classList.toggle("hidden", st.kind !== "pcb");
  $("#btnHwPreview").classList.toggle("hidden", !st.has_preview);
  $("#btnHwVector").classList.toggle("hidden", !st.has_svg);
  hwRenderLayers();
  hwRenderComps();
  hwRenderNets();
  hwRenderDebug();
  hwRenderAudit();
  hwRenderCross();
  hwRenderMarks();
  hwRenderStats("#hwStats");
  hwRenderStats("#hwQuickStats");
  hwClearSelection(true);
  if (st.has_svg) {
    try {
      await hwLoadSvg(st.path, viewSeq);
      if (openSeq !== S.hw.openSeq || viewSeq !== S.hw.viewSeq) return false;
    } catch (e) {
      if (openSeq !== S.hw.openSeq || viewSeq !== S.hw.viewSeq) return false;
      $("#hwStatusLine").textContent = "矢量视图加载失败：" + e.message;
    }
  } else {
    $("#hwViewport").innerHTML = "";
  }
  if (st.has_preview) {
    hwLoadPreview(st.path, viewSeq);
  } else {
    hwResetPreviewSrc();
  }
  if (!st.has_svg && !st.has_preview) {
    $("#hwViewport").classList.add("hidden");
    $("#hwPreviewImg").classList.add("hidden");
    $("#hwEmpty").classList.remove("hidden");
    $("#hwEmpty").innerHTML = `<div class="hwemptytitle">${esc(st.name || "")}</div>` +
      `<div>${esc(hwKindLabel(st.kind))} 没有可显示的图形数据</div>` +
      ((st.documents || []).length ? `<div class="dim small">文档：${esc(st.documents.join("、"))}</div>` : "");
  } else {
    hwShowMode();
  }
  hwApplyZoom();
  return true;
}

async function hwLoadSvg(path, viewSeq = S.hw.viewSeq) {
  const r = await fetch("/api/hw/svg", {
    cache: "no-store",
    headers: API_TOKEN ? { "X-TakeApart-Token": API_TOKEN } : {},
  });
  if (!r.ok) {
    let detail = `HTTP ${r.status}`;
    try { const d = await r.json(); detail = d.detail || detail; } catch (e) { /* ignore */ }
    throw new Error(detail);
  }
  const text = await r.text();
  if (viewSeq !== S.hw.viewSeq || (path && (!S.hw.state || S.hw.state.path !== path))) return;
  const vp = $("#hwViewport");
  vp.innerHTML = text;
  hwApplyLayerVisibility();
  hwApplyTextVisibility();
  hwRenderOverlay();
}

function hwResetPreviewSrc() {
  const img = $("#hwPreviewImg");
  if (img.dataset.blob) {
    try { URL.revokeObjectURL(img.dataset.blob); } catch (e) { /* ignore */ }
    delete img.dataset.blob;
  }
  img.removeAttribute("src");
}

async function hwLoadPreview(path, viewSeq = S.hw.viewSeq) {
  const img = $("#hwPreviewImg");
  try {
    const r = await fetch(`/api/hw/preview?t=${Date.now()}`, {
      cache: "no-store",
      headers: API_TOKEN ? { "X-TakeApart-Token": API_TOKEN } : {},
    });
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    const blob = await r.blob();
    if (viewSeq !== S.hw.viewSeq || (path && (!S.hw.state || S.hw.state.path !== path))) return;
    if (img.dataset.blob) {
      try { URL.revokeObjectURL(img.dataset.blob); } catch (e) { /* ignore */ }
    }
    const url = URL.createObjectURL(blob);
    img.dataset.blob = url;
    img.src = url;
  } catch (e) {
    if (viewSeq !== S.hw.viewSeq) return;
    hwResetPreviewSrc();
    $("#hwStatusLine").textContent = "位图预览加载失败：" + e.message;
  }
}

function hwApplyLayerVisibility() {
  const vp = $("#hwViewport");
  vp.querySelectorAll("g[data-layer]").forEach((g) => {
    const id = String(g.getAttribute("data-layer"));
    g.style.display = S.hw.hiddenLayers.has(id) ? "none" : "";
  });
}

function hwApplyTextVisibility() {
  const svg = $("#hwViewport").querySelector("svg");
  if (svg) svg.classList.toggle("hwshowhidden", !!S.hw.showHiddenText);
  const btn = $("#btnHwHiddenText");
  if (btn) {
    btn.classList.toggle("on", !!S.hw.showHiddenText);
    btn.setAttribute("aria-pressed", S.hw.showHiddenText ? "true" : "false");
  }
}

function hwPinoutMode(enabled) {
  const pins = $("#btnHwPinsCsv");
  if (enabled || !pins.classList.contains("hidden")) $("#hwCompFilter").value = "";
  pins.classList.toggle("hidden", !enabled);
  $("#btnHwBom").classList.toggle("hidden", enabled);
  $("#hwTabs [data-hwtab=comps]").textContent = enabled ? "引脚" : "元件";
  $("#hwCompFilter").placeholder = enabled ? "搜索页码 / 引脚号 / 名称 / 封装 / 说明…" : "过滤位号 / 封装 / 型号…";
  if (enabled) hwSetTab("comps");
}

function hwSetTab(name) {
  $$("#hwTabs button").forEach((b) => b.classList.toggle("active", b.dataset.hwtab === name));
  const map = { layers: "hwPaneLayers", comps: "hwPaneComps", nets: "hwPaneNets",
    debug: "hwPaneDebug", audit: "hwPaneAudit", cross: "hwPaneCross",
    marks: "hwPaneMarks", stats: "hwPaneStats" };
  $$("#wsHardware .pane").forEach((p) => p.classList.remove("active"));
  const el = $("#" + (map[name] || "hwPaneLayers"));
  if (el) el.classList.add("active");
}

function hwRenderLayers() {
  const st = S.hw.state;
  const box = $("#hwLayers");
  if (!st) { box.innerHTML = ""; return; }
  const flt = ($("#hwLayerFilter").value || "").trim().toLowerCase();
  const counts = st.layer_counts || {};
  const rows = (st.layers || []).filter((l) =>
    !flt || (l.name || "").toLowerCase().includes(flt) || String(l.id) === flt);
  box.innerHTML = rows.map((l) => {
    const id = String(l.id);
    const on = !S.hw.hiddenLayers.has(id);
    const cnt = counts[id] || 0;
    const shown = cnt > 0 ? cnt : (l.used ? "•" : "0");
    const tip = `${l.kind || ""}${l.used ? " · 已使用" : " · 未使用"}${cnt ? " · 已解析 " + cnt + " 个图元" : ""}`;
    return `<div class="hwlayerrow${S.hw.activeLayer === l.id ? " active" : ""}" data-hw-layer="${l.id}" title="${esc(tip)}">
      <input type="checkbox" data-hw-layercb="${l.id}" ${on ? "checked" : ""}>
      <span class="hwswatch" style="background:${esc(l.color || "#888")}"></span>
      <span class="lname">${esc(l.name || ("Layer " + l.id))}</span>
      <span class="lcount">${shown}</span>
    </div>`;
  }).join("") || `<div class="panehint">${(st.layers || []).length ? "没有匹配的图层" : "该文件没有 PCB 图层"}</div>`;
}

function hwRenderComps() {
  const st = S.hw.state;
  const box = $("#hwComps");
  if (!st) { box.innerHTML = ""; $("#hwCompCount").textContent = ""; return; }
  const flt = ($("#hwCompFilter").value || "").trim().toLowerCase();
  const all = st.components || [];
  const rows = [];
  for (const c of all) {
    const blob = `${c.designator || ""} ${c.pattern || ""} ${c.comment || ""} ${st.kind === "pinout" ? [c.pins[0].detail,c.pins[0].package].join(" ") : ""}`.toLowerCase();
    if (flt && !blob.includes(flt) &&
        !c.pins?.some(p => p.net_name && [p.number, p.name, p.net_name].join(" ").toLowerCase().includes(flt))) continue;
    rows.push(c);
    if (rows.length >= 900) break;
  }
  box.innerHTML = rows.map((c) => {
    const name = c.designator || c.pattern || "?";
    const meta = [...new Set([c.pattern, c.comment, st.kind === "pinout" && c.pins[0].package].filter(Boolean))].join(" · ");
    const pos = (c.x != null) ? `${Number(c.x).toFixed(2)}, ${Number(c.y).toFixed(2)}` : "";
    return `<div class="hwitem${S.hw.activeComp === name ? " active" : ""}" data-hw-comp="${esc(name)}" title="${esc(meta)}">
      <span class="hwname">${esc(name)} <span class="dim">${esc(meta)}</span></span>
      <span class="hwmeta">${esc(pos)}</span>
    </div>`;
  }).join("") || `<div class="panehint">${all.length ? "没有匹配的元件" : "没有元件数据"}</div>`;
  $("#hwCompCount").textContent = `${rows.length} / ${all.length} ${st.kind === "pinout" ? "条引脚记录" : "个元件"}`;
}

function hwRenderNets() {
  const st = S.hw.state;
  const box = $("#hwNets");
  if (!st) { box.innerHTML = ""; $("#hwNetCount").textContent = ""; return; }
  const flt = ($("#hwNetFilter").value || "").trim().toLowerCase();
  const counts = st.net_counts || {};
  const all = (st.nets || []).filter((n) => n && n.name);
  const rows = [];
  for (const n of all) {
    if (flt && !String(n.name).toLowerCase().includes(flt)) continue;
    rows.push(n);
    if (rows.length >= 900) break;
  }
  box.innerHTML = rows.map((n) => {
    const cnt = counts[n.name] || 0;
    return `<div class="hwitem${S.hw.activeNet === n.name ? " active" : ""}" data-hw-net="${esc(n.name)}">
      <span class="hwname">${esc(n.name)}</span>
      <span class="hwcount">${cnt}</span>
    </div>`;
  }).join("") || `<div class="panehint">${all.length ? "没有匹配的网络" : "没有网络数据"}</div>`;
  $("#hwNetCount").textContent = `${rows.length} / ${all.length} 个网络`;
}

async function hwRenderDebug() {
  const box = $("#hwDebug");
  const sum = $("#hwDebugSummary");
  if (!box || !sum) return;
  const state = S.hw.state;
  const seq = ++S.hw.debugSeq;
  if (!state) {
    box.innerHTML = "";
    sum.textContent = "";
    return;
  }
  if (state.kind === "pinout") {
    sum.textContent = "";
    box.textContent = "PDF 引脚表没有电气连接信息，请在引脚页查看和搜索。";
    return;
  }
  box.innerHTML = `<div class="panehint">识别调试接口…</div>`;
  sum.textContent = "";
  try {
    const r = await api("/api/hw/debug");
    if (state !== S.hw.state || seq !== S.hw.debugSeq) return;
    S.hw.debug = r;
    const buses = r.buses || [];
    const mcu = r.mcu || [];
    const flash = r.flash || [];
    const ifaces = r.interfaces || [];
    sum.textContent = `总线 ${buses.length} · MCU ${mcu.length} · Flash ${flash.length} · 接口 ${ifaces.length}`;
    const parts = [];
    if (!buses.length) {
      parts.push(`<div class="panehint">${esc((r.notes || []).join("；") || "未发现调试接口")}</div>`);
    }
    for (const b of buses) {
      const nets = (b.nets || []).map((n) => {
        const pads = (n.pads || []).map((p) =>
          `${esc(p.designator || "?")}.${esc(p.pad || "")}`).join(" ");
        return `<div class="hwnetline">${esc(n.name)}${pads ? ` · ${pads}` : ""}</div>`;
      }).join("");
      parts.push(`<div class="hwitem hwdebugitem">
        <div class="hwname">${esc(b.bus)} / ${esc(b.group)}
          <span class="chip gray">${esc(b.confidence || "")}</span>
          <span class="chip ${b.exposed ? "err" : "gray"}">${b.exposed ? "外露" : "板内"}</span></div>
        <div class="hwmeta">${esc((b.signals || []).join(" / "))} · ${b.pad_total || 0} 焊盘</div>
        ${nets}
      </div>`);
    }
    const compRow = (c, role) => {
      const pr = c.profile || {};
      const bits = [c.comment || "", c.pattern || ""].filter(Boolean);
      if (c.arch) bits.push("架构 " + c.arch);
      if (pr.core) bits.push(pr.core);
      if (pr.proc) bits.push(pr.proc);
      if (pr.base) bits.push("基址 " + pr.base);
      if (pr.debug) bits.push("调试口 " + pr.debug);
      if (c.capacity_label) bits.push("容量 " + c.capacity_label);
      return `<div class="hwitem hwdebugitem" data-hw-comp="${esc(c.designator || "")}">
        <div class="hwname">${esc(c.designator || "?")} <span class="dim small">${esc(role)}</span></div>
        <div class="hwmeta">${esc(bits.join(" · "))}</div>
      </div>`;
    };
    if (mcu.length) {
      parts.push(`<div class="panehint">MCU / SoC 候选</div>` + mcu.map((c) => compRow(c, "MCU")).join(""));
    }
    if (flash.length) {
      parts.push(`<div class="panehint">Flash / 存储候选</div>` + flash.map((c) => compRow(c, "Flash")).join(""));
    }
    if (ifaces.length) {
      parts.push(`<div class="panehint">接口 / 功能器件</div>` + ifaces.slice(0, 24).map((it) =>
        `<div class="hwitem hwdebugitem" data-hw-comp="${esc(it.designator || "")}">
          <div class="hwname">${esc(it.designator || "?")} <span class="dim small">${esc(it.label || it.type || "")}</span></div>
          <div class="hwmeta">${esc(it.model || it.matched || "")}</div>
        </div>`).join(""));
    }
    if ((r.labels || []).length) {
      parts.push(`<div class="panehint">丝印线索</div>` + r.labels.slice(0, 60).map((l) =>
        `<div class="hwnetline">${esc(l.text)} · ${esc(l.layer || "")} @ ${l.x.toFixed(1)}, ${l.y.toFixed(1)}</div>`).join(""));
    }
    box.innerHTML = parts.join("") || `<div class="panehint">没有可显示的接口信息</div>`;
  } catch (e) {
    if (state !== S.hw.state || seq !== S.hw.debugSeq) return;
    S.hw.debug = null;
    box.innerHTML = `<div class="panehint">${esc(e.message)}</div>`;
  }
}

function hwSerialRender(result, seq) {
  const box = $("#hwSerialResult");
  if (!box || seq !== S.hw.serialSeq) return;
  if (!result) {
    box.textContent = "";
    return;
  }
  const fields = result.fields || {};
  const compat = Array.isArray(fields.compatible) ? fields.compatible.join(" · ") : "";
  const corr = result.board_correlation || {};
  const sm = corr.summary || {};
  const lines = [
    `<div><strong>串口只读采集完成</strong> · ${esc(result.port || "")} @ ${esc(result.baud || "")}</div>`,
    `<div class="dim small">${esc(fields.model || "未识别板卡")} · ${esc(fields.arch || "架构未知")}${compat ? ` · ${esc(compat)}` : ""}</div>`,
  ];
  if (corr.available) {
    lines.push(`<div class="dim small">软硬关联：匹配 ${esc(sm.matched || 0)} · 设备树独有 ${esc(sm.dt_only || 0)} · 原理图独有 ${esc(sm.board_only || 0)}</div>`);
  } else if (corr.note) {
    lines.push(`<div class="dim small">${esc(corr.note)}</div>`);
  }
  const commands = result.commands || {};
  const safeOutputs = Object.entries(commands).filter(([name]) => name !== "dmesg").slice(0, 7);
  const details = safeOutputs.map(([name, text]) =>
    `<div><span class="chip gray">${esc(name)}</span> <span class="dim small">${esc(String(text || "").slice(0, 1000))}</span></div>`).join("");
  lines.push(`<details><summary>查看只读摘要（${safeOutputs.length} 项）</summary>${details || `<div class="dim small">没有可显示的命令输出</div>`}</details>`);
  if (commands.dmesg) lines.push(`<details><summary>内核日志（已截断）</summary><pre class="seriallog">${esc(String(commands.dmesg).slice(0, 12000))}</pre></details>`);
  box.innerHTML = lines.join("");
}

async function hwSerialProbe() {
  const btn = $("#btnHwSerialProbe");
  const box = $("#hwSerialResult");
  const portEl = $("#hwSerialPort");
  const baudEl = $("#hwSerialBaud");
  const userEl = $("#hwSerialUser");
  const passEl = $("#hwSerialPass");
  const dmesgEl = $("#hwSerialDmesg");
  if (!btn || !box || !portEl || !baudEl || !userEl || !passEl) return;
  const port = portEl.value.trim();
  if (!port) { toast("请输入串口名称", "error"); portEl.focus(); return; }
  const seq = ++S.hw.serialSeq;
  const original = btn.textContent;
  btn.disabled = true;
  btn.textContent = "采集中…";
  box.textContent = "正在连接串口，仅执行固定只读命令…";
  const password = passEl.value;
  try {
    const result = await api("/api/hw/serial-probe", {
      method: "POST",
      body: {
        port,
        baud: Number(baudEl.value) || 115200,
        username: userEl.value.trim(),
        password,
        include_dmesg: !!dmesgEl?.checked,
        confirm_read_only: true,
      },
    });
    if (seq !== S.hw.serialSeq) return;
    hwSerialRender(result, seq);
    toast("串口只读采集完成", "ok", 2400);
  } catch (e) {
    if (seq !== S.hw.serialSeq) return;
    box.innerHTML = `<span class="err">${esc(e.message || "串口探测失败")}</span>`;
    toast(e.message || "串口探测失败", "error", 5000);
  } finally {
    // Never retain a board password in the DOM after the request completes.
    if (seq === S.hw.serialSeq) {
      passEl.value = "";
      btn.disabled = false;
      btn.textContent = original;
    }
  }
}

const HW_SEV_LABEL = { high: "高危", medium: "中危", low: "低危", info: "提示" };
const HW_CONF_LABEL = { high: "高", medium: "中", low: "低" };

function hwAuditChip(kind, value, label) {
  const attr = kind === "comp" ? "data-audit-comp" : "data-audit-net";
  return `<button class="ghost small hwauditchip" ${attr}="${esc(value)}" title="点击在视图中定位">${esc(label)}</button>`;
}

async function hwRenderAudit() {
  const box = $("#hwAudit");
  const sum = $("#hwAuditSummary");
  if (!box || !sum) return;
  const st = S.hw.state;
  if (!st) { box.innerHTML = ""; sum.textContent = ""; return; }
  if (st.kind !== "sch" && st.kind !== "project" && !st.has_netlist) {
    S.hw.audit = null;
    sum.textContent = "";
    box.innerHTML = `<div class="panehint">审查需要带网表的原理图、KiCad PCB 或工程；当前是${esc(hwKindLabel(st.kind))}。</div>`;
    return;
  }
  box.innerHTML = `<div class="panehint">正在分析原理图网表…</div>`;
  sum.textContent = "审查中…";
  try {
    const r = await api("/api/hw/audit");
    if (S.hw.state !== st) return;
    S.hw.audit = r;
    const sm = r.summary || {};
    const stats = r.stats || {};
    sum.textContent = `高危 ${sm.high || 0} · 中危 ${sm.medium || 0} · 低危 ${sm.low || 0} · 提示 ${sm.info || 0}` +
      ` · 网络 ${stats.nets || 0} / 引脚 ${stats.pins || 0}`;
    const items = r.findings || [];
    if (!items.length) {
      box.innerHTML = `<div class="panehint">未发现规则命中的风险项（共审查 ${stats.nets || 0} 个网络、${stats.components || 0} 个元件）。</div>` +
        (r.notes || []).map((n) => `<div class="hwauditnote">${esc(n)}</div>`).join("");
      return;
    }
    const parts = [];
    const groups = { high: [], medium: [], low: [], info: [] };
    for (const f of items) (groups[f.severity] || groups.info).push(f);
    for (const sev of ["high", "medium", "low", "info"]) {
      const rows = groups[sev] || [];
      if (!rows.length) continue;
      parts.push(`<div class="panehint hwaudithead">${esc(HW_SEV_LABEL[sev] || sev)}（${rows.length}）</div>`);
      for (const f of rows.slice(0, 80)) {
        const ev = f.evidence || {};
        const chips = [];
        for (const c of (ev.components || []).slice(0, 8)) chips.push(hwAuditChip("comp", c, c));
        for (const n of (ev.nets || []).slice(0, 8)) chips.push(hwAuditChip("net", n, n));
        const pinTxt = (ev.pins || []).slice(0, 10).join("、");
        parts.push(`<div class="hwaudititem sev-${esc(sev)}" data-hw-audit="${esc(f.id || "")}">
          <div class="hwauditrow">
            <span class="hwsev ${esc(sev)}">${esc(HW_SEV_LABEL[sev] || sev)}</span>
            <span class="hwaudittitle">${esc(f.title || "")}</span>
            <span class="hwauditconf" title="置信度">${esc(HW_CONF_LABEL[f.confidence] || f.confidence || "?")}</span>
          </div>
          <div class="hwauditcat">${esc(f.id || "")} · ${esc(f.category || "")}${f.rule ? " · " + esc(f.rule) : ""}</div>
          ${f.detail ? `<div class="hwauditdetail">${esc(f.detail)}</div>` : ""}
          ${chips.length ? `<div class="hwauditlinks">${chips.join("")}</div>` : ""}
          ${pinTxt ? `<div class="hwauditpins">${esc(pinTxt)}</div>` : ""}
          ${f.suggestion ? `<div class="hwauditsug">建议：${esc(f.suggestion)}</div>` : ""}
        </div>`);
      }
    }
    if (r.truncated) parts.push(`<div class="panehint">发现项过多，已截断显示；请导出报告查看完整结果。</div>`);
    if ((r.notes || []).length) {
      parts.push(`<details class="hwauditnotes"><summary>审查说明（${(r.notes || []).length}）</summary>` +
        (r.notes || []).map((n) => `<div class="hwauditnote">${esc(n)}</div>`).join("") + `</details>`);
    }
    box.innerHTML = parts.join("");
  } catch (e) {
    S.hw.audit = null;
    sum.textContent = "";
    box.innerHTML = `<div class="panehint">${esc(e.message)}</div>`;
  }
}

async function hwDownloadAudit() {
  if (!S.hw.state) { toast("请先打开硬件文件", "error"); return; }
  try {
    const r = await fetch("/api/hw/audit.md", {
      cache: "no-store",
      headers: API_TOKEN ? { "X-TakeApart-Token": API_TOKEN } : {},
    });
    if (!r.ok) {
      let detail = `HTTP ${r.status}`;
      try { const d = await r.json(); detail = d.detail || detail; } catch (e) { /* ignore */ }
      throw new Error(detail);
    }
    const blob = await r.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = String(S.hw.state.name || "sch").replace(/\.[^.]+$/, "") + "_audit.md";
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
    toast("已导出审查报告", "ok");
  } catch (e) {
    toast(e.message, "error", 6000);
  }
}

async function hwDownloadBom() {
  if (!S.hw.state) {
    toast("请先打开硬件文件", "error");
    return;
  }
  try {
    const r = await fetch("/api/hw/bom.csv", {
      cache: "no-store",
      headers: API_TOKEN ? { "X-TakeApart-Token": API_TOKEN } : {},
    });
    if (!r.ok) {
      let detail = `HTTP ${r.status}`;
      try { const d = await r.json(); detail = d.detail || detail; } catch (e) { /* ignore */ }
      throw new Error(detail);
    }
    const blob = await r.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = String(S.hw.state.name || "bom").replace(/\.[^.]+$/, "") + (S.hw.state.kind === "pinout" ? "_pins.csv" : "_bom.csv");
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
    toast(S.hw.state.kind === "pinout" ? "已导出引脚 CSV" : "已导出 BOM CSV", "ok");
  } catch (e) {
    toast(e.message, "error", 6000);
  }
}

const HW_SRC_LABEL = { joint: "软硬联合", hw: "硬件审查", fw: "固件体检" };

function hwCrossPrefill(forceAll) {
  const hm = $("#hwCrossHwmap");
  const fw = $("#hwCrossFw");
  const root = $("#hwCrossRoot");
  const mdl = $("#hwCrossModel");
  if (hm && (forceAll || !hm.value.trim())) {
    hm.value = (window.taHwmapPath && window.taHwmapPath()) || (S.proj.doc && S.proj.doc.hwmap) || "";
  }
  if (fw && (forceAll || !fw.value.trim())) {
    fw.value = S.fwPath || ($("#fwPath") && $("#fwPath").value.trim()) || (S.meta && S.meta.path) || (S.proj.doc && S.proj.doc.firmware) || "";
  }
  if (root && (forceAll || !root.value.trim())) {
    root.value = S.fwLastDir || (S.proj.doc && (S.proj.doc.rootfs || [])[0]) || "";
  }
  if (mdl && (forceAll || !mdl.value.trim())) {
    mdl.value = (window.mdlState && window.mdlState().path) || ($("#mdlPath") && $("#mdlPath").value.trim()) || (S.proj.doc && (S.proj.doc.models || [])[0]) || "";
  }
}

const EVIDENCE_LAYER_LABEL = {
  hardware: "硬件",
  hwmap: "设备树 / SVD",
  firmware: "固件 / CFG",
  models: "端侧模型",
};

const EVIDENCE_PROVENANCE_LABEL = {
  observed: "已观测",
  provider: "解析器提供",
  inferred: "推断",
  unknown: "未知",
};

const EVIDENCE_VERIFICATION_LABEL = {
  unverified: "待核验",
  analyst_verified: "分析师已核验",
  refuted: "已反驳",
  confirmed_by_runtime: "运行时已确认",
};

function evidenceProvenanceLabel(value) {
  const key = String(value || "").toLowerCase();
  return EVIDENCE_PROVENANCE_LABEL[key] || "";
}

function evidenceVerificationLabel(value) {
  return EVIDENCE_VERIFICATION_LABEL[String(value || "unverified").toLowerCase()] || "待核验";
}

function hwEvidenceNodeLabel(node) {
  const label = String((node && node.label) || node && node.source_name || "证据");
  return label.length > 72 ? label.slice(0, 69) + "…" : label;
}

function hwEvidenceFilterValue(node, key) {
  if (!node || !key) return "";
  if (key === "layer") {
    const layer = String(node.layer || "").toLowerCase();
    return layer === "model" ? "models" : layer;
  }
  if (key === "provenance") return String(node.provenance || "").toLowerCase();
  if (key === "verification") return String(node.verification_status || "unverified").toLowerCase();
  return [node.evidence_id, node.label, node.source_path, node.source_name, node.address,
    node.offset, node.partition, node.designator, node.net, node.node, node.register]
    .filter((value) => value !== undefined && value !== null && value !== "")
    .join(" ").toLowerCase();
}

function hwEvidenceMatches(node, filter) {
  const f = filter || {};
  const query = String(f.query || "").trim().toLowerCase();
  if (query && !hwEvidenceFilterValue(node, "query").includes(query)) return false;
  if (f.layer && hwEvidenceFilterValue(node, "layer") !== String(f.layer).toLowerCase()) return false;
  if (f.provenance && hwEvidenceFilterValue(node, "provenance") !== String(f.provenance).toLowerCase()) return false;
  if (f.verification && hwEvidenceFilterValue(node, "verification") !== String(f.verification).toLowerCase()) return false;
  if (f.minConfidence !== "" && f.minConfidence !== undefined) {
    const threshold = Number(f.minConfidence);
    const confidence = Number(node && node.confidence);
    if (Number.isFinite(threshold) && (!Number.isFinite(confidence) || confidence < threshold)) return false;
  }
  return true;
}

function hwEvidenceGraphHtml(pipe) {
  const graph = pipe && pipe.evidence_graph;
  if (!graph || !Array.isArray(graph.nodes) || !graph.nodes.length) return "";
  // A report received over the local API is still untrusted input.  Keep the
  // first occurrence of each opaque ID so duplicate rows cannot make the DOM
  // or edge hit targets disagree about which node is selected.
  const uniqueNodes = new Map();
  for (const node of graph.nodes) {
    if (!node || !node.evidence_id) continue;
    const key = String(node.evidence_id);
    if (!uniqueNodes.has(key)) uniqueNodes.set(key, node);
  }
  const allNodes = Array.from(uniqueNodes.values());
  if (!allNodes.length) return "";
  const layerOrder = ["hardware", "hwmap", "firmware", "models"];
  const filter = S.hw.evidenceFilter || {};
  const zoom = Math.max(.5, Math.min(2, Number(S.hw.evidenceZoom) || 1));
  const filteredNodes = allNodes.filter((node) => hwEvidenceMatches(node, filter));
  const groups = new Map(layerOrder.map((layer) => [layer, []]));
  const extra = [];
  for (const node of filteredNodes) {
    const rawLayer = String(node.layer || "").toLowerCase();
    const layer = rawLayer === "model" ? "models" : rawLayer;
    if (groups.has(layer)) groups.get(layer).push(node);
    else extra.push(node);
  }
  if (extra.length) groups.get("firmware").push(...extra);
  const maxPerLayer = filter.expanded ? 64 : 16;
  const visible = [];
  for (const layer of layerOrder) visible.push(...groups.get(layer).slice(0, maxPerLayer));
  const byId = new Map(visible.map((node) => [String(node.evidence_id), node]));
  const positions = new Map();
  let rows = 1;
  for (let col = 0; col < layerOrder.length; col++) {
    const items = groups.get(layerOrder[col]).slice(0, maxPerLayer);
    rows = Math.max(rows, items.length);
    items.forEach((node, index) => positions.set(String(node.evidence_id), {
      x: 10 + col * 250,
      y: 12 + index * 55,
    }));
  }
  const height = Math.max(210, rows * 55 + 30);
  const edges = (Array.isArray(graph.edges) ? graph.edges : []).slice(0, 180)
    .filter((edge) => edge && byId.has(String(edge.source)) && byId.has(String(edge.target)));
  const edgeHtml = edges.map((edge) => {
    const a = positions.get(String(edge.source));
    const b = positions.get(String(edge.target));
    const confidence = Number(edge.confidence);
    const opacity = Number.isFinite(confidence) ? Math.max(.2, Math.min(1, confidence)) : .55;
    const provenance = evidenceProvenanceLabel(edge.provenance);
    return `<line class="evidence-edge" x1="${a.x + 220}" y1="${a.y + 24}" x2="${b.x}" y2="${b.y + 24}" opacity="${opacity.toFixed(2)}"><title>${esc(edge.relation || "related")} · 置信度 ${Number.isFinite(confidence) ? confidence.toFixed(2) : "?"}${provenance ? ` · ${esc(provenance)}` : ""}</title></line><line class="evidence-edge-hit" data-evidence-edge-source="${esc(String(edge.source))}" data-evidence-edge-target="${esc(String(edge.target))}" data-evidence-edge-relation="${esc(String(edge.relation || "related"))}" x1="${a.x + 220}" y1="${a.y + 24}" x2="${b.x}" y2="${b.y + 24}" aria-label="查看证据边详情"></line>`;
  }).join("");
  const nodeHtml = visible.map((node) => {
    const pos = positions.get(String(node.evidence_id));
    const confidence = Number(node.confidence);
    const low = Number.isFinite(confidence) && confidence < .5 ? " low" : "";
    const rawLayer = String(node.layer || "firmware").toLowerCase();
    const layer = rawLayer === "model" ? "models" : rawLayer;
    const provenance = evidenceProvenanceLabel(node.provenance);
    const verification = evidenceVerificationLabel(node.verification_status);
    return `<button type="button" class="evidence-node ev-layer-${esc(layer)}${low}" data-evidence-node="${esc(node.evidence_id)}" style="left:${(pos.x / 1000 * 100).toFixed(2)}%;top:${pos.y}px;width:22%;" title="${esc(node.label || node.evidence_id)}">
      <span class="evidence-node-layer">${esc(EVIDENCE_LAYER_LABEL[layer] || layer)}</span>
      <span class="evidence-node-label">${esc(hwEvidenceNodeLabel(node))}</span>
      <span class="evidence-node-id">${esc(node.evidence_id)} · ${Number.isFinite(confidence) ? confidence.toFixed(2) : "?"}${provenance ? ` · ${esc(provenance)}` : ""} · ${esc(verification)}</span>
    </button>`;
  }).join("");
  const hidden = Math.max(0, filteredNodes.length - visible.length);
  const counts = layerOrder.map((layer) => `${EVIDENCE_LAYER_LABEL[layer]} ${groups.get(layer).length}`).join(" · ");
  const selectedLayer = String(filter.layer || "");
  const selectedProvenance = String(filter.provenance || "");
  const selectedVerification = String(filter.verification || "");
  const selectedMinConfidence = String(filter.minConfidence || "");
  const filterHtml = `<div class="evidence-graph-filters" role="group" aria-label="证据图筛选">
    <input class="text" data-evidence-filter="query" value="${esc(filter.query || "")}" placeholder="搜索 evidence_id、标签、路径、地址" aria-label="搜索证据">
    <select data-evidence-filter="layer" aria-label="按层筛选"><option value="">全部层</option>${layerOrder.map((layer) => `<option value="${layer}"${selectedLayer === layer ? " selected" : ""}>${esc(EVIDENCE_LAYER_LABEL[layer])}</option>`).join("")}</select>
    <select data-evidence-filter="provenance" aria-label="按来源筛选"><option value="">全部来源</option>${Object.entries(EVIDENCE_PROVENANCE_LABEL).map(([key, label]) => `<option value="${key}"${selectedProvenance === key ? " selected" : ""}>${esc(label)}</option>`).join("")}</select>
    <select data-evidence-filter="verification" aria-label="按验证状态筛选"><option value="">全部验证状态</option>${Object.entries(EVIDENCE_VERIFICATION_LABEL).map(([key, label]) => `<option value="${key}"${selectedVerification === key ? " selected" : ""}>${esc(label)}</option>`).join("")}</select>
    <select data-evidence-filter="minConfidence" aria-label="最低置信度"><option value="">任意置信度</option><option value="0.5"${selectedMinConfidence === "0.5" ? " selected" : ""}>≥ 0.50</option><option value="0.8"${selectedMinConfidence === "0.8" ? " selected" : ""}>≥ 0.80</option></select>
    <button type="button" class="ghost small" data-evidence-filter-clear>清除筛选</button>
    <span class="dim small" data-evidence-zoom-label>图缩放 ${Math.round(zoom * 100)}%</span>
    <button type="button" class="ghost small" data-evidence-zoom="out" aria-label="缩小证据图">−</button>
    <button type="button" class="ghost small" data-evidence-zoom="reset" aria-label="重置证据图缩放">100%</button>
    <button type="button" class="ghost small" data-evidence-zoom="in" aria-label="放大证据图">＋</button>
  </div>`;
  const expandHtml = hidden ? `<button type="button" class="ghost small" data-evidence-expand>${filter.expanded ? "收起节点" : `展开当前结果（还有 ${hidden} 个）`}</button>` : "";
  const serverCut = graph.truncated ? " · 服务端结果已截断" : "";
  return `<div class="hwcrossblock evidence-graph-block">
    <div class="hwname">证据图 <span class="chip ok">${visible.length} 节点</span> <span class="chip gray">${edges.length} 边</span>${graph.truncated ? '<span class="chip busy">已截断</span>' : ""}</div>
    ${filterHtml}
    <div class="dim small evidence-graph-hint">${esc(counts)} · 当前筛选 ${filteredNodes.length}/${allNodes.length} · 点击节点或边查看证据详情与跨层跳转${serverCut}</div>
    ${expandHtml}
    <div class="evidence-graph-canvas" style="height:${height}px">
      <div class="evidence-graph-stage" style="width:${Math.round(zoom * 100)}%;height:${height}px">
        <svg class="evidence-graph-svg" viewBox="0 0 1000 ${height}" preserveAspectRatio="none" aria-label="四层证据图">${edgeHtml}</svg>
        ${nodeHtml}
      </div>
    </div>
    <div class="evidence-node-detail" data-evidence-detail>选择一个节点查看详情</div>
  </div>`;
}

function hwEvidenceNodeDetail(node) {
  if (!node) return "<span class=\"dim\">选择一个节点查看详情</span>";
  const confidence = Number(node.confidence);
  const displayRawLayer = String(node.layer || "").toLowerCase();
  const displayLayer = displayRawLayer === "model" ? "models" : displayRawLayer;
  const rows = [
    `<b>${esc(EVIDENCE_LAYER_LABEL[displayLayer] || node.layer || "证据")}</b> ${esc(node.label || "")}`,
    `evidence_id <code>${esc(node.evidence_id || "")}</code>`,
    `置信度 <span class="chip ${Number.isFinite(confidence) && confidence >= .8 ? "ok" : confidence < .5 ? "err" : "gray"}">${Number.isFinite(confidence) ? confidence.toFixed(3) : "?"}</span> · ${esc(node.confidence_basis || "")}`,
  ];
  const provenance = evidenceProvenanceLabel(node.provenance);
  if (provenance) rows.push(`证据来源 <span class="chip ${node.provenance === "unknown" ? "err" : node.provenance === "inferred" ? "busy" : "gray"}">${esc(provenance)}</span>`);
  const verification = String(node.verification_status || "unverified").toLowerCase();
  rows.push(`验证状态 <span class="chip ${verification === "confirmed_by_runtime" || verification === "analyst_verified" ? "ok" : verification === "refuted" ? "err" : "busy"}">${esc(evidenceVerificationLabel(verification))}</span>`);
  if (node.confidence_capped) {
    rows.push(`<span class="chip busy">置信度已封顶</span> <span class="dim small">${esc(node.confidence_cap_reason || "加载基址尚未核验，不可视为 confirmed")}</span>`);
  }
  if (node.read_sensitive) {
    rows.push(`<span class="chip err">⚠ 读敏感寄存器 (${esc(node.read_action || "side-effect")})</span>`);
  }
  if (node.source_path) rows.push(`来源 <code>${esc(node.source_path)}</code>`);
  const meta = ["partition", "offset", "size", "designator", "net", "node", "address", "register", "format",
    "validation_status", "source_offset", "source_size", "next_scan_offset", "next_scan_size", "verification_status",
    "access_type", "insn_ea", "svd_defined", "verified_by", "verified_at", "verification_note"]
    .filter((key) => node[key] !== undefined && node[key] !== null && node[key] !== "")
    .map((key) => `${esc(key)}=${esc(String(node[key]))}`);
  if (meta.length) rows.push(`<span class="dim small">${meta.join(" · ")}</span>`);
  const rawLayer = String(node.layer || "").toLowerCase();
  const layer = rawLayer === "model" ? "models" : rawLayer;
  const actions = [];
  const eidEsc = esc(node.evidence_id || "");
  if (eidEsc) {
    actions.push(`<button class="ghost small" data-evidence-verify="${eidEsc}" data-verify-status="analyst_verified">✓ 分析师核验</button>`);
    actions.push(`<button class="ghost small" data-evidence-verify="${eidEsc}" data-verify-status="refuted">✕ 标为反驳</button>`);
    if (verification !== "unverified") {
      actions.push(`<button class="ghost small" data-evidence-verify="${eidEsc}" data-verify-status="unverified">重置待核验</button>`);
    }
  }
  if (layer === "firmware" && node.source_path) {
    const source = esc(node.source_path);
    if (S.meta && S.meta.path === node.source_path && node.address) {
      actions.push(`<button class="ghost small" data-pipe-act="static_goto" data-pipe-val="${esc(String(node.address))}">跳转地址</button>`);
    } else {
      actions.push(`<button class="ghost small" data-pipe-act="static_open" data-pipe-val="${source}">尝试载入静态分析</button>`);
    }
  }
  if (layer === "models" && node.source_path) {
    actions.push(`<button class="ghost small" data-pipe-act="model_open" data-pipe-val="${esc(node.source_path)}">打开模型检视</button>`);
  }
  if (actions.length) rows.push(`<div class="evidence-node-actions">${actions.join(" ")}</div>`);
  return rows.map((row) => `<div>${row}</div>`).join("");
}

function hwEvidenceEdgeDetail(edge) {
  if (!edge) return "<span class=\"dim\">选择一条证据边查看详情</span>";
  const graph = S.hw.pipeline && S.hw.pipeline.evidence_graph;
  const nodes = graph && Array.isArray(graph.nodes) ? graph.nodes : [];
  const source = nodes.find((item) => String(item.evidence_id) === String(edge.source));
  const target = nodes.find((item) => String(item.evidence_id) === String(edge.target));
  const confidence = Number(edge.confidence);
  const provenance = evidenceProvenanceLabel(edge.provenance);
  const nodeSummary = (node, id) => {
    if (!node) return `<code>${esc(id || "?")}</code>`;
    const rawLayer = String(node.layer || "").toLowerCase();
    const layer = rawLayer === "model" ? "models" : rawLayer;
    const path = node.source_path ? ` · <code>${esc(node.source_path)}</code>` : "";
    return `<span class=\"chip gray\">${esc(EVIDENCE_LAYER_LABEL[layer] || node.layer || "证据")}</span> ${esc(hwEvidenceNodeLabel(node))} <code>${esc(node.evidence_id || id || "?")}</code>${path}`;
  };
  const rows = [
    `<b>证据边</b> ${esc(edge.relation || "related")}`,
    `起点 ${nodeSummary(source, edge.source)}`,
    `终点 ${nodeSummary(target, edge.target)}`,
    `置信度 <span class="chip ${Number.isFinite(confidence) && confidence >= .8 ? "ok" : confidence < .5 ? "err" : "gray"}">${Number.isFinite(confidence) ? confidence.toFixed(3) : "?"}</span>${provenance ? ` · 来源 ${esc(provenance)}` : ""}`,
  ];
  if (edge.chain_id) rows.push(`链路 <code>${esc(edge.chain_id)}</code>`);
  return rows.map((row) => `<div>${row}</div>`).join("");
}

function hwEvidenceSelectEdge(edge, hit) {
  if (!edge) return;
  const box = $("#hwCross");
  if (!box) return;
  $$('[data-evidence-edge-source]', box).forEach((el) => el.classList.remove("selected"));
  if (hit) hit.classList.add("selected");
  const detail = $("[data-evidence-detail]", box);
  if (detail) detail.innerHTML = hwEvidenceEdgeDetail(edge);
}

async function hwEvidenceSelect(node) {
  if (!node) return;
  const graph = S.hw.pipeline && S.hw.pipeline.evidence_graph;
  const box = $("#hwCross");
  if (box) {
    $$("[data-evidence-node]", box).forEach((el) => el.classList.toggle("selected", el.dataset.evidenceNode === node.evidence_id));
    const detail = $("[data-evidence-detail]", box);
    if (detail) detail.innerHTML = hwEvidenceNodeDetail(node);
  }
  const rawLayer = String(node.layer || "").toLowerCase();
  const layer = rawLayer === "model" ? "models" : rawLayer;
  if (layer === "hardware") {
    if (node.designator) hwSelectComp(node.designator);
    else if (node.net) hwSelectNet(node.net);
    else if (/^器件\s+/.test(node.label || "")) hwSelectComp(String(node.label).replace(/^器件\s+/, ""));
    else if (/^网络\s+/.test(node.label || "")) hwSelectNet(String(node.label).replace(/^网络\s+/, ""));
    return;
  }
  if (layer === "hwmap" && window.taOpenMmioFiltered) {
    await window.taOpenMmioFiltered(node.peripheral || node.node || node.label || "", "periphs");
    return;
  }
  if (layer === "models" && node.source_path && window.taOpenModelFloat) {
    window.taOpenModelFloat(node.source_path);
    return;
  }
  if (layer === "firmware" && node.address) {
    const address = Number(String(node.address).replace(/^0x/i, "0x"));
    if (Number.isFinite(address) && S.meta && (!node.source_path || S.meta.path === node.source_path)) {
      setWorkspace("static");
      await gotoAddress(address);
    }
  }
  // Keep the graph reference explicit for future detail actions without
  // putting a large report into DOM attributes.
  void graph;
}

function hwRenderPipelineSection(pipe) {
  if (!pipe || !pipe.stages) return "";
  const st = pipe.stages || {};
  const sm = pipe.summary || {};
  const sHw = st.hardware || {};
  const sDt = st.hwmap || {};
  const sFw = st.firmware || {};
  const sMd = st.models || {};
  const stageCards = [
    {
      on: !!sHw.present,
      title: "1 · 物理硬件",
      chip: sHw.present ? (sHw.soc || "已加载") : "未加载",
      sub: sHw.present ? `${sHw.name} · ${sHw.components || 0} 器件 / ${sHw.nets || 0} 网络` : "打开 Altium / KiCad / PDF",
    },
    {
      on: !!sDt.present,
      title: "2 · 设备树 / BSP",
      chip: sDt.present ? (sDt.kind || "DTB").toUpperCase() : "待提取",
      sub: sDt.present
        ? `${sDt.title || "DTB"} · 外设 ${sDt.peripherals_enabled || 0}${(sDt.npu_nodes || []).length ? " · NPU " + sDt.npu_nodes.join(",") : ""}`
        : "填入 .dtb/.dts/.svd 或自动从固件提取",
    },
    {
      on: !!sFw.present,
      title: "3 · 固件 / 二进制",
      chip: sFw.present ? (sFw.mmio_xrefs ? `MMIO ${sFw.mmio_xrefs}` : "已关联") : "未关联",
      sub: sFw.present
        ? (sFw.rootfs_path ? `rootfs · 交互进程 ${sFw.binaries_linked || 0} / ELF ${sFw.elf_total || 0}` : basename(sFw.static_path || sFw.firmware_path || "固件"))
        : "填入固件镜像或解包 rootfs 目录",
    },
    {
      on: !!sMd.present,
      title: "4 · 端侧 AI 模型",
      chip: sMd.present ? `${sMd.count || 0} 个模型` : "未发现",
      sub: sMd.present
        ? (sMd.high_risk ? `检出高危载荷 ${sMd.high_risk} 个` : (sMd.items || []).map((m) => m.name).slice(0, 2).join(", "))
        : "填入 .rknn/.onnx/.pt 或从 rootfs 自动发现",
    },
  ];
  const barHtml = `<div class="hwcrossblock">
    <div class="hwname">四层全链路因果管道
      <span class="chip ${sm.stages_active >= 4 ? "ok" : "busy"}">已贯通 ${sm.stages_active || 0}/4 层</span>
      ${sm.soc ? `<span class="chip gray">${esc(sm.soc)}</span>` : ""}
      ${sm.cross_layer_findings ? `<span class="chip err">跨层复合风险 ${sm.cross_layer_findings}</span>` : ""}
    </div>
    <div class="pipe-stages">${stageCards.map((c) => `
      <div class="pipe-stage${c.on ? " on" : ""}" title="${esc(c.sub)}">
        <div class="ps-hd"><span>${esc(c.title)}</span><span class="chip ${c.on ? "ok" : "gray"}">${esc(c.chip)}</span></div>
        <div class="ps-sub">${esc(c.sub)}</div>
      </div>`).join("")}
    </div>
  </div>`;

  const chains = pipe.chains || [];
  const chainHtml = chains.map((ch) => {
    const sev = ch.severity || "info";
    const hopsHtml = (ch.hops || []).map((h) => {
      const act = h.action || {};
      let actBtn = "";
      if (act.type === "hw_comp" && act.comp) {
        actBtn = `<button class="ghost small" data-pipe-act="hw_comp" data-pipe-val="${esc(act.comp)}">定位器件</button>`;
      } else if (act.type === "hw_net" && act.net) {
        actBtn = `<button class="ghost small" data-pipe-act="hw_net" data-pipe-val="${esc(act.net)}">高亮网络</button>`;
      } else if (act.type === "hwmap") {
        actBtn = `<button class="ghost small" data-pipe-act="hwmap" data-pipe-val="${esc(act.filter || "")}">查设备树</button>`;
      } else if (act.type === "static_open" && act.path) {
        actBtn = `<button class="ghost small" data-pipe-act="static_open" data-pipe-val="${esc(act.path)}">Ghidra 载入</button>`;
      } else if (act.type === "static_goto" && act.ea != null) {
        actBtn = `<button class="ghost small" data-pipe-act="static_goto" data-pipe-val="${esc(String(act.ea))}">跳转函数</button>`;
      } else if (act.type === "model_open" && act.path) {
        actBtn = `<button class="ghost small" data-pipe-act="model_open" data-pipe-val="${esc(act.path)}">↗ 检视模型</button>`;
      }
      return `<div class="pipe-hop">
        <span class="ph-badge">${esc(h.badge || h.layer || "")}</span>
        <div class="ph-body">
          <div class="ph-lbl">${esc(h.label || "")}</div>
          ${h.detail ? `<div class="ph-det">${esc(h.detail)}</div>` : ""}
        </div>
        ${actBtn}
      </div>`;
    }).join("");
    return `<div class="pipe-chain sev-${esc(sev)}">
      <div class="hwauditrow">
        <span class="hwsev ${esc(sev)}">${esc(HW_SEV_LABEL[sev] || sev)}</span>
        <span class="hwaudittitle">${esc(ch.title || "")}</span>
        <span class="chip gray">跨 ${ch.layers_spanned || 1} 层</span>
      </div>
      <div class="pipe-hops">${hopsHtml}</div>
      ${ch.remediation ? `<div class="hwauditsug" style="margin-top:5px">建议：${esc(ch.remediation)}</div>` : ""}
    </div>`;
  }).join("");

  const crossFindings = (pipe.findings || []).filter((f) => f.cross_layer);
  const cfHtml = crossFindings.length
    ? `<div class="panehint hwaudithead">跨层复合安全发现（${crossFindings.length} · 可导出 SARIF）</div>` +
      crossFindings.map((f) => {
        const sev = f.severity || "info";
        const locStr = (f.locations || []).map((l) => `[${l.layer}] ${l.label}`).join(" → ");
        return `<div class="hwaudititem sev-${esc(sev)}">
          <div class="hwauditrow">
            <span class="hwsev ${esc(sev)}">${esc(HW_SEV_LABEL[sev] || sev)}</span>
            <span class="hwaudittitle">${esc(f.title || "")}</span>
            <span class="chip gray mono">${esc(f.rule_id || "")}</span>
          </div>
          <div class="hwauditdetail">${esc(f.detail || "")}</div>
          ${locStr ? `<div class="dim small" style="margin-top:3px">证据链：${esc(locStr)}</div>` : ""}
          ${f.remediation ? `<div class="hwauditsug">建议：${esc(f.remediation)}</div>` : ""}
        </div>`;
      }).join("")
    : "";

  const aspace = sFw.address_space || null;
  const pidx = sFw.peripheral_index || null;
  const asPolicy = (pipe.evidence_graph && pipe.evidence_graph.address_space_policy) || {};
  const asStatus = String((aspace && aspace.verification_status) || asPolicy.status || "unspecified").toLowerCase();
  const asChipCls = (asStatus === "analyst_verified" || asStatus === "confirmed_by_runtime") ? "ok" : (asStatus === "refuted" ? "err" : "busy");
  const addressSpaceHtml = (aspace || (pidx && pidx.accesses && pidx.accesses.length)) ? `<div class="hwcrossblock" data-address-space-bar>
    <div class="hwname">地址空间假设与证据图资产
      <span class="chip ${asChipCls}">${esc(evidenceVerificationLabel(asStatus))}</span>
      ${aspace && aspace.load_base ? `<span class="chip gray mono">load_base=${esc(aspace.load_base)}</span>` : '<span class="chip busy">未指定基址</span>'}
      ${aspace && aspace.runtime_base ? `<span class="chip gray mono">runtime=${esc(aspace.runtime_base)}</span>` : ""}
      ${asPolicy.confidence_cap && asPolicy.confidence_cap < 0.95 ? `<span class="chip busy">Join 置信度封顶 ≤ ${Number(asPolicy.confidence_cap).toFixed(2)}</span>` : ""}
    </div>
    ${asPolicy.confidence_cap_reason ? `<div class="dim small">${esc(asPolicy.confidence_cap_reason)}</div>` : ""}
    <div class="evidence-node-actions" style="margin-top:6px;display:flex;gap:6px;flex-wrap:wrap">
      <button type="button" class="ghost small" data-as-verify="analyst_verified">✓ 确认当前加载基址</button>
      <button type="button" class="ghost small" data-as-verify="refuted">✕ 反驳基址假设</button>
      <button type="button" class="ghost small" data-evidence-export="json">导出证据图 JSON (v1.1)</button>
      <button type="button" class="ghost small" data-evidence-export="sqlite">导出 SQLite 证据库</button>
    </div>
  </div>` : `<div class="hwcrossblock"><div class="evidence-node-actions" style="display:flex;gap:6px;flex-wrap:wrap">
    <button type="button" class="ghost small" data-evidence-export="json">导出证据图 JSON (v1.1)</button>
    <button type="button" class="ghost small" data-evidence-export="sqlite">导出 SQLite 证据库</button>
  </div></div>`;

  const pMode = S.hw.mmioIndexView || "peripheral";
  const byPeriph = (pidx && Array.isArray(pidx.by_peripheral)) ? pidx.by_peripheral : [];
  const byFunc = (pidx && Array.isArray(pidx.by_function)) ? pidx.by_function : [];
  let mmioIndexHtml = "";
  if (byPeriph.length || byFunc.length) {
    const pSum = (pidx && pidx.summary) || {};
    const bodyHtml = pMode === "function"
      ? byFunc.slice(0, 24).map((fn) => `<div class="pipe-hop">
          <span class="ph-badge mono">${esc(fn.function_ea_hex || "?")}</span>
          <div class="ph-body">
            <div class="ph-lbl">${esc(fn.function_name)} <span class="chip gray">${fn.access_count} 次访问</span>${fn.read_sensitive_count ? ` <span class="chip err">⚠ ${fn.read_sensitive_count} 读敏感</span>` : ""}</div>
            <div class="ph-det">${(fn.accesses || []).slice(0, 6).map((a) => `<code>${esc(a.register)}</code> [${esc(a.access_type)}, conf=${Number(a.confidence).toFixed(2)}${a.gpio_bits && a.gpio_bits.length ? `, bit=${a.gpio_bits.join(",")}` : ""}]`).join(" · ")}</div>
          </div>
          ${fn.function_ea != null ? `<button class="ghost small" data-pipe-act="static_goto" data-pipe-val="${esc(String(fn.function_ea))}">跳转</button>` : ""}
        </div>`).join("")
      : byPeriph.slice(0, 24).map((p) => `<div class="pipe-hop">
          <span class="ph-badge">${esc(p.peripheral)}</span>
          <div class="ph-body">
            <div class="ph-lbl">${esc(p.peripheral)} <span class="mono dim">${esc(p.base_hex || "")}</span> · <span class="chip gray">${p.function_count} 函数</span>${p.read_sensitive_count ? ` <span class="chip err">⚠ 读敏感</span>` : ""}${p.board_nets && p.board_nets.length ? ` · 板图 ${esc(p.board_nets.slice(0, 2).join(", "))}` : ""}</div>
            <div class="ph-det">${(p.registers || []).slice(0, 6).map((r) => `<code>${esc(r.register)}</code> (${esc(r.mmio_hex)}${r.read_sensitive ? " ⚠" : ""}) ← ${(r.functions || []).slice(0, 3).map((f) => `${esc(f.function_name)}[${esc(f.access_type)}]`).join(", ")}`).join(" ; ")}</div>
          </div>
        </div>`).join("");
    mmioIndexHtml = `<div class="hwcrossblock" data-mmio-index-panel>
      <div class="hwname">外设访问指纹双向索引
        <span class="chip ok">${pSum.peripherals_total || byPeriph.length} 外设</span>
        <span class="chip gray">${pSum.functions_total || byFunc.length} 函数</span>
        <span class="chip gray">${pSum.accesses_total || 0} 访问</span>
        <button type="button" class="ghost small${pMode === "peripheral" ? " on" : ""}" data-mmio-view="peripheral">按外设 → 函数</button>
        <button type="button" class="ghost small${pMode === "function" ? " on" : ""}" data-mmio-view="function">按函数 → 外设</button>
      </div>
      <div class="pipe-hops">${bodyHtml}</div>
    </div>`;
  }

  const graphHtml = hwEvidenceGraphHtml(pipe);
  return barHtml + addressSpaceHtml + mmioIndexHtml + graphHtml +
    (chains.length ? `<div class="panehint hwaudithead">跨层因果链路（${chains.length}）</div>` + chainHtml : "") +
    cfHtml;
}

function hwRenderCross() {
  const box = $("#hwCross");
  const sum = $("#hwCrossSummary");
  if (!box || !sum) return;
  hwCrossPrefill(false);
  const pipe = S.hw.pipeline;
  const r = (S.hw.state && S.hw.cross && S.hw.cross.path === S.hw.state.path) ? S.hw.cross : null;
  if (!pipe && !r) {
    sum.textContent = "";
    box.innerHTML = `<div class="panehint">真正打通「<b>物理硬件 → 设备树/BSP → 固件/二进制 → 端侧模型</b>」四层全链路：可单独或任意组合加载板图（Altium / KiCad / PDF）、设备树（.dtb/.dts/.svd 或自动从固件提取）、固件与 rootfs 解包目录、端侧模型（.rknn/.onnx/.pt/.pkl/.gguf），一键追踪从外露排针/总线芯片到设备树节点、开机自启守护进程/Ghidra 反编译 MMIO 函数直至 NPU 端侧模型的完整因果链，并支持导出 OASIS SARIF v2.1.0 标准审计报告。</div>`;
    return;
  }
  if (pipe && pipe.summary) {
    const ps = pipe.summary;
    sum.textContent = `${ps.stages_active || 0}/4 层 · 链路 ${ps.chains_total || 0} · 高危 ${ps.high || 0} / 中危 ${ps.medium || 0}`;
  } else if (r) {
    const sm = r.summary || {};
    sum.textContent = `高危 ${sm.high || 0} · 中危 ${sm.medium || 0} · 低危 ${sm.low || 0} · 提示 ${sm.info || 0}`;
  }
  const parts = [];
  if (pipe) {
    parts.push(hwRenderPipelineSection(pipe));
  }
  if (!r) {
    box.innerHTML = parts.join("") || `<div class="panehint">未发现跨层链路；请至少打开或填入两层资产路径后重新分析</div>`;
    return;
  }
  const sug = r.suggested || {};
  const fwInfo = r.firmware || null;
  const fwPath = (fwInfo && fwInfo.path) || sug.firmware || "";
  if (sug.proc || sug.base || sug.model || sug.firmware || sug.note) {
    const kv = [];
    if (sug.designator || sug.model) kv.push(`<div><span class="k">MCU</span> <span class="v">${esc(sug.designator || "")} ${esc(sug.model || "")}</span></div>`);
    if (sug.core) kv.push(`<div><span class="k">内核</span> <span class="v">${esc(sug.core)}</span></div>`);
    if (sug.proc) kv.push(`<div><span class="k">Ghidra</span> <span class="v">${esc(sug.proc)}</span></div>`);
    if (sug.base) kv.push(`<div><span class="k">基址</span> <span class="v">${esc(sug.base)}</span></div>`);
    if (sug.debug) kv.push(`<div><span class="k">调试口</span> <span class="v">${esc(sug.debug)}</span></div>`);
    if (sug.qemu) kv.push(`<div><span class="k">qemu</span> <span class="v">qemu-${esc(sug.qemu)}</span></div>`);
    if (sug.note) kv.push(`<div class="dim">${esc(sug.note)}</div>`);
    const loadPath = sug.firmware || fwPath;
    const btn = (sug.loadable && loadPath)
      ? `<div class="row" style="margin-top:6px"><button class="ghost small" data-cross-load="${esc(loadPath)}" data-cross-proc="${esc(sug.proc || "")}" data-cross-base="${esc(sug.base || "")}" data-cross-entry="${esc(sug.entry || "")}">按此参数载入固件到静态分析</button></div>`
      : "";
    parts.push(`<div class="hwcrossblock"><div class="hwname">建议载入参数</div>${kv.join("")}${btn}</div>`);
  }
  const mmio = r.mmio || {};
  if ((mmio.hits || []).length) {
    const mrows = (mmio.hits || []).slice(0, 12).map((h) =>
      `<div class="hwnetline"><code>0x${Number(h.ea || 0).toString(16)}</code> → <b>${esc(h.register)}</b> <span class="dim">(0x${Number(h.mmio || 0).toString(16)} · ${esc(h.peripheral)})</span> ${esc(h.desc || "")}</div>`).join("");
    parts.push(`<div class="hwcrossblock"><div class="hwname">裸机 MMIO 外设寄存器定位 <span class="chip ok">${esc(mmio.family || "MCU")}</span></div>${mrows}</div>`);
  }
  const dtbPairs = r.dtb_board_pairs || [];
  if (dtbPairs.length) {
    const drows = dtbPairs.map((dp) =>
      `<div class="hwnetline"><b>${esc(dp.kind)}</b>：板图 <code>${esc(dp.board)}</code> ↔ DTB <code>${esc(dp.dtb)}</code></div>`).join("");
    parts.push(`<div class="hwcrossblock"><div class="hwname">设备树 (DTB) ↔ 板图器件精确对应</div>${drows}</div>`);
  }
  const elfTargets = r.elf_targets || [];
  if (elfTargets.length) {
    const erows = elfTargets.slice(0, 10).map((et) =>
      `<div class="hwnetline" style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;margin-top:3px">
        <b>${esc(et.rel)}</b> <span class="dim">(${esc(et.arch || "?")} · ${esc(et.size_label || "")})</span>
        ${et.started_by_init ? '<span class="chip ok">启动链自启</span>' : ""}
        <span class="dim">${esc((et.roles || []).join(" / "))}</span>
        <button class="ghost small" data-cross-load="${esc(et.path)}" data-cross-proc="" data-cross-base="">载入静态分析</button>
      </div>`).join("");
    parts.push(`<div class="hwcrossblock"><div class="hwname">根文件系统关键硬件交互 ELF（${elfTargets.length}）</div>${erows}</div>`);
  }
  const aiModels = r.ai_models || [];
  if (aiModels.length) {
    const arows = aiModels.map((am) =>
      `<div class="hwnetline" style="display:flex;align-items:center;gap:6px;margin-top:3px">
        <b>${esc(am.rel)}</b> <span class="chip gray">${esc((am.format || "").toUpperCase())}</span> <span class="dim">${esc(am.size_label || "")}</span>
        <button class="ghost small" data-open-model-win="${esc(am.path)}">↗ 在模型小窗检视</button>
      </div>`).join("");
    parts.push(`<div class="hwcrossblock"><div class="hwname">固件内置端侧 AI 模型（${aiModels.length}）</div>${arows}</div>`);
  }
  const mcu = ((r.board || {}).mcu || []);
  const flash = ((r.board || {}).flash || []);
  for (const c of mcu) {
    const pr = c.profile || {};
    const bits = [c.comment || "", pr.core || "", pr.proc || "", pr.base ? "基址 " + pr.base : "", pr.debug || ""].filter(Boolean);
    parts.push(`<div class="hwcrossblock" data-hw-comp="${esc(c.designator || "")}">
      <div class="hwname">${esc(c.designator || "?")} <span class="dim small">MCU</span></div>
      <div class="v">${esc(bits.join(" · "))}</div>
      ${pr.note ? `<div class="dim small">${esc(pr.note)}</div>` : ""}
    </div>`);
  }
  for (const c of flash) {
    const bits = [c.comment || "", c.capacity_label ? "容量 " + c.capacity_label : "", c.flash_vendor || ""].filter(Boolean);
    parts.push(`<div class="hwcrossblock" data-hw-comp="${esc(c.designator || "")}">
      <div class="hwname">${esc(c.designator || "?")} <span class="dim small">Flash</span></div>
      <div class="v">${esc(bits.join(" · "))}</div>
    </div>`);
  }
  const surface = r.surface || {};
  const sflags = surface.flags || {};
  const surfaceBits = [];
  const dbgItems = surface.debug || [];
  if (dbgItems.length) {
    const rows = dbgItems.slice(0, 12).map((b) => {
      const state = b.exposed
        ? `外露 ${((b.exposed_designators || []).join("、") || "连接器/测试点")}`
        : "板内";
      const nets = (b.nets || []).slice(0, 5).join("、");
      return `<div class="hwnetline"><b>${esc(b.bus || "?")} ${esc(b.group || "")}</b>
        <span class="chip ${b.exposed ? "err" : "gray"}">${esc(state)}</span>
        ${nets ? `· ${esc(nets)}` : ""}</div>`;
    }).join("");
    surfaceBits.push(`<div class="hwcrossblock"><div class="hwname">调试 / 外设总线</div>${rows}</div>`);
  }
  const bootItems = surface.boot || [];
  if (bootItems.length) {
    surfaceBits.push(`<div class="hwcrossblock"><div class="hwname">启动配置引脚</div><div class="v">${esc(bootItems.map((b) => `${b.net || "?"}${b.exposed ? "（外露）" : ""}`).join(" · "))}</div></div>`);
  }
  const storageItems = surface.storage || [];
  if (storageItems.length) {
    const rows = storageItems.slice(0, 8).map((s) => `<div class="hwnetline"><b>${esc(s.designator || "?")}</b> ${esc(s.model || "")}${s.capacity_label ? ` · ${esc(s.capacity_label)}` : ""}${s.exposed ? ' <span class="chip err">总线外露</span>' : ""}</div>`).join("");
    surfaceBits.push(`<div class="hwcrossblock"><div class="hwname">存储</div>${rows}</div>`);
  }
  const ifaceItems = surface.interfaces || [];
  if (ifaceItems.length) {
    const rows = ifaceItems.slice(0, 16).map((it) => `<div class="hwnetline"><b>${esc(it.designator || "?")}</b> ${esc(it.label || it.type || "")} · ${esc(it.model || "")}</div>`).join("");
    surfaceBits.push(`<div class="hwcrossblock"><div class="hwname">接口 / 功能器件</div>${rows}</div>`);
  }
  const flagMap = [["has_ethernet", "以太网"], ["has_wifi", "Wi-Fi/蓝牙"], ["has_cellular", "蜂窝"],
    ["has_usb", "USB"], ["has_can", "CAN"], ["has_rs485", "RS-485/232"],
    ["has_secure_element", "安全芯片"], ["has_eeprom", "EEPROM"], ["has_watchdog", "看门狗"],
    ["has_rfid", "NFC/RFID"], ["has_gnss", "GNSS"], ["has_sensor", "传感器"],
    ["has_actuator", "执行器"], ["has_pmic", "PMIC"], ["has_keypad", "键盘"],
    ["has_backup", "备份域"], ["has_otp", "OTP/熔丝"]];
  const onFlags = flagMap.filter(([k]) => sflags[k]).map(([, v]) => v);
  if (onFlags.length || surface.connectors || surface.testpoints) {
    surfaceBits.push(`<div class="hwcrossblock"><div class="hwname">物理能力</div><div class="v">${esc(onFlags.join(" · ") || "—")} · 连接器 ${surface.connectors || 0} · 测试点 ${surface.testpoints || 0}</div></div>`);
  }
  if (surfaceBits.length) parts.push(`<div class="panehint hwaudithead">硬件攻击面</div>` + surfaceBits.join(""));
  if (fwInfo) {
    const magic = fwInfo.magic || {};
    const head = [`${fwInfo.name || ""} · ${fwInfo.size_label || ""}`, "头部 " + (magic.type || "未知")];
    if ((fwInfo.markers || []).length) head.push("标记 " + fwInfo.markers.join(" / "));
    const rows = [];
    for (const m of (r.matches || [])) {
      rows.push(`<div class="hwcrossblock" data-hw-comp="${esc(m.designator || "")}">
        <div class="hwname">${esc(m.kind === "mcu" ? "MCU" : "Flash")} · ${esc(m.designator || "")} ${esc(m.model || "")}
          <span class="chip gray">${esc(m.strength === "exact" ? "精确" : "家族")}</span>
          <span class="dim small">@ ${esc(m.offset_hex || "")} · ${esc(m.encoding || "")}</span></div>
        <div class="ctx">${esc(m.context || "")}</div>
      </div>`);
    }
    for (const h of (r.hints || [])) {
      const label = h.capacity_label ? `Flash 线索（${h.capacity_label}）` : "芯片线索";
      const sub = [h.core || h.arch || "", h.proc || "", h.base ? "基址 " + h.base : ""].filter(Boolean).join(" · ");
      rows.push(`<div class="hwcrossblock">
        <div class="hwname">${esc(label)} · ${esc(h.model || "")}${sub ? ` <span class="dim small">${esc(sub)}</span>` : ""}
          <span class="dim small">@ ${esc(h.offset_hex || "")}</span></div>
        <div class="ctx">${esc(h.context || "")}</div>
      </div>`);
    }
    if (!rows.length) rows.push(`<div class="panehint">固件扫描窗口内没有发现与板上器件相关的型号字符串</div>`);
    parts.push(`<div class="hwcrossblock"><div class="hwname">固件线索</div><div class="v">${esc(head.join(" · "))}</div></div>` + rows.join(""));
  }
  const ev = r.evidence || {};
  const evBits = [];
  const arch = ev.arch || {};
  if ((arch.board || []).length || arch.firmware || arch.rootfs) {
    const btxt = (arch.board || []).map((b) => `${b.designator || ""} ${b.label || ""}`).join("、");
    const mtxt = arch.match === true ? "一致" : arch.match === false ? "不一致" : "无法判断";
    evBits.push(`<div class="hwcrossblock"><div class="hwname">架构一致性 <span class="chip ${arch.match === false ? "err" : arch.match ? "ok" : "gray"}">${mtxt}</span></div><div class="v">板上 ${esc(btxt || "?")} · 固件 ${esc(arch.firmware || "未识别")} · ELF ${esc(arch.rootfs || "未识别")}</div></div>`);
  }
  const evLabels = [["console", "串口控制台"], ["bootargs", "启动参数"], ["compatible", "设备树 compatible"],
    ["model", "设备树 model"], ["services", "服务/组件线索"], ["weak", "弱配置线索"],
    ["protection", "保护/校验线索"], ["update", "升级/写入线索"], ["init_shell", "免密/自动登录"],
    ["watchdog", "看门狗线索"], ["auth", "认证/锁定线索"], ["tamper", "防拆/擦除线索"],
    ["time", "时间/RTC 线索"], ["eeprom", "EEPROM 线索"], ["boot", "启动/下载线索"],
    ["fieldbus", "工业总线线索"], ["rfid", "NFC/RFID 线索"], ["cellular", "蜂窝/AT 线索"],
    ["gnss", "GNSS 线索"], ["sensor", "传感器线索"], ["actuator", "执行器线索"],
    ["pmic", "电源/PMIC 线索"], ["backup", "备份域线索"], ["keypad", "键盘/按键线索"]];
  for (const [k, label] of evLabels) {
    const items = ev[k] || [];
    if (!items.length) continue;
    const vals = items.slice(0, 8).map((x) => `${esc(x.value || "")}${x.source ? ` <span class="dim">(${esc(x.source)})</span>` : ""}`).join("、");
    evBits.push(`<div class="hwcrossblock"><div class="hwname">${esc(label)}</div><div class="v">${vals}</div></div>`);
  }
  if (evBits.length) parts.push(`<div class="panehint hwaudithead">固件证据</div>` + evBits.join(""));
  const threats = r.threats || {};
  const wd = threats.watchdog || {};
  const hyps = threats.hypotheses || [];
  if (wd.present || wd.fw_present || hyps.length) {
    const threatBits = [];
    if (wd.present || wd.fw_present) {
      const stateLabel = wd.state_label || ({ "hw+fw": "硬件 + 固件", "hw-only": "仅硬件", "fw-only": "仅固件" }[wd.state] || wd.state || "?");
      const chipCls = wd.state === "hw+fw" ? "err" : "busy";
      threatBits.push(`<div class="hwcrossblock">
        <div class="hwname">看门狗 <span class="chip ${chipCls}">${esc(stateLabel)}</span>
          <span class="chip gray">置信度 ${esc(wd.confidence || "?")}</span></div>
        <div class="v"><b>硬件</b>：${esc(wd.hardware_summary || "—")}</div>
        <div class="v"><b>固件</b>：${esc(wd.firmware_summary || "—")}</div>
        ${wd.wdi_pin ? `<div class="v"><b>WDI</b>：${esc(wd.wdi_pin.label || "")}</div>` : ""}
        ${wd.reset_link ? `<div class="v"><b>复位关联</b>：WDO/复位网络与 MCU 复位相连</div>` : ""}
        ${(wd.exposed_nets || []).length ? `<div class="v"><b>外露网络</b>：${esc((wd.exposed_nets || []).join("、"))}</div>` : ""}
        ${(wd.timeout_hints || []).length ? `<div class="v"><b>超时/心跳</b>：${esc((wd.timeout_hints || []).join("、"))}</div>` : ""}
        <div class="dim small">${esc(wd.conclusion || "")}</div>
      </div>`);
    }
    if (hyps.length) {
      threatBits.push(`<div class="panehint hwaudithead">硬件威胁假设（${hyps.length}）</div>`);
      for (const h of hyps.slice(0, 24)) {
        const sev = h.severity || "info";
        const tech = (h.techniques || []).map((t) => `<span class="chip gray">${esc(t)}</span>`).join(" ");
        const steps = (h.steps || []).map((s, i) => `<div class="dim small">${i + 1}. ${esc(s)}</div>`).join("");
        threatBits.push(`<div class="hwaudititem sev-${esc(sev)}">
          <div class="hwauditrow">
            <span class="hwsev ${esc(sev)}">${esc(HW_SEV_LABEL[sev] || sev)}</span>
            <span class="hwaudittitle">${esc(h.title || "")}</span>
            ${h.pairing ? `<span class="chip ${h.pairing === "both" ? "ok" : "gray"}">${esc({ both: "硬件+固件", hardware: "仅硬件", firmware: "仅固件", none: "无证据" }[h.pairing] || h.pairing)}</span>` : ""}
            <span class="hwauditconf">${esc(h.confidence || "")}</span>
          </div>
          ${tech ? `<div class="hwauditlinks">${tech}</div>` : ""}
          <div class="hwauditdetail"><b>硬件</b>：${esc(h.hardware || "")}<br><b>软件</b>：${esc(h.software || "")}</div>
          ${h.prereq ? `<div class="hwauditdetail"><b>前提</b>：${esc(h.prereq)}</div>` : ""}
          ${steps ? `<div class="hwauditdetail"><b>步骤</b>${steps}</div>` : ""}
          ${h.impact ? `<div class="hwauditsug">影响：${esc(h.impact)}</div>` : ""}
        </div>`);
      }
    }
    parts.push(`<div class="panehint hwaudithead">硬件威胁假设（含看门狗）</div>` + threatBits.join(""));
  }
  const mapping = r.mapping || [];
  if (mapping.length) {
    parts.push(`<div class="panehint hwaudithead">软硬对应（${mapping.length}）</div>`);
    for (const row of mapping.slice(0, 24)) {
      const sev = row.severity || "info";
      parts.push(`<div class="hwaudititem sev-${esc(sev)}">
        <div class="hwauditrow">
          <span class="hwsev ${esc(sev)}">${esc(HW_SEV_LABEL[sev] || sev)}</span>
          <span class="hwaudittitle">${esc(row.conclusion || row.rule || "")}</span>
        </div>
        <div class="hwauditdetail"><b>硬件</b>：${esc(row.hardware || "")}<br><b>固件</b>：${esc(row.firmware || "")}</div>
      </div>`);
    }
  }
  const fit = r.fit;
  if (fit) {
    const pct = Math.round((fit.ratio || 0) * 1000) / 10;
    parts.push(`<div class="hwcrossblock">
      <div class="hwname">Flash 容量拟合 <span class="chip ${fit.fits ? "ok" : "err"}">${fit.fits ? "可放入" : "超出容量"}</span></div>
      <div class="v">固件 ${esc(fit.firmware_label || "")} / ${esc(fit.designator || "")} ${esc(fit.model || "")} 容量 ${esc(fit.capacity_label || "")}（占比 ${pct}%）</div>
      <div class="dim small">${fit.fits ? "剩余 " + esc(fit.spare_label || "") : "超出 " + esc(fit.spare_label || "")}</div>
    </div>`);
  }
  const risks = r.risks || [];
  if (risks.length) {
    parts.push(`<div class="panehint hwaudithead">联合风险（${risks.length}）</div>`);
    for (const f of risks.slice(0, 60)) {
      const ev = f.evidence || {};
      const chips = [];
      for (const c of (ev.components || []).slice(0, 8)) chips.push(hwAuditChip("comp", c, c));
      for (const n of (ev.nets || []).slice(0, 8)) chips.push(hwAuditChip("net", n, n));
      const sev = f.severity || "info";
      parts.push(`<div class="hwaudititem sev-${esc(sev)}">
        <div class="hwauditrow">
          <span class="hwsev ${esc(sev)}">${esc(HW_SEV_LABEL[sev] || sev)}</span>
          <span class="hwaudittitle">${esc(f.title || "")}</span>
          <span class="hwauditconf">${esc(HW_SRC_LABEL[f.source] || f.source || "")}</span>
        </div>
        ${f.detail ? `<div class="hwauditdetail">${esc(f.detail)}</div>` : ""}
        ${chips.length ? `<div class="hwauditlinks">${chips.join("")}</div>` : ""}
        ${f.suggestion ? `<div class="hwauditsug">建议：${esc(f.suggestion)}</div>` : ""}
      </div>`);
    }
  }
  const steps = r.next_steps || [];
  if (steps.length) {
    parts.push(`<div class="panehint hwaudithead">建议下一步</div>` +
      steps.map((s) => `<div class="hwcrossblock"><div class="v">${esc(s)}</div></div>`).join(""));
  }
  if ((r.notes || []).length) {
    parts.push(`<details class="hwauditnotes"><summary>分析说明（${(r.notes || []).length}）</summary>` +
      (r.notes || []).map((n) => `<div class="hwauditnote">${esc(n)}</div>`).join("") + `</details>`);
  }
  box.innerHTML = parts.join("") || `<div class="panehint">没有可显示的联动结果</div>`;
}

function hwBuildPipelineBody() {
  const board = (S.hw.state && S.hw.state.path) || ($("#hwPath") && $("#hwPath").value.trim()) || "";
  const hwmap = ($("#hwCrossHwmap") && $("#hwCrossHwmap").value.trim()) || (window.taHwmapPath && window.taHwmapPath()) || "";
  const firmware = ($("#hwCrossFw") && $("#hwCrossFw").value.trim()) || "";
  const rootfs = ($("#hwCrossRoot") && $("#hwCrossRoot").value.trim()) || "";
  const mdl = ($("#hwCrossModel") && $("#hwCrossModel").value.trim()) || "";
  return { board, hwmap, firmware, rootfs, models: mdl ? [mdl] : [] };
}
function hwPipelineSourceSignature(body) {
  const b = body && typeof body === "object" ? body : {};
  return JSON.stringify({
    board: String(b.board || ""),
    hwmap: String(b.hwmap || ""),
    firmware: String(b.firmware || ""),
    rootfs: String(b.rootfs || ""),
    models: Array.isArray(b.models) ? b.models.map((x) => String(x || "")) : [],
    static: String(S.meta && S.meta.path || ""),
  });
}

function hwToolsBox() {
  return $("#hwCrossTools");
}

function hwRenderSessions(rows) {
  const box = hwToolsBox();
  if (!box) return;
  const items = Array.isArray(rows) ? rows.slice(0, 24) : [];
  if (!items.length) {
    box.innerHTML = `<div class="panehint">没有可恢复的分析会话。运行一次全链路分析后，服务会保存有界会话清单。</div>`;
    return;
  }
  box.innerHTML = `<div class="panehint">最近分析会话（最多显示 24 条）</div>` + items.map((row) => {
    const sid = String(row && row.session_id || "");
    const summary = row && row.summary && typeof row.summary === "object" ? row.summary : {};
    const title = `${summary.stages_active || 0}/4 层 · ${summary.findings_total || 0} 个发现`;
    return `<div class="hwcrossblock session-row">
      <div class="hwname"><code>${esc(sid)}</code> <span class="chip gray">${esc(title)}</span></div>
      <div class="dim small">${esc(row && row.created_at || "未知时间")}${row && row.error ? ` · ${esc(row.error)}` : ""}</div>
      <button class="ghost small" data-session-resume="${esc(sid)}">校验并恢复</button>
    </div>`;
  }).join("");
}

async function hwLoadSessions() {
  const box = hwToolsBox();
  if (!box) return;
  const toolSeq = (S.hw.toolSeq || 0) + 1;
  S.hw.toolSeq = toolSeq;
  box.innerHTML = `<div class="panehint">正在读取会话清单…</div>`;
  try {
    const data = await api("/api/pipeline/sessions");
    if (toolSeq !== S.hw.toolSeq) return;
    hwRenderSessions(data && data.sessions);
  } catch (e) {
    if (toolSeq !== S.hw.toolSeq) return;
    box.innerHTML = `<div class="panehint">${esc(e.message)}</div>`;
  }
}

async function hwResumeSession(sessionId) {
  if (!sessionId) return;
  const resumeSeq = (S.hw.resumeSeq || 0) + 1;
  S.hw.resumeSeq = resumeSeq;
  try {
    let report;
    try {
      report = await api(`/api/pipeline/sessions/${encodeURIComponent(sessionId)}/resume`, {
        method: "POST", body: { allow_changed_inputs: false },
      });
    } catch (first) {
      if (resumeSeq !== S.hw.resumeSeq || first.status !== 409) throw first;
      const detail = first.payload?.detail;
      const changed = Array.isArray(detail?.changed_inputs) ? detail.changed_inputs : [];
      const sampled = Array.isArray(detail?.sampled_inputs) ? detail.sampled_inputs : [];
      if (!changed.length && !sampled.length) throw first;
      const reasons = [];
      if (changed.length) reasons.push("检测到输入变化：" + changed.join("\n"));
      if (sampled.length) reasons.push("以下输入仅做了抽样校验，无法确认完整内容：" + sampled.join("\n"));
      if (!confirm(reasons.join("\n") + "\n仍要重新分析吗？")) return;
      report = await api(`/api/pipeline/sessions/${encodeURIComponent(sessionId)}/resume`, {
        method: "POST", body: { allow_changed_inputs: true },
      });
    }
    if (resumeSeq !== S.hw.resumeSeq) return;
    S.hw.pipeline = report;
    hwRenderCross();
    toast("分析会话已恢复并重新生成报告", "ok", 3500);
  } catch (e) {
    if (resumeSeq !== S.hw.resumeSeq) return;
    toast(e.message, "error", 6000);
  }
}

async function hwLoadExtensions() {
  const box = hwToolsBox();
  if (!box) return;
  const toolSeq = (S.hw.toolSeq || 0) + 1;
  S.hw.toolSeq = toolSeq;
  box.innerHTML = `<div class="panehint">正在读取只读扩展清单…</div>`;
  try {
    const data = await api("/api/extensions");
    if (toolSeq !== S.hw.toolSeq) return;
    const rows = Array.isArray(data && data.extensions) ? data.extensions.slice(0, 32) : [];
    box.innerHTML = rows.length ? `<div class="panehint">当前服务内置只读扩展</div>` + rows.map((row) => {
      const name = String(row && row.name || "");
      const budget = Number(row && row.max_input_bytes || 0);
      return `<div class="hwcrossblock extension-row">
        <div class="hwname"><code>${esc(name)}</code> <span class="chip ok">只读</span></div>
        <div class="dim small">输入 ${esc(row && row.input_types && row.input_types.length ? row.input_types.join(", ") : "任意文件")} · 上限 ${esc(fmtSize(budget))} · 输出 ${esc(row && row.evidence_kind || "证据")}</div>
        <button class="ghost small" data-extension-run="${esc(name)}">对当前硬件文件运行</button>
      </div>`;
    }).join("") : `<div class="panehint">没有可用扩展</div>`;
  } catch (e) {
    if (toolSeq !== S.hw.toolSeq) return;
    box.innerHTML = `<div class="panehint">${esc(e.message)}</div>`;
  }
}

async function hwRunExtension(name) {
  const path = (S.hw.state && S.hw.state.path) || "";
  if (!path) { toast("请先打开硬件文件，再运行只读扩展", "error"); return; }
  const toolSeq = (S.hw.toolSeq || 0) + 1;
  S.hw.toolSeq = toolSeq;
  try {
    const result = await api(`/api/extensions/${encodeURIComponent(name)}`, {
      method: "POST", body: { path },
    });
    if (toolSeq !== S.hw.toolSeq || !S.hw.state || S.hw.state.path !== path) return;
    const evidence = Array.isArray(result && result.evidence) ? result.evidence : [];
    const box = hwToolsBox();
    if (box) box.insertAdjacentHTML("afterbegin", `<div class="hwcrossblock"><div class="hwname">${esc(name)} 已完成</div><div class="dim small">${esc(JSON.stringify(evidence).slice(0, 1200))}${result && result.truncated ? " · 输出已截断" : ""}</div></div>`);
    toast(`只读扩展 ${name} 已完成`, "ok", 2600);
  } catch (e) {
    if (toolSeq !== S.hw.toolSeq) return;
    toast(e.message, "error", 6000);
  }
}

async function hwCrossRun() {
  const btn = $("#btnHwCrossRun");
  const box = $("#hwCross");
  const pbody = hwBuildPipelineBody();
  if (!pbody.board && !pbody.hwmap && !pbody.firmware && !pbody.rootfs && !pbody.models.length && !S.meta) {
    toast("请先打开或填入至少一项资产（板图 / 设备树 / 固件 / rootfs / 模型）", "error");
    return;
  }
  btn.disabled = true;
  const runSeq = (S.hw.crossRunSeq || 0) + 1;
  S.hw.crossRunSeq = runSeq;
  const boardPath = pbody.board;
  const sourceSig = hwPipelineSourceSignature(pbody);
  // Clear previous results before starting a new request so a failed or
  // partial rerun can never leave stale cross-layer evidence on screen.
  S.hw.pipeline = null;
  S.hw.cross = null;
  box.innerHTML = `<div class="panehint">正在执行「物理硬件 → 设备树/BSP → 固件/二进制 → 端侧模型」四层全链路因果分析…</div>`;
  try {
    const tasks = [api("/api/pipeline/run", { method: "POST", body: pbody })];
    if (S.hw.state) {
      tasks.push(api("/api/hw/cross", { method: "POST", body: { firmware: pbody.firmware, rootfs: pbody.rootfs } }).catch(() => null));
    }
    const [pipeRes, crossRes] = await Promise.all(tasks);
    const boardStillCurrent = !boardPath || (!!S.hw.state && S.hw.state.path === boardPath);
    const sourceStillCurrent = sourceSig === hwPipelineSourceSignature(hwBuildPipelineBody());
    if (runSeq !== S.hw.crossRunSeq || !boardStillCurrent || !sourceStillCurrent) {
      if (runSeq === S.hw.crossRunSeq && !sourceStillCurrent) {
        box.innerHTML = `<div class="panehint">分析期间输入资产发生变化，已丢弃旧结果。请重新运行全链路分析。</div>`;
      }
      return;
    }
    S.hw.pipeline = pipeRes;
    if (crossRes && S.hw.state) S.hw.cross = crossRes;
    hwRenderCross();
    const ps = (pipeRes && pipeRes.summary) || {};
    toast(`全链路分析完成：贯通 ${ps.stages_active || 0}/4 层 · ${ps.chains_total || 0} 条因果链`, "ok", 2800);
  } catch (e) {
    if (runSeq !== S.hw.crossRunSeq) return;
    S.hw.pipeline = null;
    box.innerHTML = `<div class="panehint">${esc(e.message)}</div>`;
    toast(e.message, "error", 6000);
  } finally {
    if (runSeq === S.hw.crossRunSeq) btn.disabled = false;
  }
}

async function hwDownloadSarif() {
  const pbody = hwBuildPipelineBody();
  try {
    const r = await fetch("/api/pipeline/sarif", {
      method: "POST",
      cache: "no-store",
      headers: Object.assign({ "Content-Type": "application/json" }, API_TOKEN ? { "X-TakeApart-Token": API_TOKEN } : {}),
      body: JSON.stringify(pbody),
    });
    if (!r.ok) {
      let detail = `HTTP ${r.status}`;
      try { const d = await r.json(); detail = d.detail || detail; } catch (e) { /* ignore */ }
      throw new Error(detail);
    }
    const blob = await r.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    const stem = String((S.hw.state && S.hw.state.name) || "takeapart").replace(/\.[^.]+$/, "");
    a.download = stem + "_fullstack.sarif";
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
    toast("已导出 OASIS SARIF v2.1.0 审计报告", "ok");
  } catch (e) {
    toast(e.message, "error", 6000);
  }
}

async function hwDownloadCross() {
  const pbody = hwBuildPipelineBody();
  if (!S.hw.pipeline && !S.hw.state) { toast("请先运行全链路分析或打开硬件文件", "error"); return; }
  try {
    const usePipe = !!(S.hw.pipeline || !S.hw.state);
    const r = usePipe
      ? await fetch("/api/pipeline/report.md", {
          method: "POST",
          cache: "no-store",
          headers: Object.assign({ "Content-Type": "application/json" }, API_TOKEN ? { "X-TakeApart-Token": API_TOKEN } : {}),
          body: JSON.stringify(pbody),
        })
      : await fetch(`/api/hw/cross.md?${new URLSearchParams({ firmware: pbody.firmware, rootfs: pbody.rootfs }).toString()}`, {
          cache: "no-store",
          headers: API_TOKEN ? { "X-TakeApart-Token": API_TOKEN } : {},
        });
    if (!r.ok) {
      let detail = `HTTP ${r.status}`;
      try { const d = await r.json(); detail = d.detail || detail; } catch (e) { /* ignore */ }
      throw new Error(detail);
    }
    const blob = await r.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = String((S.hw.state && S.hw.state.name) || "takeapart").replace(/\.[^.]+$/, "") + (usePipe ? "_fullstack.md" : "_cross.md");
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
    toast("已导出全链路 Markdown 审计报告", "ok");
  } catch (e) {
    toast(e.message, "error", 6000);
  }
}

async function hwCrossLoadFirmware(btn) {
  const path = (btn.dataset.crossLoad || "").trim();
  const proc = (btn.dataset.crossProc || "").trim();
  const base = (btn.dataset.crossBase || "").trim();
  if (!path) { toast("没有可载入的固件路径", "error"); return; }
  const arch = $("#fwArch");
  if (arch) {
    if (proc) {
      if (!Array.from(arch.options).some((o) => o.value === proc)) {
        const opt = document.createElement("option");
        opt.value = proc;
        opt.textContent = proc;
        arch.appendChild(opt);
      }
      arch.value = proc;
    } else {
      arch.value = "";
    }
  }
  if ($("#fwBase")) $("#fwBase").value = base || "";
  if ($("#fwEntry")) $("#fwEntry").value = (btn.dataset.crossEntry || "").trim();
  $("#filePath").value = path;
  toast("已按硬件档案填入架构 / 基址，正在载入固件…", "ok", 2600);
  await openFile(path);
}

function hwRenderStats(sel) {
  const st = S.hw.state;
  const box = $(sel);
  if (!box) return;
  if (!st) { box.innerHTML = ""; return; }
  const stats = st.stats || {};
  const sm = st.summary || {};
  const ext = st.extents || {};
  const rows = [];
  rows.push(["类型", hwKindLabel(st.kind)]);
  if (sm.board) rows.push(["板框", sm.board]);
  if (sm.sheet) rows.push(["图幅", sm.sheet]);
  if (ext.x2 != null) rows.push(["范围", `${(ext.x2 - ext.x1).toFixed(2)} × ${(ext.y2 - ext.y1).toFixed(2)} mm`]);
  for (const [k, label] of [
    ["layers", "图层"], ["components", "元件"], ["nets", "网络"],
    ["tracks", "走线"], ["vias", "过孔"], ["arcs", "圆弧"], ["pads", "焊盘"],
    ["regions", "区域"], ["polygons", "覆铜"], ["fills", "填充"], ["texts", "丝印文字"],
    ["wires", "导线"], ["labels", "网络标签"], ["documents", "工程文档"],
  ]) {
    if (stats[k] != null) rows.push([label, String(stats[k])]);
  }
  const warns = st.warnings || [];
  const html = rows.map(([k, v]) =>
    `<div class="hsrow"><span class="k">${esc(k)}</span><span class="v">${esc(v)}</span></div>`).join("") +
    (warns.length ? warns.map((w) =>
      `<div class="hsrow"><span class="k warn">提示</span><span class="v warn">${esc(w)}</span></div>`).join("") : "");
  box.innerHTML = html || `<div class="panehint">没有统计数据</div>`;
}

function hwSvg() {
  return $("#hwViewport").querySelector("svg");
}

function hwSvgToBoard(svg, x, y) {
  const mode = svg.dataset.coord || "none";
  if (mode === "board") {
    const minx = parseFloat(svg.dataset.minX || "0") || 0;
    const maxy = parseFloat(svg.dataset.maxY || "0") || 0;
    return { x: x + minx, y: maxy - y };
  }
  if (mode === "sch") {
    const h = parseFloat(svg.dataset.sheetH || "0") || 0;
    return { x: x, y: h - y };
  }
  return { x: x, y: y };
}

function hwBoardToSvg(svg, x, y) {
  const mode = svg.dataset.coord || "none";
  if (mode === "board") {
    const minx = parseFloat(svg.dataset.minX || "0") || 0;
    const maxy = parseFloat(svg.dataset.maxY || "0") || 0;
    return { x: x - minx, y: maxy - y };
  }
  if (mode === "sch") {
    const h = parseFloat(svg.dataset.sheetH || "0") || 0;
    return { x: x, y: h - y };
  }
  return { x: x, y: y };
}

function hwClientToBoard(evt) {
  const svg = hwSvg();
  if (!svg) return null;
  const ctm = svg.getScreenCTM();
  if (!ctm) return null;
  const pt = svg.createSVGPoint();
  pt.x = evt.clientX;
  pt.y = evt.clientY;
  const p = pt.matrixTransform(ctm.inverse());
  return hwSvgToBoard(svg, p.x, p.y);
}

function hwMarksKey(path) {
  return "takeapart.hw.marks:" + String(path || "").toLowerCase();
}

function hwLoadMarks(path) {
  try {
    const raw = localStorage.getItem(hwMarksKey(path));
    const arr = raw ? JSON.parse(raw) : [];
    if (!Array.isArray(arr)) return [];
    const out = [];
    for (const m of arr) {
      const x = Number(m && m.x);
      const y = Number(m && m.y);
      if (Number.isFinite(x) && Number.isFinite(y)) out.push({ n: out.length + 1, x, y });
    }
    return out;
  } catch (e) {
    return [];
  }
}

function hwSaveMarks() {
  if (!S.hw.state) return;
  try {
    localStorage.setItem(hwMarksKey(S.hw.state.path), JSON.stringify(S.hw.markers));
  } catch (e) { /* 隐私模式/配额不足时忽略 */ }
}

function hwResetTool() {
  S.hw.tool = "";
  S.hw.pending = null;
  const stage = $("#hwStage");
  if (stage) stage.classList.remove("hwtool");
  const markBtn = $("#btnHwMark");
  const measBtn = $("#btnHwMeasure");
  if (markBtn) markBtn.classList.remove("active");
  if (measBtn) measBtn.classList.remove("active");
}

function hwSyncAnnotations(st) {
  if (S.hw.annPath === st.path) return;
  S.hw.annPath = st.path || "";
  S.hw.markers = hwLoadMarks(st.path);
  S.hw.measures = [];
  S.hw.activeMark = null;
  hwResetTool();
}

function hwEnsureVector() {
  const st = S.hw.state;
  if (!st || !st.has_svg) {
    toast("当前文件只有位图预览，无法标记/测量", "error", 4000);
    return false;
  }
  const svg = hwSvg();
  if (!svg || (svg.dataset.coord || "none") === "none") {
    toast("当前视图缺少坐标信息，无法标记/测量", "error", 4000);
    return false;
  }
  if (S.hw.mode !== "vector") {
    S.hw.mode = "vector";
    hwShowMode();
  }
  return true;
}

function hwSetTool(tool) {
  const next = S.hw.tool === tool ? "" : tool;
  if (next && !hwEnsureVector()) return;
  S.hw.tool = next;
  S.hw.pending = null;
  const stage = $("#hwStage");
  if (stage) stage.classList.toggle("hwtool", !!next);
  const markBtn = $("#btnHwMark");
  const measBtn = $("#btnHwMeasure");
  if (markBtn) markBtn.classList.toggle("active", next === "mark");
  if (measBtn) measBtn.classList.toggle("active", next === "measure");
  if (next === "mark") {
    $("#hwStatusLine").textContent = "标记模式：单击放置编号标记（Esc 退出）";
  } else if (next === "measure") {
    $("#hwStatusLine").textContent = "测量模式：依次单击两点（Ctrl+M / Esc 退出）";
  } else if (S.hw.state) {
    const w = S.hw.state.warnings || [];
    $("#hwStatusLine").textContent = w.length ? "提示：" + w.join("；") : hwMetaLine(S.hw.state);
  }
  hwRenderOverlay();
}

function hwRenderOverlay() {
  const svg = hwSvg();
  if (!svg) return;
  let layer = svg.querySelector("#hwOverlay");
  if (!layer) {
    layer = document.createElementNS("http://www.w3.org/2000/svg", "g");
    layer.setAttribute("id", "hwOverlay");
    svg.appendChild(layer);
  }
  const vb = svg.viewBox && svg.viewBox.baseVal ? svg.viewBox.baseVal : { width: 100, height: 100 };
  const span = Math.max(1, vb.width || 100, vb.height || 100);
  const zoom = Math.max(0.25, Math.min(8, S.hw.zoom || 1));
  const r = Math.max(0.12, (span * 0.009) / zoom);
  const fs = Math.max(0.5, (span * 0.017) / zoom);
  const parts = [];
  for (const m of S.hw.markers) {
    const p = hwBoardToSvg(svg, m.x, m.y);
    parts.push(`<g class="hwmark${S.hw.activeMark === m.n ? " sel" : ""}" data-hw-mark="${m.n}">` +
      `<circle cx="${p.x.toFixed(3)}" cy="${p.y.toFixed(3)}" r="${r.toFixed(3)}"/>` +
      `<text x="${p.x.toFixed(3)}" y="${p.y.toFixed(3)}" font-size="${fs.toFixed(3)}" ` +
      `dominant-baseline="central" text-anchor="middle">${m.n}</text></g>`);
  }
  for (const m of S.hw.measures) {
    const a = hwBoardToSvg(svg, m.x1, m.y1);
    const b = hwBoardToSvg(svg, m.x2, m.y2);
    const mx = (a.x + b.x) / 2;
    const my = (a.y + b.y) / 2 - r * 1.2;
    parts.push(`<g class="hwmeasure">` +
      `<line x1="${a.x.toFixed(3)}" y1="${a.y.toFixed(3)}" x2="${b.x.toFixed(3)}" y2="${b.y.toFixed(3)}"/>` +
      `<circle class="pt" cx="${a.x.toFixed(3)}" cy="${a.y.toFixed(3)}" r="${(r * 0.5).toFixed(3)}"/>` +
      `<circle class="pt" cx="${b.x.toFixed(3)}" cy="${b.y.toFixed(3)}" r="${(r * 0.5).toFixed(3)}"/>` +
      `<text class="tm" x="${mx.toFixed(3)}" y="${my.toFixed(3)}" font-size="${fs.toFixed(3)}" ` +
      `text-anchor="middle">#${m.n} ${esc(m.label)}</text></g>`);
  }
  if (S.hw.pending) {
    const p = hwBoardToSvg(svg, S.hw.pending.x, S.hw.pending.y);
    parts.push(`<circle class="hwpending" cx="${p.x.toFixed(3)}" cy="${p.y.toFixed(3)}" ` +
      `r="${(r * 1.8).toFixed(3)}"/>`);
  }
  layer.innerHTML = parts.join("");
}

function hwRenderMarks() {
  const box = $("#hwMarks");
  if (!box) return;
  const marks = S.hw.markers || [];
  const measures = S.hw.measures || [];
  const rows = [];
  for (const m of marks) {
    rows.push(`<div class="hwitem${S.hw.activeMark === m.n ? " active" : ""}" data-hw-mark="${m.n}">
      <span class="hwname">#${m.n} <span class="dim">${m.x.toFixed(2)}, ${m.y.toFixed(2)} mm</span></span>
      <button class="ghost small hwdel" data-hw-markdel="${m.n}" title="删除标记">×</button>
    </div>`);
  }
  for (const m of measures) {
    rows.push(`<div class="hwitem" data-hw-measure="${m.n}">
      <span class="hwname">长度 #${m.n} <span class="dim">${esc(m.label)}</span></span>
      <button class="ghost small hwdel" data-hw-measuredel="${m.n}" title="删除测量">×</button>
    </div>`);
  }
  box.innerHTML = rows.join("") ||
    `<div class="panehint">还没有标记。点上方“标记”后在图上单击放置；Ctrl+M 测量两点距离。</div>`;
  const cnt = $("#hwMarkCount");
  if (cnt) cnt.textContent = `${marks.length} 个标记 · ${measures.length} 条测量`;
}

function hwToolClick(b) {
  if (S.hw.tool === "mark") {
    const n = S.hw.markers.reduce((v, m) => Math.max(v, m.n), 0) + 1;
    S.hw.markers.push({ n, x: b.x, y: b.y });
    S.hw.activeMark = n;
    hwSaveMarks();
    hwRenderOverlay();
    hwRenderMarks();
    $("#hwStatusLine").textContent =
      `已添加标记 #${n}：${b.x.toFixed(2)}, ${b.y.toFixed(2)} mm（Esc 退出标记模式）`;
    return;
  }
  if (S.hw.tool === "measure") {
    if (!S.hw.pending) {
      S.hw.pending = { x: b.x, y: b.y };
      hwRenderOverlay();
      $("#hwStatusLine").textContent = "已选第一点：再单击第二点完成测量（Esc 取消）";
      return;
    }
    const p = S.hw.pending;
    S.hw.pending = null;
    const dist = Math.hypot(b.x - p.x, b.y - p.y);
    if (dist < 0.001) {
      hwRenderOverlay();
      return;
    }
    const n = S.hw.measures.reduce((v, m) => Math.max(v, m.n), 0) + 1;
    S.hw.measures.push({
      n, x1: p.x, y1: p.y, x2: b.x, y2: b.y,
      label: `${dist.toFixed(2)} mm`,
    });
    hwRenderOverlay();
    hwRenderMarks();
    $("#hwStatusLine").textContent =
      `测量 #${n}：${dist.toFixed(3)} mm（${(dist / 0.0254).toFixed(1)} mil）`;
  }
}

function hwSelectMark(n) {
  S.hw.activeMark = n;
  hwRenderOverlay();
  hwRenderMarks();
  const m = (S.hw.markers || []).find((x) => x.n === n);
  if (!m) return;
  $("#hwSelection").className = "hwselection";
  $("#hwSelection").innerHTML =
    `<div><span class="k">标记：</span><span class="v">#${m.n}</span></div>` +
    `<div><span class="k">坐标：</span><span class="v">${m.x.toFixed(3)} , ${m.y.toFixed(3)} mm</span></div>` +
    `<div class="dim small">标记按文件保存在本机；“清除全部”可一次删除</div>`;
}

function hwSelectMeasure(n) {
  const m = (S.hw.measures || []).find((x) => x.n === n);
  if (!m) return;
  $("#hwSelection").className = "hwselection";
  $("#hwSelection").innerHTML =
    `<div><span class="k">测量：</span><span class="v">#${m.n}</span></div>` +
    `<div><span class="k">起点：</span><span class="v">${m.x1.toFixed(3)} , ${m.y1.toFixed(3)} mm</span></div>` +
    `<div><span class="k">终点：</span><span class="v">${m.x2.toFixed(3)} , ${m.y2.toFixed(3)} mm</span></div>` +
    `<div><span class="k">距离：</span><span class="v">${esc(m.label)}（${(Math.hypot(m.x2 - m.x1, m.y2 - m.y1) / 0.0254).toFixed(1)} mil）</span></div>`;
}

function hwDeleteMark(n) {
  S.hw.markers = (S.hw.markers || []).filter((m) => m.n !== n);
  if (S.hw.activeMark === n) S.hw.activeMark = null;
  hwSaveMarks();
  hwRenderOverlay();
  hwRenderMarks();
}

function hwDeleteMeasure(n) {
  S.hw.measures = (S.hw.measures || []).filter((m) => m.n !== n);
  hwRenderOverlay();
  hwRenderMarks();
}

function hwClearMarks() {
  S.hw.markers = [];
  S.hw.measures = [];
  S.hw.activeMark = null;
  S.hw.pending = null;
  hwSaveMarks();
  hwRenderOverlay();
  hwRenderMarks();
  $("#hwStatusLine").textContent = "已清除全部标记与测量";
}

function hwClearSvgHighlight() {
  const svg = $("#hwViewport").querySelector("svg");
  if (!svg) return;
  svg.classList.remove("hwdim");
  svg.querySelectorAll(".hwhl").forEach((el) => el.classList.remove("hwhl"));
}

function hwHighlight(kind, value) {
  const svg = $("#hwViewport").querySelector("svg");
  if (!svg || !value) { hwClearSvgHighlight(); return; }
  hwClearSvgHighlight();
  const attr = kind === "comp" ? "data-comp" : "data-net";
  svg.classList.add("hwdim");
  svg.querySelectorAll(`[${attr}]`).forEach((el) => {
    if (el.getAttribute(attr) !== value) return;
    el.classList.add("hwhl");
    if (kind === "net") el.closest("[data-comp]")?.classList.add("hwhl");
    else el.querySelectorAll("[data-net]").forEach(pin => pin.classList.add("hwhl"));
  });
}

function hwSelectLayer(id) {
  const st = S.hw.state;
  if (!st) return;
  const l = (st.layers || []).find((x) => x.id === id);
  S.hw.activeLayer = id;
  S.hw.activeComp = null;
  S.hw.activeNet = null;
  hwClearSvgHighlight();
  hwRenderLayers();
  hwRenderComps();
  hwRenderNets();
  const cnt = (st.layer_counts || {})[String(id)] || 0;
  const details = l
    ? [["图层", l.name], ["ID", l.id], ["类型", l.kind], ["颜色", l.color], ["图元", cnt]]
    : [["图层", String(id)], ["图元", cnt]];
  $("#hwSelection").className = "hwselection";
  $("#hwSelection").innerHTML = details.map(([k, v]) =>
    `<div><span class="k">${esc(k)}：</span><span class="v">${esc(v)}</span></div>`).join("");
}

function hwSelectComp(name) {
  const st = S.hw.state;
  if (!st || !name) return;
  const c = (st.components || []).find((x) => (x.designator || "") === name);
  S.hw.activeComp = name;
  S.hw.activeNet = null;
  S.hw.activeLayer = null;
  hwHighlight("comp", name);
  hwRenderComps();
  hwRenderNets();
  hwRenderLayers();
  const pinText = (c && Array.isArray(c.pins) && c.pins.length)
    ? c.pins.map((p) => `${p.number || "?"}${p.name ? ":" + p.name : ""}`).join("  ")
    : "";
  const details = c && st.kind === "pinout" ? [
    ["页码", c.page], ["引脚号", c.pins[0].number], ["引脚名", c.comment], ["封装", c.pins[0].package || "未标注"], ["其他列", c.pins[0].detail],
  ] : c ? [
    ["位号", c.designator || "?"], ["封装", c.pattern || "?"], ["型号/值", c.comment || "?"],
    ["坐标", `${Number(c.x || 0).toFixed(3)} , ${Number(c.y || 0).toFixed(3)} mm`],
    ["层", c.layer || "?"], ["旋转", c.rotation != null ? `${Number(c.rotation).toFixed(1)}°` : "?"],
  ] : [["元件", name]];
  const connected = c?.pins?.some(p => p.net_name);
  if (pinText && st.kind !== "pinout" && !connected) details.push(["引脚", pinText]);
  $("#hwSelection").className = "hwselection";
  $("#hwSelection").innerHTML = details.map(([k, v]) =>
    `<div><span class="k">${esc(k)}：</span><span class="v">${esc(v)}</span></div>`).join("");
  if (connected) hwPinLinks([c]);
  if (st.kind === "pinout") $("#hwViewport .hwhl")?.scrollIntoView({block:"nearest", inline:"nearest"});
  if (window.taRenderCrossProbe) window.taRenderCrossProbe();
  if (window.taSyncUiContext) window.taSyncUiContext();
}

function hwPinLinks(components, net = "") {
  const list = document.createElement("div");
  let count = 0;
  for (const c of components) {
    for (const p of c.pins || []) {
      if (net && p.net_name !== net) continue;
      if (++count > 200) continue;
      const row = document.createElement(p.net_name ? "button" : "span");
      row.className = "ghost small";
      row.textContent = [net && c.designator, p.number, p.name,
        !net && p.net_name !== p.name && p.net_name].filter(Boolean).join(" · ");
      if (p.net_name) row.onclick = () => net ? hwSelectComp(c.designator) : hwSelectNet(p.net_name);
      list.append(row);
    }
  }
  list.prepend("关联引脚 " + count + (count > 200 ? "（显示前 200）" : "") + " ");
  $("#hwSelection").append(list);
}

function hwSelectNet(name) {
  const st = S.hw.state;
  if (!st || !name) return;
  S.hw.activeNet = name;
  S.hw.activeComp = null;
  S.hw.activeLayer = null;
  hwHighlight("net", name);
  hwRenderNets();
  hwRenderComps();
  hwRenderLayers();
  const cnt = (st.net_counts || {})[name] || 0;
  $("#hwSelection").className = "hwselection";
  $("#hwSelection").innerHTML =
    `<div><span class="k">网络：</span><span class="v">${esc(name)}</span></div>` +
    `<div><span class="k">连接图元：</span><span class="v">${cnt}</span></div>` +
    `<div class="dim small">图上高亮所有属于该网络的走线/焊盘/过孔</div>`;
  if (/\.kicad_(sch|pcb)$/i.test(st.path)) hwPinLinks(st.components, name);
  if (window.taRenderCrossProbe) window.taRenderCrossProbe();
  if (window.taSyncUiContext) window.taSyncUiContext();
}

function hwClearSelection(silent) {
  S.hw.activeLayer = null;
  S.hw.activeComp = null;
  S.hw.activeNet = null;
  hwClearSvgHighlight();
  if (!silent) {
    hwRenderLayers();
    hwRenderComps();
    hwRenderNets();
  }
  const box = $("#hwSelection");
  if (box) {
    box.className = "hwselection dim";
    box.textContent = "点击图层 / 元件 / 网络查看详情";
  }
}

function hwShowMode() {
  const st = S.hw.state;
  if (!st) return;
  const preview = S.hw.mode === "preview" && st.has_preview;
  const vector = !preview && st.has_svg;
  $("#hwPreviewImg").classList.toggle("hidden", !preview);
  $("#hwViewport").classList.toggle("hidden", !vector);
  $("#hwEmpty").classList.add("hidden");
}

function hwApplyZoom() {
  const vp = $("#hwViewport");
  if (!vp) return;
  const z = S.hw.zoom || 1;
  vp.style.width = `${z * 100}%`;
  vp.style.height = `${z * 100}%`;
  const btn = $("#btnHwZoomReset");
  if (btn) btn.textContent = `${Math.round(z * 100)}%`;
  hwRenderOverlay();
}

function hwSetZoom(z) {
  S.hw.zoom = Math.max(0.25, Math.min(8, z));
  hwApplyZoom();
}

async function hwSyncState() {
  const openSeq = S.hw.openSeq;
  const viewSeq = S.hw.viewSeq;
  try {
    const hs = await api("/api/hw/state");
    if (openSeq !== S.hw.openSeq) return;
    if (!hs.open) {
      if (S.hw.state) await hwClose();
      return;
    }
    if (S.hw.state && S.hw.state.path === hs.path) return;
    S.hw.crossRunSeq = (S.hw.crossRunSeq || 0) + 1;
    S.hw.state = hs;
    S.hw.debug = null;
    S.hw.audit = null;
    S.hw.cross = null;
    S.hw.pipeline = null;
    S.hw.evidenceFilter = { query: "", layer: "", provenance: "", verification: "", minConfidence: "", expanded: false };
    S.hw.evidenceZoom = 1;
    S.hw.zoom = 1;
    S.hw.hiddenLayers = new Set();
    S.hw.showHiddenText = false;
    S.hw.mode = hs.has_preview ? "preview" : "vector";
    $("#hwPath").value = hs.path || "";
    await hwRenderAll(hs, openSeq, viewSeq);
  } catch (e) { /* ignore */ }
}

async function hwClose() {
  if (S.hw.closeBusy) return;
  S.hw.closeBusy = true;
  const closeBtn = $("#btnHwClose");
  if (closeBtn) closeBtn.disabled = true;
  // Invalidate an in-flight pipeline before waiting for the backend. This
  // prevents a slow close response from allowing old evidence to reappear.
  S.hw.crossRunSeq = (S.hw.crossRunSeq || 0) + 1;
  S.hw.resumeSeq = (S.hw.resumeSeq || 0) + 1;
  S.hw.toolSeq = (S.hw.toolSeq || 0) + 1;
  S.hw.openSeq = (S.hw.openSeq || 0) + 1;
  S.hw.viewSeq = (S.hw.viewSeq || 0) + 1;
  // Invalidate serial work before waiting for the backend close response so a
  // slow close cannot let an in-flight probe repopulate the panel.
  S.hw.serialSeq = (S.hw.serialSeq || 0) + 1;
  S.hw.debugSeq = (S.hw.debugSeq || 0) + 1;
  abortWorkspaceRequests("hardware", "close");
  const serialResult = $("#hwSerialResult");
  if (serialResult) serialResult.textContent = "";
  const serialPass = $("#hwSerialPass");
  if (serialPass) serialPass.value = "";
  const serialBtn = $("#btnHwSerialProbe");
  if (serialBtn) { serialBtn.disabled = false; serialBtn.textContent = "只读采集"; }
  // Invalidate HWMAP/DTB cross-layer requests before the backend close call.
  // A slow close must not let a late mapping response describe the old board.
  if (window.taOnHwClosed) window.taOnHwClosed();
  S.hw.state = null;
  S.hw.cross = null;
  S.hw.pipeline = null;
  S.hw.evidenceFilter = { query: "", layer: "", provenance: "", verification: "", minConfidence: "", expanded: false };
  S.hw.evidenceZoom = 1;
  $("#hwPath").value = "";
  const closeAbort = typeof AbortController === "function" ? new AbortController() : null;
  const closeTimer = closeAbort ? setTimeout(() => closeAbort.abort(), 8_000) : 0;
  try {
    await api("/api/hw/close", { method: "POST", signal: closeAbort?.signal });
  } catch (e) { /* ignore */ }
  finally { if (closeTimer) clearTimeout(closeTimer); }
  S.hw.state = null;
  S.hw.debug = null;
  S.hw.audit = null;
  S.hw.cross = null;
  S.hw.pipeline = null;
  S.hw.zoom = 1;
  S.hw.hiddenLayers = new Set();
  S.hw.showHiddenText = false;
  S.hw.annPath = null;
  S.hw.markers = [];
  S.hw.measures = [];
  S.hw.activeMark = null;
  hwResetTool();
  hwClearSelection(true);
  hwPinoutMode(false);
  $("#hwKindChip").className = "chip gray";
  $("#hwKindChip").textContent = "未打开";
  $("#hwSummary").textContent = "";
  $("#hwLayers").innerHTML = "";
  $("#hwComps").innerHTML = "";
  $("#hwNets").innerHTML = "";
  $("#hwDebug").innerHTML = "";
  $("#hwDebugSummary").textContent = "";
  $("#hwAudit").innerHTML = "";
  $("#hwAuditSummary").textContent = "";
  $("#hwCross").innerHTML = "";
  $("#hwCrossSummary").textContent = "";
  $("#hwMarks").innerHTML = "";
  $("#hwMarkCount").textContent = "";
  $("#hwCompCount").textContent = "";
  $("#hwNetCount").textContent = "";
  $("#hwStats").innerHTML = "";
  $("#hwQuickStats").innerHTML = "";
  $("#hwStatusLine").textContent = "";
  $("#hwViewport").innerHTML = "";
  if (window.taSyncHwViews) window.taSyncHwViews(null);
  hwApplyTextVisibility();
  hwResetPreviewSrc();
  $("#hwViewport").classList.add("hidden");
  $("#hwPreviewImg").classList.add("hidden");
  $("#btnHwPreview").classList.add("hidden");
  $("#btnHwVector").classList.add("hidden");
  $("#btnHwMark").disabled = true;
  $("#btnHwMeasure").disabled = true;
  $("#hwEmpty").classList.remove("hidden");
  $("#hwEmpty").innerHTML = '<div class="hwemptytitle">打开硬件文件</div>' +
    '<div>Altium 原理图、PCB、封装库和工程 · KiCad 6–8 (.kicad_sch / .kicad_pcb) · PDF 引脚表</div>' +
    '<div class="dim small">本地离线解析，无需安装 EDA 软件。扫描版 PDF 自动使用 Windows OCR</div>';
  S.hw.closeBusy = false;
  if (closeBtn) closeBtn.disabled = false;
}

function wireHardware() {
  $("#btnHwOpen").addEventListener("click", () => openHardware($("#hwPath").value));
  $("#hwPath").addEventListener("keydown", (e) => {
    if (e.key === "Enter") openHardware($("#hwPath").value);
  });
  $("#btnHwBrowse").addEventListener("click", () => openBrowse("hw"));
  $("#btnHwClose").addEventListener("click", hwClose);
  $("#btnHwPinsCsv").addEventListener("click", hwDownloadBom);
  $("#btnHwBom").addEventListener("click", hwDownloadBom);
  $("#btnHwAuditRun").addEventListener("click", hwRenderAudit);
  $("#btnHwAuditExport").addEventListener("click", hwDownloadAudit);
  $("#hwAudit").addEventListener("click", (e) => {
    const comp = e.target.closest("[data-audit-comp]");
    if (comp) { hwSelectComp(comp.dataset.auditComp); return; }
    const net = e.target.closest("[data-audit-net]");
    if (net) hwSelectNet(net.dataset.auditNet);
  });
  $("#hwDebug").addEventListener("click", (e) => {
    const row = e.target.closest("[data-hw-comp]");
    if (row && row.dataset.hwComp) hwSelectComp(row.dataset.hwComp);
  });
  const serialBtn = $("#btnHwSerialProbe");
  if (serialBtn) serialBtn.addEventListener("click", hwSerialProbe);
  ["#hwSerialPort", "#hwSerialUser", "#hwSerialPass"].forEach((sel) => {
    const el = $(sel);
    if (el) el.addEventListener("keydown", (e) => {
      if (e.key === "Enter" && !serialBtn?.disabled) hwSerialProbe();
    });
  });
  const pipeFillBtn = $("#btnHwPipeFill");
  if (pipeFillBtn) pipeFillBtn.addEventListener("click", () => { hwCrossPrefill(true); toast("已填入当前已打开的各层资产路径", "ok", 1800); });
  const hwCrossBrowsers = [
    ["#btnHwCrossBrowseHwmap", "input", "#hwCrossHwmap"],
    ["#btnHwCrossBrowseFw", "input", "#hwCrossFw"],
    ["#btnHwCrossBrowseRoot", "dir", "#hwCrossRoot"],
    ["#btnHwCrossBrowseModel", "input", "#hwCrossModel"],
  ];
  for (const [btnSel, mode, inpSel] of hwCrossBrowsers) {
    const btn = $(btnSel);
    if (btn) btn.addEventListener("click", () => openBrowse(mode, inpSel));
  }
  const pipeSarifBtn = $("#btnHwPipeSarif");
  if (pipeSarifBtn) pipeSarifBtn.addEventListener("click", hwDownloadSarif);
  const sessionsBtn = $("#btnHwSessions");
  if (sessionsBtn) sessionsBtn.addEventListener("click", hwLoadSessions);
  const extensionsBtn = $("#btnHwExtensions");
  if (extensionsBtn) extensionsBtn.addEventListener("click", hwLoadExtensions);
  $("#btnHwCrossRun").addEventListener("click", hwCrossRun);
  $("#btnHwCrossExport").addEventListener("click", hwDownloadCross);
  ["#hwCrossHwmap", "#hwCrossFw", "#hwCrossRoot", "#hwCrossModel"].forEach((sel) => {
    const el = $(sel);
    if (el) el.addEventListener("keydown", (e) => { if (e.key === "Enter") hwCrossRun(); });
  });
  $("#hwCross").addEventListener("click", async (e) => {
    const clearFilter = e.target.closest("[data-evidence-filter-clear]");
    if (clearFilter) {
      S.hw.evidenceFilter = { query: "", layer: "", provenance: "", verification: "", minConfidence: "", expanded: false };
      S.hw.evidenceZoom = 1;
      hwRenderCross();
      return;
    }
    const expand = e.target.closest("[data-evidence-expand]");
    if (expand) {
      S.hw.evidenceFilter = { ...(S.hw.evidenceFilter || {}), expanded: !S.hw.evidenceFilter?.expanded };
      hwRenderCross();
      return;
    }
    const zoom = e.target.closest("[data-evidence-zoom]");
    if (zoom) {
      const current = Number(S.hw.evidenceZoom) || 1;
      const action = zoom.dataset.evidenceZoom;
      const next = action === "in" ? current + .25 : action === "out" ? current - .25 : 1;
      S.hw.evidenceZoom = Math.max(.5, Math.min(2, Math.round(next * 100) / 100));
      hwRenderCross();
      return;
    }
    const verifyBtn = e.target.closest("[data-evidence-verify]");
    if (verifyBtn) {
      const eid = verifyBtn.dataset.evidenceVerify;
      const st = verifyBtn.dataset.verifyStatus;
      try {
        const res = await api("/api/evidence/verify", {
          method: "POST",
          body: { evidence_id: eid, verification_status: st, actor: "analyst" },
        });
        const graph = S.hw.pipeline && S.hw.pipeline.evidence_graph;
        if (graph && Array.isArray(graph.nodes) && res && res.node) {
          const idx = graph.nodes.findIndex((n) => String(n.evidence_id) === eid);
          if (idx >= 0) graph.nodes[idx] = res.node;
        }
        hwRenderCross();
        if (res && res.node) await hwEvidenceSelect(res.node);
        toast(`已更新节点核验状态为 ${evidenceVerificationLabel(st)}`, "ok");
      } catch (err) { toast(err.message, "error"); }
      return;
    }
    const asVerifyBtn = e.target.closest("[data-as-verify]");
    if (asVerifyBtn) {
      const nextStatus = asVerifyBtn.dataset.asVerify;
      const curAs = (S.hw.pipeline && S.hw.pipeline.stages && S.hw.pipeline.stages.firmware && S.hw.pipeline.stages.firmware.address_space) || {};
      const inputBase = nextStatus === "analyst_verified"
        ? (prompt("确认静态加载基址（留空保持当前值）：", curAs.load_base || "0x08000000") ?? "")
        : (curAs.load_base || "");
      try {
        const res = await api("/api/pipeline/address-space", {
          method: "POST",
          body: {
            load_base: String(inputBase || curAs.load_base || "").trim(),
            verification_status: nextStatus,
            mapping_source: nextStatus === "analyst_verified" ? "analyst_confirmed" : "analyst_refuted",
          },
        });
        if (res && res.report) S.hw.pipeline = res.report;
        hwRenderCross();
        toast(`地址空间状态已更新为 ${evidenceVerificationLabel(nextStatus)}`, "ok");
      } catch (err) { toast(err.message, "error"); }
      return;
    }
    const exportBtn = e.target.closest("[data-evidence-export]");
    if (exportBtn) {
      const kind = exportBtn.dataset.evidenceExport;
      try {
        if (kind === "sqlite") {
          const r = await api("/api/pipeline/evidence.sqlite", { method: "POST", body: {} });
          toast(`已导出 SQLite 证据库（${r.nodes} 节点 / ${r.edges} 边）：${r.path}`, "ok", 5500);
        } else {
          const r = await api("/api/pipeline/evidence.json", { method: "POST", body: {} });
          const blob = new Blob([JSON.stringify(r, null, 2)], { type: "application/json;charset=utf-8" });
          const url = URL.createObjectURL(blob);
          const a = document.createElement("a");
          a.href = url; a.download = "takeapart-evidence-graph.json"; a.click();
          setTimeout(() => URL.revokeObjectURL(url), 1000);
          toast("已导出版本化证据图 JSON (v1.1)", "ok");
        }
      } catch (err) { toast(err.message, "error"); }
      return;
    }
    const mmioViewBtn = e.target.closest("[data-mmio-view]");
    if (mmioViewBtn) {
      S.hw.mmioIndexView = mmioViewBtn.dataset.mmioView || "peripheral";
      hwRenderCross();
      return;
    }
    const evidence = e.target.closest("[data-evidence-node]");
    if (evidence) {
      const graph = S.hw.pipeline && S.hw.pipeline.evidence_graph;
      const node = graph && (graph.nodes || []).find((item) => String(item.evidence_id) === evidence.dataset.evidenceNode);
      if (node) await hwEvidenceSelect(node);
      return;
    }
    const edgeHit = e.target.closest("[data-evidence-edge-source]");
    if (edgeHit) {
      const graph = S.hw.pipeline && S.hw.pipeline.evidence_graph;
      const edge = graph && (graph.edges || []).find((item) =>
        String(item.source) === edgeHit.dataset.evidenceEdgeSource &&
        String(item.target) === edgeHit.dataset.evidenceEdgeTarget &&
        String(item.relation || "related") === edgeHit.dataset.evidenceEdgeRelation);
      if (edge) hwEvidenceSelectEdge(edge, edgeHit);
      return;
    }
    const pact = e.target.closest("[data-pipe-act]");
    if (pact) {
      const act = pact.dataset.pipeAct;
      const val = pact.dataset.pipeVal || "";
      if (act === "hw_comp" && val) { hwSelectComp(val); }
      else if (act === "hw_net" && val) { hwSelectNet(val); }
      else if (act === "hwmap" && window.taOpenMmioFiltered) { await window.taOpenMmioFiltered(val, "periphs"); }
      else if (act === "static_open" && val) { $("#filePath").value = val; await openFile(val); }
      else if (act === "static_goto" && val) { setWorkspace("static"); await gotoAddress(Number(val)); }
      else if (act === "model_open" && val && window.taOpenModelFloat) { window.taOpenModelFloat(val); }
      return;
    }
    const load = e.target.closest("[data-cross-load]");
    if (load) { hwCrossLoadFirmware(load); return; }
    const comp = e.target.closest("[data-audit-comp]") || e.target.closest("[data-hw-comp]");
    if (comp) {
      const name = comp.dataset.auditComp || comp.dataset.hwComp;
      if (name) hwSelectComp(name);
      return;
    }
    const net = e.target.closest("[data-audit-net]");
    if (net) hwSelectNet(net.dataset.auditNet);
  });
  $("#hwCross").addEventListener("change", (e) => {
    const control = e.target.closest("[data-evidence-filter]");
    if (!control) return;
    S.hw.evidenceFilter = { ...(S.hw.evidenceFilter || {}), [control.dataset.evidenceFilter]: control.value, expanded: false };
    hwRenderCross();
  });
  $("#hwCross").addEventListener("keydown", (e) => {
    const control = e.target.closest("[data-evidence-filter]");
    if (!control || e.key !== "Enter") return;
    S.hw.evidenceFilter = { ...(S.hw.evidenceFilter || {}), [control.dataset.evidenceFilter]: control.value, expanded: false };
    hwRenderCross();
  });
  const toolsBox = hwToolsBox();
  if (toolsBox) toolsBox.addEventListener("click", (e) => {
    const resume = e.target.closest("[data-session-resume]");
    if (resume) { hwResumeSession(resume.dataset.sessionResume); return; }
    const extension = e.target.closest("[data-extension-run]");
    if (extension) hwRunExtension(extension.dataset.extensionRun);
  });
  $("#hwTabs").addEventListener("click", (e) => {
    const b = e.target.closest("button[data-hwtab]");
    if (b) hwSetTab(b.dataset.hwtab);
  });
  $("#hwLayerFilter").addEventListener("input", debounce(hwRenderLayers));
  $("#hwCompFilter").addEventListener("input", debounce(hwRenderComps));
  $("#hwNetFilter").addEventListener("input", debounce(hwRenderNets));

  $("#hwLayers").addEventListener("change", (e) => {
    const cb = e.target.closest("input[data-hw-layercb]");
    if (!cb) return;
    const id = String(cb.dataset.hwLayercb);
    if (cb.checked) S.hw.hiddenLayers.delete(id);
    else S.hw.hiddenLayers.add(id);
    hwApplyLayerVisibility();
  });
  $("#hwLayers").addEventListener("click", (e) => {
    if (e.target.closest("input")) return;
    const row = e.target.closest("[data-hw-layer]");
    if (row) hwSelectLayer(Number(row.dataset.hwLayer));
  });
  $("#hwComps").addEventListener("click", (e) => {
    const row = e.target.closest("[data-hw-comp]");
    if (row) hwSelectComp(row.dataset.hwComp);
  });
  $("#hwNets").addEventListener("click", (e) => {
    const row = e.target.closest("[data-hw-net]");
    if (row) hwSelectNet(row.dataset.hwNet);
  });
  $("#hwMarks").addEventListener("click", (e) => {
    const delMark = e.target.closest("[data-hw-markdel]");
    if (delMark) { hwDeleteMark(Number(delMark.dataset.hwMarkdel)); return; }
    const delMeas = e.target.closest("[data-hw-measuredel]");
    if (delMeas) { hwDeleteMeasure(Number(delMeas.dataset.hwMeasuredel)); return; }
    const markRow = e.target.closest("[data-hw-mark]");
    if (markRow) { hwSelectMark(Number(markRow.dataset.hwMark)); return; }
    const measRow = e.target.closest("[data-hw-measure]");
    if (measRow) hwSelectMeasure(Number(measRow.dataset.hwMeasure));
  });
  $("#btnHwMarkClear").addEventListener("click", hwClearMarks);
  $("#btnHwAllLayers").addEventListener("click", () => {
    S.hw.hiddenLayers.clear();
    hwApplyLayerVisibility();
    hwRenderLayers();
  });
  $("#btnHwNoLayers").addEventListener("click", () => {
    const st = S.hw.state;
    if (!st) return;
    for (const l of st.layers || []) S.hw.hiddenLayers.add(String(l.id));
    hwApplyLayerVisibility();
    hwRenderLayers();
  });

  $("#btnHwPreview").addEventListener("click", () => { S.hw.mode = "preview"; hwShowMode(); });
  $("#btnHwVector").addEventListener("click", () => { S.hw.mode = "vector"; hwShowMode(); });
  $("#btnHwHiddenText").addEventListener("click", () => {
    S.hw.showHiddenText = !S.hw.showHiddenText;
    hwApplyTextVisibility();
  });
  $("#btnHwMark").addEventListener("click", () => hwSetTool("mark"));
  $("#btnHwMeasure").addEventListener("click", () => hwSetTool("measure"));
  $("#btnHwFit").addEventListener("click", () => { S.hw.zoom = 1; hwApplyZoom(); });
  $("#btnHwZoomIn").addEventListener("click", () => hwSetZoom(S.hw.zoom * 1.25));
  $("#btnHwZoomOut").addEventListener("click", () => hwSetZoom(S.hw.zoom / 1.25));
  $("#btnHwZoomReset").addEventListener("click", () => { S.hw.zoom = 1; hwApplyZoom(); });

  $("#hwStage").addEventListener("click", (e) => {
    if (!S.hw.state) return;
    const mk = e.target.closest("[data-hw-mark]");
    if (mk && mk.closest("svg")) { hwSelectMark(Number(mk.getAttribute("data-hw-mark"))); return; }
    if (S.hw.tool) {
      const b = hwClientToBoard(e);
      if (b) { hwToolClick(b); return; }
    }
    const comp = e.target.closest("[data-comp]");
    if (comp && comp.getAttribute("data-comp")) { hwSelectComp(comp.getAttribute("data-comp")); return; }
    const net = e.target.closest("[data-net]");
    if (net && net.getAttribute("data-net")) { hwSelectNet(net.getAttribute("data-net")); return; }
    hwClearSelection(false);
  });
  $("#hwStage").addEventListener("wheel", (e) => {
    if (!S.hw.state) return;
    if (e.ctrlKey) {
      e.preventDefault();
      hwSetZoom(S.hw.zoom * (e.deltaY < 0 ? 1.12 : 0.89));
      return;
    }
    if (e.shiftKey) {
      const stage = $("#hwStage");
      if (stage.scrollWidth > stage.clientWidth + 1) {
        e.preventDefault();
        const delta = Math.abs(e.deltaX) > Math.abs(e.deltaY) ? e.deltaX : e.deltaY;
        stage.scrollLeft += delta;
      }
    }
  }, { passive: false });
}

/* ============================ firmware scan ============================ */
function openFwScan() {
  const cur = ($("#filePath").value || "").trim();
  if (cur) $("#fwPath").value = cur;
  setWorkspace("firmware");
}
function fwSetBusy(task) {
  S.fwBusy = !!task;
  $("#btnFwGo").disabled = !!task;
  $("#btnFwDeep").disabled = !!task;
  $("#btnFwStrings").disabled = !!task;
  const hb = $("#btnFwHealth");
  if (hb) { hb.disabled = !!task; hb.textContent = task === "health" ? "体检中…" : "固件体检"; }
  const db = $("#btnFwDiff");
  if (db) db.disabled = !!task;
  const rb = $("#btnFwDiffRun");
  if (rb) { rb.disabled = !!task; rb.textContent = task === "diff" ? "对比中…" : "对比"; }
  const depth = $("#fwDepth");
  if (depth) depth.disabled = !!task;
  $("#btnFwGo").textContent = task === "scan" ? "扫描中…" : "扫描";
  $("#btnFwDeep").textContent = task === "deep" ? "深度扫描中…" : "深度扫描";
  $("#btnFwStrings").textContent = task === "strings" ? "提取中…" : "提取字符串";
}
const FW_TREE_CONTAINERS = new Set([
  "fip", "mbr", "gpt", "rkfw", "rkaf", "fit", "uimage", "android_sparse", "ubi", "squashfs",
  "ext", "cramfs", "romfs", "jffs2", "ubifs", "fat", "tar", "zip", "cpio", "ar",
]);

function fwHitActions(h, i, displaySize = Number(h.size) || 0) {
  const extra = [];
  if (h.kind === "uimage") extra.push(`<button class="ghost small" data-fw="${i}" data-act="uimage">头部</button>`);
  if (h.kind === "dtb") {
    extra.push(`<button class="ghost small" data-fw="${i}" data-act="dtb">设备树</button>`);
    extra.push(`<button class="ghost small" data-fw="${i}" data-act="dtb_inject" title="提取此 FDT 外设地址并一键注入 Ghidra 反编译与板图核对">注入映射</button>`);
  }
  if (["elf", "pe"].includes(h.kind)) extra.push(`<button class="ghost small" data-fw="${i}" data-act="open">载入</button>`);
  const tag = h.src === "binwalk" ? `<span class="fwtag" title="binwalk 魔数库命中">BW</span>` : "";
  const validation = fwHitValidation(h);
  const validationTag = `<span class="fwtag fw-validation-${validation.kind}" title="${esc(validation.title)}">${esc(validation.label)}</span>`;
  const extractButton = h.synthetic ? "" : `<button class="ghost small" data-fw="${i}" data-act="extract">${h.kind === "rar" ? "切片" : "提取"}</button>`;
  return `<span class="mono" title="原始偏移">${hx(h.offset)}</span>
      <span title="${esc(h.title || "")}">${tag}${validationTag}${esc(h.label)}</span>
      <span class="dim">${displaySize ? fmtSize(displaySize) : "-"}</span>
      <span class="fwbtns">
        ${extractButton}
        ${extra.join("")}
      </span>`;
}

function fwHitValidation(h) {
  const item = h || {};
  if (typeof item.hcrc_ok === "boolean" || typeof item.dcrc_ok === "boolean") {
    const checks = [item.hcrc_ok, item.dcrc_ok].filter((value) => typeof value === "boolean");
    const ok = checks.length > 0 && checks.every(Boolean);
    return ok ? { kind: "ok", label: "校验通过", title: "已提供的头部/数据校验均通过" }
      : { kind: "err", label: "校验失败", title: "已提供的头部或数据校验未通过" };
  }
  const status = String(item.validation_status || item.check_status || "").toLowerCase();
  if (["ok", "valid", "passed", "通过"].includes(status)) return { kind: "ok", label: "校验通过", title: "解析器报告该节点校验通过" };
  if (["bad", "invalid", "failed", "失败"].includes(status)) return { kind: "err", label: "校验失败", title: "解析器报告该节点校验失败" };
  return { kind: "gray", label: "未校验", title: "当前扫描结果没有可用的校验字段，不能据此判断内容完整性" };
}

function fwHitRow(h, i, child = false, displaySize = Number(h.size) || 0, parent = null) {
  const parentHint = parent && parent.hit
    ? `<span class="dim fw-parent-source" title="父级容器来源">父级 ${esc(parent.hit.label || parent.hit.kind || "容器")} @ ${esc(hx(parent.offset))}</span>`
    : "";
  return `<div class="fwrow${child ? " fw-tree-row" : ""}">${fwHitActions(h, i, displaySize)}${parentHint}</div>`;
}

function fwBuildHitTree(hits, fileSize) {
  const rows = hits.map((hit, index) => ({
    hit, index, children: [], parent: null,
    offset: Math.max(0, Number(hit.offset) || 0),
    size: Math.max(0, Number(hit.size) || 0),
    displaySize: Math.max(0, Number(hit.size) || 0),
  })).sort((a, b) => a.offset - b.offset || a.index - b.index);
  // A hit can be nested in the smallest containing structural hit. Bounds are
  // derived from the scanner's declared size and clipped to the source file.
  for (const row of rows) {
    if (!FW_TREE_CONTAINERS.has(String(row.hit.kind || "").toLowerCase())) continue;
    // Some valid headers do not carry a declared length. Treat the remaining
    // source window as a display-only parent range so RKAF/FIT/UBI still form
    // a useful tree. Extraction continues to use the original hit size.
    if (!row.size && Number(fileSize) > row.offset) {
      row.displaySize = Number(fileSize) - row.offset;
      row.end = Number(fileSize);
    } else if (row.size) {
      row.end = Math.min(Math.max(row.offset, Number(fileSize) || row.offset + row.size), row.offset + row.size);
    }
  }
  for (const row of rows) {
    // Container extractors can provide an authoritative parent range. Prefer
    // it over geometric inference when the same image has overlapping
    // structural spans, while retaining the old interval fallback for scan
    // results that do not carry metadata.
    const hint = row.hit && row.hit.parent;
    if (hint && typeof hint === "object") {
      const hintOffset = Number(hint.offset);
      const hintSize = Number(hint.size);
      const hintKind = String(hint.kind || "").toLowerCase();
      const explicit = rows
        .filter((candidate) => {
          if (candidate === row || candidate.offset !== hintOffset) return false;
          if (hintKind && String(candidate.hit.kind || "").toLowerCase() !== hintKind) return false;
          return !Number.isFinite(hintSize) || hintSize <= 0
            || candidate.size === hintSize || candidate.displaySize === hintSize;
        })
        .sort((a, b) => a.index - b.index)[0];
      if (explicit) {
        row.parent = explicit;
        explicit.children.push(row);
        continue;
      }
    }
    let parent = null;
    for (const candidate of rows) {
      if (candidate === row || !candidate.end || candidate.offset >= row.offset || candidate.end <= row.offset) continue;
      if (!parent || (candidate.end - candidate.offset) < (parent.end - parent.offset)) parent = candidate;
    }
    if (parent) { row.parent = parent; parent.children.push(row); }
  }
  const roots = rows.filter((row) => !row.parent);
  const render = (row, depth = 0) => {
    const inner = row.children
      .filter((child) => depth < 4)
      .map((child) => render(child, depth + 1)).join("");
    const body = fwHitRow(row.hit, row.index, depth > 0, row.displaySize, row.parent);
    const kind = String(row.hit.kind || "容器").toLowerCase();
    if (depth >= 4 || (!row.children.length && !FW_TREE_CONTAINERS.has(kind))) return body;
    return `<details class="fw-tree-node" open><summary><span class="fw-tree-kind">${esc(kind.toUpperCase())}</span> ${esc(row.hit.label || "结构容器")} <span class="dim">偏移 ${hx(row.hit.offset)} · ${row.displaySize ? fmtSize(row.displaySize) : "-"}</span></summary><div class="fw-tree-body">${body}${inner}</div></details>`;
  };
  return roots.map((row) => render(row)).join("");
}

function fwMergeExtractedImages(parentHit, images) {
  if (!Array.isArray(images) || !images.length) return 0;
  const existing = new Set((S.fwHits || []).map((hit) => [
    Number(hit.offset) || 0, Number(hit.size) || 0, String(hit.label || hit.name || ""),
  ].join("|")));
  let added = 0;
  for (const item of images) {
    if (!item || typeof item !== "object") continue;
    const offset = Number(item.offset);
    const size = Number(item.size);
    if (!Number.isFinite(offset) || offset < 0 || !Number.isFinite(size) || size < 0) continue;
    const label = String(item.name || item.label || "子镜像").slice(0, 240);
    const key = [offset, size, label].join("|");
    if (existing.has(key)) continue;
    const parent = (item.parent && typeof item.parent === "object")
      ? item.parent
      : { kind: parentHit && parentHit.kind, offset: parentHit && parentHit.offset,
          size: parentHit && parentHit.size };
    S.fwHits.push({
      offset, size, label, kind: "partition", src: "container", synthetic: true,
      parent, title: item.path || label,
      validation_status: item.validation_status, validation: item.validation,
      source_range: item.source_range, next_scan: item.next_scan, path: item.path,
    });
    existing.add(key);
    added++;
  }
  if (added) {
    S.fwHits.sort((a, b) => (Number(a.offset) || 0) - (Number(b.offset) || 0)
      || String(a.kind || "").localeCompare(String(b.kind || "")));
  }
  return added;
}

function fwRenderHits() {
  const hits = S.fwHits || [];
  const tree = fwBuildHitTree(hits, S.fwScanSize || 0);
  $("#fwResults").innerHTML = tree || hits.map((h, i) => {
    return fwHitRow(h, i);
  }).join("") || `<div class="panehint">未发现已知固件特征</div>`;
}
async function runFwScan() {
  if (S.fwBusy) return;
  const path = $("#fwPath").value.trim().replace(/^"|"$/g, "");
  if (!path) { toast("请输入固件路径", "error"); return; }
  fwSetBusy("scan");
  $("#fwSummary").textContent = "扫描中…";
  $("#fwResults").innerHTML = "";
  try {
    const r = await api("/api/fw/scan", { method: "POST", body: { path } });
    S.fwPath = r.path;
    if (S.fwDirSrc && S.fwDirSrc !== r.path) S.fwLastDir = "";
    S.fwHitsPath = r.path;
    S.fwHits = r.hits || [];
    S.fwScanSize = Number(r.file_size) || 0;
    const flags = [];
    if (r.truncated) flags.push(`仅扫描前 ${fmtSize(r.scanned)}`);
    if (r.hit_truncated) flags.push("命中过多，已截断");
    if (r.hit_count && r.hit_count > r.hits.length) flags.push(`结构命中优先（原始 ${r.hit_count}）`);
    if (r.suspected_encrypted) flags.push("疑似加密或高度压缩");
    $("#fwSummary").textContent =
      `${fmtSize(r.file_size)} · 熵 ${r.entropy} · ${r.hits.length} 个特征` +
      (flags.length ? " · " + flags.join("；") : "");
    fwRenderHits();
    fwSetText(r.notice || "", r.notice ? "扫描提示" : r.hits.length
      ? "点击结果行的“提取 / 头部 / 设备树 / 载入”查看详情，或点右上“提取字符串”"
      : "未发现已知特征；可试“深度扫描”（binwalk 魔数库）或“提取字符串”");
  } catch (e) {
    $("#fwSummary").textContent = "";
    toast(e.message, "error", 6000);
  } finally {
    fwSetBusy("");
  }
}
async function runFwDeep() {
  if (S.fwBusy) return;
  const path = $("#fwPath").value.trim().replace(/^"|"$/g, "");
  if (!path) { toast("请输入固件路径", "error"); return; }
  const depthSel = $("#fwDepth");
  const depth = Math.max(0, Number(depthSel && depthSel.value) || 0);
  fwSetBusy("deep");
  $("#fwSummary").textContent = "深度扫描中…（binwalk 魔数库）";
  try {
    const r = await api("/api/fw/deep", {
      method: "POST", body: { path, offset: 0, size: depth, max_hits: 400 },
    });
    S.fwPath = r.path;
    S.fwScanSize = Number(r.file_size) || 0;
    if (S.fwDirSrc && S.fwDirSrc !== r.path) S.fwLastDir = "";
    if (S.fwHitsPath !== r.path) {
      S.fwHits = [];
      S.fwHitsPath = r.path;
    }
    const index = new Map(S.fwHits.map((h, i) => [`${h.offset}:${h.kind}`, i]));
    let added = 0, enriched = 0;
    for (const h of (r.hits || [])) {
      const k = `${h.offset}:${h.kind}`;
      const i = index.get(k);
      if (i !== undefined) {
        const cur = S.fwHits[i];
        let changed = false;
        if (h.src === "binwalk" && cur.src !== "binwalk") { cur.src = "binwalk"; changed = true; }
        if (!cur.size && h.size) { cur.size = h.size; changed = true; }
        if (h.label && h.label !== cur.label && !cur.title) { cur.title = h.label; changed = true; }
        if (changed) enriched++;
        continue;
      }
      index.set(k, S.fwHits.length);
      S.fwHits.push(h);
      added++;
    }
    S.fwHits.sort((a, b) => a.offset - b.offset || String(a.kind).localeCompare(String(b.kind)));
    fwRenderHits();
    const flags = [`新增 ${added} 个`];
    if (enriched) flags.push(`补全 ${enriched} 个`);
    if (r.cached) flags.push("缓存命中");
    if (r.truncated) flags.push(`仅扫描 ${fmtSize(r.scanned)}`);
    if (r.hit_truncated) flags.push("命中过多，已截断");
    if (r.suspected_encrypted) flags.push("疑似加密或高度压缩");
    $("#fwSummary").textContent =
      `${fmtSize(r.file_size)} · 深度扫描 ${fmtSize(r.scanned_bytes)} · ` +
      `${r.engine}（${r.signatures} 签名）· ${r.elapsed}s · ${flags.join(" · ")}`;
    fwSetText(r.notice || "", r.notice ? "扫描提示" : "BW 标记为 binwalk 深度扫描命中；点“提取”可解包 tar/zip/cpio 或剥出压缩负载");
  } catch (e) {
    $("#fwSummary").textContent = "";
    toast(e.message, "error", 7000);
  } finally {
    fwSetBusy("");
  }
}
async function fwExtract(h, source = S.fwPath) {
  if (S.fwBusy) return null;
  let checking = false;
  fwSetBusy("extract");
  try {
    const keyPath = h && String(h.kind || "").toLowerCase() === "ubifs"
      ? (($("#fwKeyPath") && $("#fwKeyPath").value.trim()) || "")
      : "";
    const body = { path: source, offset: h.offset, kind: h.kind, size: h.size || 0 };
    if (keyPath) body.key_path = keyPath;
    const r = await api("/api/fw/extract", {
      method: "POST",
      body,
    });
    const what = r.dir
      ? `已解包 ${r.files} 个文件，共 ${fmtSize(r.size)}`
      : `已提取 ${fmtSize(r.size)}`;
    const extra = r.note ? `（${r.note}）` : "";
    if (r.truncated) fwSetText(r.note + "\n" + r.path, "提取不完整");
    else if (r.kind === "rar") fwSetText(r.note + "\n" + r.path, "RAR 原始切片 · 未解包");
    toast(`${r.truncated ? "提取不完整" : what}${extra} → ${r.path}`, r.truncated ? "error" : "ok", 8000);
    if (r.inner_kind === "tar") {
      fwSetText(r.path, "已识别内层 TAR 归档");
      const unpack = document.createElement("button");
      unpack.className = "ghost small";
      unpack.textContent = "继续解包 TAR 并体检";
      unpack.onclick = () => fwExtract({offset: 0, kind: "tar", size: r.size}, r.path);
      $("#fwText").append(document.createElement("br"), unpack);
    } else if (r.images?.length) {
      const addedChildren = fwMergeExtractedImages(h, r.images);
      if (addedChildren) fwRenderHits();
      fwSetText("", "选择子镜像继续扫描 · " + r.path);
      const box = $("#fwText");
      for (const item of r.images) {
        const row = document.createElement("div");
        const button = document.createElement("button");
        button.className = "ghost small";
        button.textContent = "继续扫描";
        button.onclick = () => {
          if (S.fwBusy) return;
          $("#fwPath").value = item.path;
          runFwScan();
        };
        const validation = fwHitValidation(item);
        const detail = document.createElement("span");
        detail.className = "dim fw-child-meta";
        detail.textContent = "  " + item.name + " · " + fmtSize(item.size)
          + " · " + validation.label + " · 原始偏移 " + hx(item.offset);
        row.append(button, detail);
        box.append(row);
      }
      S.fwText = r.images.map(item => item.path).join("\n");
    } else if (r.dir) {
      fwSetBusy("");
      S.fwLastDir = r.path;
      S.fwDirSrc = S.fwPath || $("#fwPath").value.trim();
      checking = true;
      fwRunHealth(r.path);
    }
    return r;
  } catch (e) {
    toast(e.message, "error", 7000);
    return null;
  } finally {
    if (!checking) fwSetBusy("");
  }
}
async function fwRunHealth(dir, reveal) {
  if (S.fwBusy) return null;
  const input = ($("#fwPath").value || "").trim().replace(/^"|"$/g, "");
  const target = (dir || S.fwLastDir || input || "").replace(/^"|"$/g, "");
  if (!target) { toast("请先提取固件（tar/zip/cpio 等），或填入解包后的根文件系统目录", "error"); return null; }
  const rb = $("#btnFwReveal");
  if (rb) rb.classList.add("hidden");
  fwSetBusy("health");
  $("#fwTextInfo").textContent = reveal ? "固件体检中（展开明文）…" : "固件体检中…";
  try {
    const r = await api("/api/fw/health", { method: "POST", body: { path: target, reveal: !!reveal } });
    S.fwLastDir = r.root || target;
    S.fwHealthTarget = S.fwLastDir;
    if (!S.fwDirSrc) S.fwDirSrc = S.fwPath || "";
    if (rb) rb.classList.toggle("hidden", !r.credentials_masked);
    const extra = r.reveal ? " · 明文已展开" : (r.credentials_masked ? " · 凭据已打码" : "");
    fwSetText(r.text || "", `体检 · ${r.files} 文件 · 高危 ${r.summary.high} / 中危 ${r.summary.medium} / 低危 ${r.summary.low} / 提示 ${r.summary.info}${extra}`, true);
    const mbar = $("#fwModelBar");
    if (mbar) {
      const ams = r.ai_models || [];
      if (ams.length) {
        mbar.classList.remove("hidden");
        mbar.innerHTML = `<span class="dim small">端侧 AI 模型（${ams.length}）：</span>` + ams.map((am) =>
          `<button class="ghost small" data-open-model-win="${esc(am.path)}">↗ 检视 ${esc(am.rel || am.name || "模型")} (${esc((am.format || "").toUpperCase())})</button>`
        ).join("");
      } else {
        mbar.classList.add("hidden");
        mbar.innerHTML = "";
      }
    }
    toast(`体检完成：高危 ${r.summary.high} · 中危 ${r.summary.medium} · 低危 ${r.summary.low}（详情见右侧）`,
      r.summary.high ? "error" : "ok", 8000);
    return r;
  } catch (e) {
    $("#fwTextInfo").textContent = "";
    toast(e.message, "error", 7000);
    return null;
  } finally {
    fwSetBusy("");
  }
}
async function fwRevealCreds() {
  const target = S.fwHealthTarget || S.fwLastDir || "";
  if (!target) return;
  if (!confirm("展开硬编码凭据的明文？明文会显示在右侧详情中，可能被截图、复制或随报告外发。")) return;
  await fwRunHealth(target, true);
}
function fwSetText(text, info, keepReveal) {
  S.fwText = text || "";
  const box = $("#fwText");
  box.textContent = S.fwText;
  box.scrollTop = 0;
  $("#fwTextInfo").textContent = info || "";
  if (!keepReveal) {
    const rb = $("#btnFwReveal");
    if (rb) rb.classList.add("hidden");
    const mbar = $("#fwModelBar");
    if (mbar) { mbar.classList.add("hidden"); mbar.innerHTML = ""; }
  }
}
async function fwShowUimage(h) {
  try {
    const r = await api("/api/fw/uimage", { method: "POST", body: { path: S.fwPath, offset: h.offset } });
    const ok = (v) => v === true ? "✔ 通过" : v === false ? "✘ 不匹配" : "未校验";
    const lines = [
      `uImage @ 0x${h.offset.toString(16)}`,
      `名称: ${r.name || "(未命名)"}`,
      `系统: ${r.os}    架构: ${r.arch}`,
      `类型: ${r.type}    压缩: ${r.comp}`,
      `装载地址: 0x${r.load.toString(16)}    入口地址: 0x${r.entry.toString(16)}`,
      `数据大小: ${fmtSize(r.size)}（文件内可用 ${fmtSize(r.data_available)}）`,
      `创建时间: ${r.time || "-"}`,
      `头部 CRC: ${r.hcrc}  ${ok(r.hcrc_ok)}`,
      `数据 CRC: ${r.dcrc}  ${ok(r.dcrc_ok)}`,
      "",
      "提示: 用“提取”可剥出 uImage 负载；若为压缩内核，可在提取后按 gzip/xz 等再次扫描。",
    ];
    fwSetText(lines.join("\n"), `uImage · ${r.type}`);
  } catch (e) { toast(e.message, "error", 6000); }
}
async function fwShowDtb(h) {
  try {
    const r = await api("/api/fw/dtb", { method: "POST", body: { path: S.fwPath, offset: h.offset } });
    fwSetText(r.text, `设备树 · ${r.lines} 行 · ${fmtSize(r.size)}`);
  } catch (e) { toast(e.message, "error", 6000); }
}
async function fwShowStrings() {
  if (S.fwBusy) return;
  const path = ($("#fwPath").value.trim() || S.fwPath || "").replace(/^"|"$/g, "");
  if (!path) { toast("请输入固件路径", "error"); return; }
  fwSetBusy("strings");
  $("#fwTextInfo").textContent = "提取字符串…";
  try {
    const r = await api("/api/fw/strings", {
      method: "POST", body: { path, offset: 0, size: 0, min_len: 4, max: 3000 },
    });
    const text = (r.strings || []).map((s) => `0x${s.offset.toString(16).padStart(8, "0")}  [${s.enc}]  ${s.text}`).join("\n");
    fwSetText(text, `字符串 ${r.strings.length} 条 · 扫描 ${fmtSize(r.scanned)}${r.truncated ? " · 已截断" : ""}`);
  } catch (e) {
    $("#fwTextInfo").textContent = "";
    toast(e.message, "error", 6000);
  } finally {
    fwSetBusy("");
  }
}
async function fwSaveText() {
  if (!S.fwText) { toast("当前没有可导出的详情文本", "error"); return; }
  const base = basename(S.fwPath || $("#fwPath").value || "firmware").replace(/[^\w.-]/g, "_");
  try {
    const r = await api("/api/export", { method: "POST", body: { name: base + "_detail.txt", text: S.fwText } });
    toast(`已导出 → ${r.path}`, "ok", 7000);
  } catch (e) { toast(e.message, "error"); }
}
function fwToggleDiff() {
  const bar = $("#fwDiffBar");
  bar.classList.toggle("hidden");
  if (!bar.classList.contains("hidden")) {
    if (!$("#fwDiffA").value) $("#fwDiffA").value = S.fwLastDir || "";
    $("#fwDiffB").focus();
  }
}
async function fwRunDiff() {
  if (S.fwBusy) return;
  const a = ($("#fwDiffA").value || "").trim().replace(/^"|"$/g, "");
  const b = ($("#fwDiffB").value || "").trim().replace(/^"|"$/g, "");
  if (!a || !b) { toast("请填写旧版本与新版本两个解包目录", "error"); return; }
  fwSetBusy("diff");
  $("#fwTextInfo").textContent = "版本对比中…";
  try {
    const r = await api("/api/fw/diff", { method: "POST", body: { path_a: a, path_b: b } });
    const s = r.summary || {};
    const extra = [];
    if (s.suid_changed) extra.push(`SUID/SGID 变化 ${s.suid_changed}`);
    if (r.truncated) extra.push("结果已截断");
    fwSetText(r.text || "",
      `版本对比 · 新增 ${s.added || 0} · 删除 ${s.removed || 0} · 修改 ${s.changed || 0} · ` +
      `重命名 ${s.renamed || 0}` + (extra.length ? " · " + extra.join(" · ") : ""));
    toast(`对比完成：新增 ${s.added || 0} · 删除 ${s.removed || 0} · 修改 ${s.changed || 0}`,
      s.changed || s.removed ? "ok" : "", 7000);
  } catch (e) {
    $("#fwTextInfo").textContent = "";
    toast(e.message, "error", 7000);
  } finally {
    fwSetBusy("");
  }
}

/* ============================ attach process ============================ */
let procs = [];
let procRequestSeq = 0;
async function openAttach() {
  const requestSeq = ++procRequestSeq;
  openModal("attachModal");
  $("#procFilter").value = "";
  await loadProcs(requestSeq);
}
async function loadProcs(requestSeq = ++procRequestSeq) {
  $("#procList").innerHTML = `<div class="panehint">读取进程列表…</div>`;
  try {
    const r = await api("/api/proc/list");
    if (requestSeq !== procRequestSeq || $("#attachModal").classList.contains("hidden")) return;
    procs = r.processes || [];
    renderProcs();
  } catch (e) {
    if (requestSeq !== procRequestSeq || $("#attachModal").classList.contains("hidden")) return;
    $("#procList").innerHTML = `<div class="panehint">${esc(e.message)}</div>`;
  }
}
function renderProcs() {
  const f = $("#procFilter").value.trim().toLowerCase();
  const arr = procs.filter((p) => !f || p.name.toLowerCase().includes(f) || String(p.pid).includes(f));
  $("#procList").innerHTML = arr.slice(0, 1000).map((p) => `
    <div class="bitem proc-item" data-pid="${p.pid}" title="附加到 ${esc(p.name)} (${p.pid})">
      <span class="bname">${esc(p.name)}</span><span class="ppid">${p.pid}</span>
    </div>`).join("") || `<div class="panehint">没有匹配的进程</div>`;
}

/* ============================ analysis agent ============================ */
const AG_QUICK_PROMPTS = {
  overview: "先快速了解这个程序：架构、保护属性、可疑导入、候选校验函数和关注字符串，再给出下一步建议。",
  verify: "定位负责校验/注册/口令的函数，反编译它，用证据（地址+代码片段）解释关键逻辑，并说明怎样满足校验条件。",
  pwn: "评估这个目标的利用面：检查危险导入、可疑字符串、可执行段和可用 gadget，给出漏洞利用 / pwn 路线。",
  debug: "结合当前调试状态解释程序停在哪里、关键寄存器和栈帧是什么含义，并给出下一步断点或步进验证计划。",
  chain: "结合当前板图、设备树/SVD、固件或解包目录、静态目标和端侧模型，调用 full_chain_audit 建立四层证据链。先列出缺失层，再给出带文件路径、器件位号、设备树节点、函数地址或模型名的可验证结论。不要把推测写成事实。",
  report: "把目前的分析结论整理成中文报告，用 save_report 保存到报告目录，文件名以目标名开头。",
};
const AG_TOOL_LABEL = {
  recon: "总体侦察", list_functions: "函数列表", decompile: "反编译", disasm: "反汇编",
  pseudo: "伪 C", xrefs: "交叉引用", relations: "调用关系", strings_search: "字符串搜索",
  imports_info: "导入表", segments_info: "段信息", read_hex: "读字节", search_bytes: "字节搜索",
  find_gadgets: "ROP gadget", dbg_status: "调试状态", dbg_eval: "表达式求值", dbg_mem: "读内存",
  dbg_break: "断点", dbg_run: "运行", dbg_continue: "继续", dbg_step: "单步",
  dbg_mem_write: "写内存", rename_symbol: "重命名", add_comment: "注释", patch_bytes: "字节补丁",
  hw_open: "打开硬件", hw_info: "板卡概况", hw_components: "PCB 元件", hw_nets: "PCB 网络",
  hw_layers: "PCB 图层", hw_query: "PCB 图元查询", hw_debug: "硬件接口识别", hw_audit: "原理图审查",
  hw_locate: "板图交叉定位", cross_analyze: "软硬联动", hw_threat: "硬件威胁假设", full_chain_audit: "四层全链路审计",
  fw_scan: "固件扫描", fw_deep: "固件深度扫描", fw_health: "固件体检", fw_diff: "固件差分",
  mmio_xrefs: "外设 MMIO 引用", hwmap_load: "加载设备树/SVD", hwmap_info: "设备树/SVD 映射",
  model_open: "打开模型", model_info: "模型概况", model_tensors: "模型张量", model_security: "模型安全审计",
  mcp_status: "MCP 状态", mcp_tools: "MCP 工具", mcp_call: "调用 MCP",
  save_report: "保存报告",
};
function agToolLabel(name) { return AG_TOOL_LABEL[name] || name || "?"; }
const AG_PRESETS = {
  deepseek: { base: "https://api.deepseek.com/v1", model: "deepseek-chat",
    help: "DeepSeek：platform.deepseek.com → API keys 创建，复制 sk- 开头的 Key。" },
  dashscope: { base: "https://dashscope.aliyuncs.com/compatible-mode/v1", model: "qwen-plus",
    help: "通义千问：bailian.console.aliyun.com 开通百炼后创建 API Key。" },
  kimi: { base: "https://api.moonshot.cn/v1", model: "kimi-latest",
    help: "Kimi：platform.moonshot.cn → API Key 管理 创建。" },
  zhipu: { base: "https://open.bigmodel.cn/api/paas/v4", model: "glm-4-flash",
    help: "智谱：open.bigmodel.cn → API Keys 创建（glm-4-flash 有免费额度）。" },
  openai: { base: "https://api.openai.com/v1", model: "gpt-4o-mini",
    help: "OpenAI：platform.openai.com → API keys 创建（需要能直连）。" },
  ollama: { base: "http://127.0.0.1:11434/v1", model: "qwen2.5-coder:7b",
    keyPlaceholder: "本地 Ollama 不需要 API Key，可留空（只保存在本机 data/config.json）",
    help: "本地 Ollama：先 ollama serve，再 ollama pull qwen2.5-coder:7b；接口走 OpenAI 兼容模式，全程不出本机。" },
  lmstudio: { base: "http://127.0.0.1:1234/v1", model: "qwen2.5-coder-7b-instruct",
    keyPlaceholder: "本地 LM Studio 不需要 API Key，可留空（只保存在本机 data/config.json）",
    help: "本地 LM Studio：在 Developer 标签启动本地服务器（默认 1234 端口），加载任意模型即可；全程不出本机。" },
  custom: { help: "任何 OpenAI 兼容接口：base_url 填到 /v1（或 /v4），模型名按服务商文档填。本机地址（127.0.0.1 / localhost）可不填 API Key。" },
};

const AG_MAX_NODES = 300;  // 对话区最多保留的事件节点数，长时间使用不会无限堆积 DOM
const AG_EMPTY_HTML = `<div class="agempty">
  <h2>分析助手</h2>
  <p>这是 TakeApart 自带的逆向 / pwn 助手：像人一样<b>分步调用工具</b>——反汇编、反编译、交叉引用、gadget 扫描、GDB 调试、补丁——每条结论都要求给出地址或数据证据。</p>
  <p>要接入自己的大模型：点下面的按钮（或右上角 <b>大脑设置</b>）→ 选择云端或本机 OpenAI 兼容服务 → 粘贴 API Key（本机服务可留空）→ <b>测试连接</b> → 保存。Key 用 Windows DPAPI 加密后只保存在本机 <code>data/config.json</code>，不会上传。</p>
  <div class="agcta"><button class="small" data-agsettings>填写 API Key / 选择模型</button>
  <span class="dim small">支持 DeepSeek / 通义 / Kimi / 智谱 / OpenAI，以及用户自建 Ollama / LM Studio 兼容服务</span></div>
  <p>不配置大模型也能用：点右上角 <b>快速剖析</b>，直接跑内置的确定性流程，生成保护属性 / 候选函数 / 危险导入报告。</p>
  <p>写操作（补丁、内存写、断点、运行、重命名）默认需要你在右侧确认。</p>
</div>`;

function agIsLocalEndpoint(base) {
  try {
    const host = new URL(String(base || "")).hostname.toLowerCase();
    return host === "localhost" || host === "::1" || host.startsWith("127.");
  } catch (_) {
    return false;
  }
}

function agCtxText() {
  if (window.taRemoteCtxText && document.body.dataset.popup === "agent") {
    const rc = window.taRemoteCtxText();
    if (rc) return rc;
  }
  const bits = [];
  if (S.meta) bits.push(`${basename(S.meta.path)} · ${S.meta.proc || "?"}/${S.meta.bits || "?"} 位`);
  if (S.hw && S.hw.state) {
    let hb = `板图 ${S.hw.state.name || ""}`;
    if (S.hw.activeComp) hb += `[${S.hw.activeComp}]`;
    else if (S.hw.activeNet) hb += `[${S.hw.activeNet}]`;
    bits.push(hb);
  }
  if (!bits.length) bits.push("未打开目标（可打开二进制 / 板图 / 固件 / 模型）");
  if (S.debug && S.debug.active) bits.push(`调试 ${S.debug.stopped ? "暂停中" : "运行中"}`);
  if (S.curEA) bits.push(`选中 ${hx(S.curEA)}`);
  return bits.join(" · ");
}

function agPlain(escaped) {
  return escaped.split("\n").map((line) => {
    const h = /^(#{1,3})\s+(.*)$/.exec(line);
    if (h) return `<span class="agmh${h[1].length}">${h[2]}</span>`;
    if (/^[-*]\s+/.test(line)) line = line.replace(/^[-*]\s+/, "• ");
    return line.replace(/\*\*([^*\n]+)\*\*/g, "<b>$1</b>")
      .replace(/`([^`\n]+)`/g, "<code>$1</code>")
      .replace(/\b0x[0-9a-fA-F]{4,16}\b/g, '<span class="agaddr" data-ag-addr="$&" title="点击在静态/调试视图定位该地址">$&</span>');
  }).join("\n");
}

function agRich(text) {
  const raw = String(text ?? "");
  const re = /```([^\n`]*)\n?([\s\S]*?)```/g;
  let out = "", last = 0, m;
  while ((m = re.exec(raw)) !== null) {
    out += agPlain(esc(raw.slice(last, m.index)));
    out += `<pre class="agcode">${esc(m[2])}</pre>`;
    last = re.lastIndex;
  }
  out += agPlain(esc(raw.slice(last)));
  return out;
}

function agClearChat(showHint = true) {
  $("#agChat").innerHTML = showHint ? AG_EMPTY_HTML : "";
}

function agAppend(ev) {
  const box = $("#agChat");
  const empty = box.querySelector(".agempty");
  if (empty) empty.remove();
  const atBottom = box.scrollTop + box.clientHeight >= box.scrollHeight - 48;
  if (ev.kind === "tool") {
    const details = document.createElement("details");
    details.className = "agtool";
    if (!ev.ok && !ev.denied) details.open = true;
    const args = ev.args && Object.keys(ev.args).length ? JSON.stringify(ev.args) : "";
    const shortArgs = args.length > 90 ? args.slice(0, 90) + "…" : args;
    const status = ev.denied
      ? '<span class="agtdeny">已拒绝</span>'
      : `<span class="${ev.ok ? "agtok" : "agterr"}">${ev.ok ? "成功" : "失败"}</span>`;
    details.innerHTML = `
      <summary>
        <span class="agtn">${esc(agToolLabel(ev.name))}</span>
        <span class="agtcmd">${esc(ev.name || "")}</span>
        ${shortArgs ? `<span class="agtd">${esc(shortArgs)}</span>` : ""}
        <span class="grow"></span>
        <span class="agtd">${esc(ev.dur != null ? ev.dur + "s" : "")}</span>
        ${status}
      </summary>
      <div class="agtbody">
        ${args ? `<div class="agsec">参数</div><pre>${esc(JSON.stringify(ev.args, null, 1))}</pre>` : ""}
        <div class="agsec">结果</div>
        <pre>${esc(ev.text || "")}</pre>
      </div>`;
    box.appendChild(details);
  } else {
    const who = { user: "你", assistant: ev.source === "quick" ? "快速剖析" : "助手", error: "错误", note: "系统" }[ev.kind] || ev.kind;
    const el = document.createElement("div");
    el.className = "agmsg " + (ev.kind || "note");
    const body = ev.kind === "assistant" ? agRich(ev.text || "") : esc(ev.text || "");
    el.innerHTML = `<div class="agwho">${esc(who)}${ev.ts ? " · " + esc(ev.ts) : ""}</div>
      <div class="agbubble">${body}</div>`;
    box.appendChild(el);
  }
  if (atBottom || ev.kind === "user") box.scrollTop = box.scrollHeight;
  while (box.children.length > AG_MAX_NODES) box.firstElementChild.remove();
}

function renderAgentBrain(b) {
  if (!b) return;
  S.agent.brain = b;
  const chip = $("#agBrain");
  let cls = "chip ", txt = "未配置";
  if (b.provider === "mock") { cls += "busy"; txt = "模拟后端"; }
  else if (b.configured) { cls += "ok"; txt = b.provider === "cli" ? "CLI 大脑" : "API 大脑"; }
  else cls += "err";
  chip.className = cls;
  chip.textContent = txt;
  chip.title = b.configured ? "点击修改大脑设置" : "点击配置大脑";
  $("#agBrainText").textContent = b.configured ? b.label : (b.hint || "");
}

function agInfoRow(k, v) {
  return `<div class="agi"><span class="k">${esc(k)}</span><span class="v">${esc(v)}</span></div>`;
}

function renderAgentInfo(st) {
  const c = st.config || {};
  const brain = st.brain || {};
  const modelPath = window.mdlState && window.mdlState().path;
  const targetPath = (S.meta && S.meta.path) ||
    (S.hw.state && S.hw.state.path) || modelPath || S.fwLastDir || S.fwPath || "";
  const target = targetPath ? basename(targetPath) : "未打开";
  let stateTxt = st.running ? `执行中 · 第 ${st.steps || 1} 步` : "空闲";
  if (st.pending) stateTxt = "等待你确认操作";
  $("#agInfo").innerHTML = [
    agInfoRow("目标", target),
    agInfoRow("大脑", brain.label || "?"),
    agInfoRow("状态", stateTxt),
    agInfoRow("写操作", c.confirm_writes ? "需要确认" : "自动执行"),
    agInfoRow("远程上下文", c.share_full_results ? "允许完整结果" : "仅发送证据摘要"),
    agInfoRow("步数上限", String(c.max_steps || "?")),
  ].join("");
  if (!st.has_static && !st.has_hardware && !st.has_model && !st.has_firmware) {
    $("#agInfo").innerHTML += `<div class="agi"><span class="k">提示</span><span class="v" style="color:var(--orange)">先打开二进制、板图或模型目标，工具才有对象可分析</span></div>`;
  }
}

function agPendingDesc(name, a) {
  a = a || {};
  const q = (v) => `<code>${esc(v ?? "")}</code>`;
  switch (name) {
    case "dbg_run": {
      const extra = [];
      if (a.args) extra.push(`参数 ${q(a.args)}`);
      if (a.stdin) extra.push(`stdin 文件 ${q(a.stdin)}`);
      return "运行目标程序（停在 main）" + (extra.length ? "：" + extra.join("，") : "");
    }
    case "dbg_break": return `在 ${q(a.spec || "?")} 设置断点`;
    case "dbg_continue": return "继续运行到下一个断点或退出";
    case "dbg_step": return ({ in: "单步进入函数", over: "单步步过", out: "跳出当前函数" }[a.mode] || "单步执行");
    case "dbg_mem_write": return `向 ${q(a.addr || "?")} 写入字节 ${q(a.data || "?")}`;
    case "rename_symbol": return `把 ${q(a.target || "?")} 重命名为 ${q(a.name || "?")}（写入分析数据库）`;
    case "add_comment": return `在 ${q(a.target || "?")} 写注释：${q(a.text || "")}`;
    case "patch_bytes":
      return `在静态地址 ${q(a.ea || "?")} 写入字节 ${q(a.bytes || "?")}` +
        (a.file ? "，并生成 .patched 副本" : "（写入分析数据库）");
    default: return "";
  }
}

function renderAgentPending() {
  const card = $("#agPendCard"), box = $("#agPend");
  const p = S.agent.pending;
  card.classList.toggle("hidden", !p);
  if (!p) { box.innerHTML = ""; return; }
  const desc = agPendingDesc(p.name, p.args);
  box.innerHTML = `
    <div>助手请求执行 <b>${esc(agToolLabel(p.name))}</b> <span class="dim">（${esc(p.ts || "")}）</span></div>
    ${p.reason ? `<div class="dim small" style="color:var(--orange)">需要确认的原因：${esc(p.reason)}</div>` : ""}
    ${desc ? `<div class="agpsum">模型说明：${desc}</div>` : ""}
    <div class="agraw">
      <div class="dim small">原始参数（以此为准，请核对后再决定）</div>
      <pre>${esc(JSON.stringify(p.args || {}, null, 1))}</pre>
    </div>
    <div class="agpbtns">
      <button id="btnAgAllow" class="small">允许</button>
      <button id="btnAgDeny" class="ghost danger small">拒绝</button>
    </div>`;
  $("#btnAgAllow").onclick = () => agApprove(true);
  $("#btnAgDeny").onclick = () => agApprove(false);
}

function renderAgentThinking(st) {
  const box = $("#agChat");
  let el = $("#agThink");
  if (!st.running) { if (el) el.remove(); return; }
  const atBottom = box.scrollTop + box.clientHeight >= box.scrollHeight - 48;
  if (!el) {
    el = document.createElement("div");
    el.id = "agThink";
    el.className = "agthink";
  }
  const txt = st.pending
    ? `已暂停：等待你确认「${agToolLabel(st.pending.name)}」…`
    : `助手正在执行第 ${st.steps || 1} 步…`;
  el.innerHTML = `<span class="dot"></span><span class="dot"></span><span class="dot"></span><span class="txt">${esc(txt)}</span>`;
  box.appendChild(el);
  if (atBottom) box.scrollTop = box.scrollHeight;
}

function renderAgentTools(tools) {
  if (!tools) return;
  const sig = tools.map((t) => t.name + (t.write ? "*" : "")).join(",");
  if (sig === S.agent.toolSig) return;
  S.agent.toolSig = sig;
  const writes = tools.filter((t) => t.write).length;
  $("#agToolCount").textContent = `共 ${tools.length} 个 · 写操作 ${writes} 个`;
  $("#agTools").innerHTML = tools.map((t) => `
    <div class="agtoolrow" title="${esc(t.desc)}">
      <span class="n">${esc(t.name)}</span>${t.write ? '<span class="w">写</span>' : ""}
      <span class="d">${esc(t.desc)}</span>
    </div>`).join("");
}

function applyAgentState(st) {
  if (!st) return;
  if (st.seq < S.agent.since) { agClearChat(true); S.agent.since = 0; }
  for (const ev of st.events || []) {
    if (Number(ev.seq) <= S.agent.since) continue;
    agAppend(ev);
  }
  S.agent.since = st.seq || 0;
  S.agent.running = !!st.running;
  S.agent.pending = st.pending || null;
  if (st.config) S.agent.cfg = st.config;
  renderAgentBrain(st.brain);
  renderAgentInfo(st);
  renderAgentPending();
  renderAgentTools(st.tools);
  renderAgentThinking(st);
  $("#btnAgSend").disabled = S.agent.running;
  $("#btnAgStop").classList.toggle("hidden", !S.agent.running || (popupKind && !ownsPopupChat()));
  const quickBtn = $("#btnAgQuick");
  const hasAgentTarget = !!(st.has_static || st.has_hardware || st.has_model || st.has_firmware);
  quickBtn.disabled = !hasAgentTarget || S.agent.running || S.agent.quickBusy;
  quickBtn.title = hasAgentTarget
    ? "不调用大模型，直接跑内置剖析流程"
    : "先打开二进制、板图、模型或固件目标，快速剖析才有对象";
  $$("#wsAgent .agquick button").forEach((b) => { b.disabled = !!st.running; });
  $("#agInput").placeholder = S.agent.running
    ? "助手正在执行…（可点“停止”中断）"
    : "例如：找到校验函数，用证据解释逻辑并给出通过条件（Enter 发送，Shift+Enter 换行）";
  $("#agCtx").textContent = agCtxText();
}

async function agentPoll() {
  if (S.agent.polling) return;
  S.agent.polling = true;
  try {
    // An older idle response cannot release a chat admitted during this poll.
    const running = [...popupTasks].filter(([, task]) => task.running);
    const st = await api(`/api/agent/state?since=${S.agent.since || 0}`);
    if (!st.running) for (const [id] of running) forgetPopupTask(id);
    applyAgentState(st);
  } catch (e) {
    /* polling must stay silent */
  } finally {
    S.agent.polling = false;
  }
}

async function agentLoadConfig() {
  try {
    const r = await api("/api/agent/config");
    S.agent.cfg = r.config;
    renderAgentBrain(r.brain);
  } catch (e) { /* ignore */ }
}

function agMissingBrainTip() {
  return "还没配置大模型，已打开“大脑设置”：选预设、填 API Key、测试连接后保存";
}

async function agSendText(text) {
  text = (text || "").trim();
  if (!text) return;
  if (S.agent.running) { toast("助手正在执行，先停止或等待完成", "error"); return; }
  if (S.agent.brain && !S.agent.brain.configured) {
    toast(agMissingBrainTip(), "error", 6500);
    agentOpenSettings();
    return;
  }
  try {
    const ctxPayload = window.taBuildChatContext ? window.taBuildChatContext() : {
      addr: S.curEA ? hx(S.curEA) : "",
      func: S.curFuncName || "",
      view: S.view || "",
      ws: S.ws || "",
      hw_comp: S.hw.activeComp || "",
      hw_net: S.hw.activeNet || "",
      hw_view: (S.hw.state && S.hw.state.active_view) || "",
      fw_path: S.fwPath || "",
      fw_dir: S.fwLastDir || "",
      scope: $("#agScope")?.value || "current_target",
    };
    await launchTask("/api/agent/chat", {
      method: "POST",
      body: Object.assign({ text }, ctxPayload),
    });
    await agentPoll();
    $("#agInput").focus();
  } catch (e) { toast(e.message, "error", 5000); }
}

function agSend() {
  if (S.agent.running) { toast("助手正在执行，可点“停止”中断，或等它完成", "error"); return; }
  if (S.agent.brain && !S.agent.brain.configured) {
    toast(agMissingBrainTip(), "error", 6500);
    agentOpenSettings();
    return;
  }
  const input = $("#agInput");
  const text = input.value.trim();
  if (!text) return;
  input.value = "";
  agSendText(text);
}

async function agStop() {
  try {
    if (popupKind) {
      if (!ownsPopupChat()) return;
      if (!await stopPopupTasks(true)) throw Error("停止请求未确认，已停止续期，后台将自动取消任务");
    } else {
      await api("/api/agent/stop", { method: "POST" });
    }
    toast("已请求停止", "", 2200);
    await agentPoll();
  } catch (e) { toast(e.message, "error"); }
}

async function agReset() {
  if (S.agent.running) { toast("助手正在执行，无法清空", "error"); return; }
  if (!confirm("清空对话与上下文？报告文件不会被删除。")) return;
  try {
    await api("/api/agent/reset", { method: "POST" });
    agClearChat(true);
    S.agent.since = 0;
    await agentPoll();
  } catch (e) { toast(e.message, "error"); }
}

async function agExport() {
  try {
    const r = await api("/api/agent/export", { method: "POST" });
    toast(`对话已导出为 Markdown → ${r.path}`, "ok", 6000);
  } catch (e) { toast(e.message, "error", 5000); }
}

async function agClearSessions() {
  if (!confirm("删除 data/agent_sessions 下自动保存的所有历史对话记录？\n当前对话与已导出的报告不受影响。")) return;
  try {
    const r = await api("/api/agent/sessions/clear", { method: "POST" });
    toast(`已清除 ${r.removed} 份历史对话记录`, "ok", 3200);
  } catch (e) { toast(e.message, "error", 5000); }
}

async function agQuickOverview() {
  if (S.agent.running) { toast("助手正在执行，稍等后再试", "error"); return; }
  const btn = $("#btnAgQuick");
  S.agent.quickBusy = true;
  btn.disabled = true;
  btn.textContent = "剖析中…";
  try {
    const r = await launchTask("/api/agent/quick", {
      method: "POST",
      workspace: "agent",
      longTask: true,
      body: {
        scope: $("#agScope")?.value || "current_target",
        fw_path: S.fwPath || "",
        fw_dir: S.fwLastDir || "",
      },
    });
    toast(`快速剖析完成，报告已保存 → ${r.path}`, "ok", 7000);
    await agentPoll();
  } catch (e) {
    toast(e.message, "error", 7000);
  } finally {
    S.agent.quickBusy = false;
    btn.disabled = false;
    btn.textContent = "快速剖析";
    agentPoll();
  }
}

async function agRefreshContext() {
  const scope = $("#agScope")?.value || "current_target";
  const hint = $("#agContextHint");
  if (!hint) return;
  try {
    const q = new URLSearchParams({
      scope,
      fw_path: S.fwPath || "",
      fw_dir: S.fwLastDir || "",
    });
    const r = await api(`/api/agent/context?${q.toString()}`);
    const size = fmtSize(r.total_bytes || 0);
    hint.textContent = `将纳入 ${r.count || 0} 个文件 · ${size}${r.truncated ? " · 已达上限" : ""}`;
    hint.title = (r.items || []).map((x) => `${x.kind}: ${x.path}`).join("\n");
  } catch (e) {
    hint.textContent = e.message || "范围读取失败";
  }
}

async function agApprove(allow) {
  const p = S.agent.pending;
  if (!p || S.agent.approving) return;
  S.agent.approving = true;
  const allowBtn = $("#btnAgAllow"), denyBtn = $("#btnAgDeny");
  if (allowBtn) allowBtn.disabled = true;
  if (denyBtn) denyBtn.disabled = true;
  try {
    await api("/api/agent/approve", { method: "POST", body: { id: p.id, approve: allow } });
    toast(allow ? "已允许，助手继续执行" : "已拒绝该操作", allow ? "ok" : "", 2200);
    await agentPoll();
  } catch (e) { toast(e.message, "error"); }
  finally { S.agent.approving = false; }
}

function agMatchPreset(baseUrl) {
  const b = String(baseUrl || "").trim().replace(/\/+$/, "");
  if (!b) return "deepseek";
  const hit = Object.keys(AG_PRESETS).find((k) => AG_PRESETS[k].base === b);
  return hit || "custom";
}

function agApplyPreset(fill) {
  const p = AG_PRESETS[$("#agPreset").value];
  const keyInput = $("#agApiKey");
  if (!p) return;
  if (fill) {
    if (p.base) $("#agBaseUrl").value = p.base;
    if (p.model) $("#agModel").value = p.model;
    const auto = keyInput.dataset.autofill || "";
    if (p.key) {
      if (!keyInput.value.trim() || keyInput.value === auto) {
        keyInput.value = p.key;
        keyInput.dataset.autofill = p.key;
      }
    } else if (auto && keyInput.value === auto) {
      keyInput.value = "";
      delete keyInput.dataset.autofill;
    }
  }
  keyInput.placeholder = p.keyPlaceholder ||
    "留空表示保持不变（Windows 下用 DPAPI 加密保存在本机 data/config.json）";
  $("#agKeyHelp").textContent = p.help || "";
}

function agentOpenSettings() {
  const c = S.agent.cfg || {};
  $("#agProvider").value = c.provider || "openai";
  $("#agBaseUrl").value = c.base_url || "";
  $("#agModel").value = c.model || "";
  $("#agApiKey").value = "";
  delete $("#agApiKey").dataset.autofill;
  $("#agKeyHint").textContent = c.api_key_error
    ? c.api_key_error
    : (c.api_key_set ? `已保存 ${c.api_key_hint || ""}，留空保持不变` : "未保存");
  $("#btnAgClearKey").classList.toggle("hidden", !c.api_key_set && !c.api_key_error);
  $("#agPreset").value = agMatchPreset(c.base_url);
  $("#agCliCmd").value = c.cli_cmd || "";
  $("#agMaxSteps").value = c.max_steps || 16;
  $("#agRequestTimeout").value = c.request_timeout || 120;
  $("#agShareFullResults").checked = !!c.share_full_results;
  $("#agConfirmWrites").checked = c.confirm_writes !== false;
  $("#agTestMsg").textContent = "";
  $("#agTestMsg").className = "small";
  agApplyPreset(false);
  agToggleProvider();
  openModal("agentModal");
}

function agToggleProvider() {
  const p = $("#agProvider").value;
  $("#agOpenaiFields").classList.toggle("hidden", p !== "openai");
  $("#agCliFields").classList.toggle("hidden", p !== "cli");
}

async function agClearKey() {
  if (!confirm("删除本机保存的 API Key？之后需要重新填写。")) return;
  try {
    const r = await api("/api/agent/config", { method: "POST", body: { clear_key: true } });
    S.agent.cfg = r.config;
    renderAgentBrain(r.brain);
    $("#agKeyHint").textContent = "未保存";
    $("#btnAgClearKey").classList.add("hidden");
    $("#agApiKey").value = "";
    toast("已删除本机保存的 Key", "ok", 2600);
  } catch (e) { toast(e.message, "error"); }
}

async function agTestBrain() {
  const btn = $("#btnAgTest"), msg = $("#agTestMsg");
  btn.disabled = true;
  btn.textContent = "测试中…";
  msg.textContent = "正在请求模型接口…";
  msg.className = "small";
  try {
    const r = await api("/api/agent/test", { method: "POST", body: {
      provider: $("#agProvider").value,
      base_url: $("#agBaseUrl").value.trim(),
      model: $("#agModel").value.trim(),
      cli_cmd: $("#agCliCmd").value.trim(),
      api_key: $("#agApiKey").value.trim(),
    }});
    msg.textContent = r.detail || (r.ok ? "连接成功" : "测试失败");
    msg.className = "small " + (r.ok ? "agtestok" : "agtesterr");
  } catch (e) {
    msg.textContent = e.message;
    msg.className = "small agtesterr";
  } finally {
    // The test endpoint accepts a one-shot key. Do not leave it in the
    // password input or a preset's autofill marker after the request.
    const keyInput = $("#agApiKey");
    if (keyInput) {
      keyInput.value = "";
      delete keyInput.dataset.autofill;
    }
    btn.disabled = false;
    btn.textContent = "测试连接";
  }
}

async function agSaveSettings() {
  const steps = parseInt($("#agMaxSteps").value, 10);
  const requestTimeout = parseInt($("#agRequestTimeout").value, 10);
  const confirmWrites = $("#agConfirmWrites").checked;
  const shareFullResults = $("#agShareFullResults").checked;
  const body = {
    provider: $("#agProvider").value,
    base_url: $("#agBaseUrl").value.trim(),
    model: $("#agModel").value.trim(),
    cli_cmd: $("#agCliCmd").value.trim(),
    api_key: $("#agApiKey").value.trim(),
    max_steps: Number.isFinite(steps) ? steps : 16,
    request_timeout: Number.isFinite(requestTimeout) ? Math.max(5, Math.min(600, requestTimeout)) : 120,
    share_full_results: shareFullResults,
    confirm_writes: confirmWrites,
  };
  const remoteOpenAI = $("#agProvider").value === "openai"
    && !agIsLocalEndpoint($("#agBaseUrl").value.trim());
  if (shareFullResults && remoteOpenAI) {
    const ok = confirm(
      "允许后，字符串、反编译正文和本地路径可能发送到远程模型服务。\n\n" +
      "确定允许远程模型接收完整工具结果吗？");
    if (!ok) return;
    body.ack_share_full_results = true;
  }
  if (!confirmWrites) {
    const ok = confirm(
      "关闭后，助手的写操作（补丁 / 内存写 / 断点 / 运行 / 重命名）将不再请求你确认而直接执行，\n" +
      "样本内容若包含提示注入可能被直接利用。\n\n确定要关闭写操作确认吗？");
    if (!ok) return;
    body.ack_disable_guard = true;
  }
  try {
    const r = await api("/api/agent/config", { method: "POST", body });
    S.agent.cfg = r.config;
    renderAgentBrain(r.brain);
    const keyInput = $("#agApiKey");
    if (keyInput) {
      keyInput.value = "";
      delete keyInput.dataset.autofill;
    }
    closeModal("agentModal");
    toast("助手设置已保存（Key 已用 DPAPI 加密存于本机 data/config.json）", "ok", 2600);
  } catch (e) { toast(e.message, "error", 5000); }
}

function wireAgent() {
  $("#btnAgSend").addEventListener("click", agSend);
  $("#agInput").addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey && !e.isComposing && e.keyCode !== 229) {
      e.preventDefault();
      agSend();
    }
  });
  $("#btnAgStop").addEventListener("click", agStop);
  $("#btnAgReset").addEventListener("click", agReset);
  $("#btnAgExport").addEventListener("click", agExport);
  $("#btnAgClearSessions").addEventListener("click", agClearSessions);
  $("#btnAgQuick").addEventListener("click", agQuickOverview);
  $("#btnAgContext").addEventListener("click", agRefreshContext);
  $("#agScope").addEventListener("change", agRefreshContext);
  $("#btnAgSettings").addEventListener("click", agentOpenSettings);
  $("#agBrain").addEventListener("click", agentOpenSettings);
  $("#btnAgTest").addEventListener("click", agTestBrain);
  $("#btnAgSave").addEventListener("click", agSaveSettings);
  $("#btnAgClearKey").addEventListener("click", agClearKey);
  $("#agProvider").addEventListener("change", agToggleProvider);
  $("#agPreset").addEventListener("change", () => agApplyPreset(true));
  $("#agChat").addEventListener("click", (e) => {
    if (e.target.closest("[data-agsettings]")) agentOpenSettings();
  });
  $("#agMcp").addEventListener("click", (e) => {
    const b = e.target.closest("[data-mcp-act]");
    if (b) agMcpAct(b.dataset.mcpName, b.dataset.mcpAct);
  });
  $("#btnMcpReload").addEventListener("click", async () => {
    try {
      await api("/api/mcp/reload", { method: "POST" });
      toast("MCP 配置已重新加载", "ok", 2000);
    } catch (e) { toast(e.message, "error"); }
    await agMcpRefresh();
  });
  $("#agentModal").addEventListener("click", (e) => {
    if (e.target.id === "agentModal" || e.target.dataset.close) closeModal("agentModal");
  });
  $("#wsAgent .agquick").addEventListener("click", (e) => {
    const b = e.target.closest("[data-agq]");
    if (!b) return;
    if (!S.meta && !S.hw.state && b.dataset.agq !== "report") {
      toast("先打开二进制、板图或模型目标", "error");
      return;
    }
    if (S.agent.running) { toast("助手正在执行…", "error"); return; }
    agSendText(AG_QUICK_PROMPTS[b.dataset.agq] || "");
  });
  agClearChat(true);
  agRefreshContext();
  agMcpRefresh();
}

/* ============================ MCP / REA ============================ */
function agMcpChip(status) {
  const map = {
    ready: ["已就绪", "ok"], starting: ["启动中", "busy"],
    error: ["错误", "err"], stopped: ["未启动", "gray"],
  };
  const [txt, cls] = map[status] || [status || "未知", "gray"];
  return `<span class="chip ${cls}">${esc(txt)}</span>`;
}

function renderMcp() {
  const box = $("#agMcp");
  if (!box) return;
  const data = S.agent.mcp;
  if (!data) {
    box.innerHTML = `<div class="panehint">读取 MCP 状态中…</div>`;
    return;
  }
  const servers = data.servers || [];
  let tools = 0;
  servers.forEach((s) => { if (s.status === "ready") tools += s.tool_count || 0; });
  $("#agMcpCount").textContent = servers.length ? `${servers.length} 个服务 · ${tools} 个工具` : "";
  box.innerHTML = servers.map((s) => {
    const name = s.name || "?";
    const canStart = ["stopped", "error"].includes(s.status);
    const btn = s.status === "ready"
      ? `<button class="ghost small" data-mcp-act="stop" data-mcp-name="${esc(name)}">停止</button>`
      : `<button class="ghost small" data-mcp-act="start" data-mcp-name="${esc(name)}" ${s.status === "starting" || S.agent.mcpBusy ? "disabled" : ""}>启动</button>`;
    const hint = s.hint ? `<div class="mcperr">${esc(s.hint)}</div>` : "";
    const err = s.error && s.status === "error" ? `<div class="mcperr">${esc(s.error)}</div>` : "";
    const note = s.note ? `<div class="mcpnote">${esc(s.note)}</div>` : "";
    const env = s.provider_env || {};
    const prov = env.GHIDRA_INSTALL_DIR
      ? `<div class="mcpnote">Ghidra 后端：${esc(env.GHIDRA_INSTALL_DIR)}</div>` : "";
    const names = (s.tools || []).slice(0, 12).map((t) => t.name).join("、");
    const ro = (s.read_only_count || 0) > 0 ? `（只读 ${s.read_only_count}）` : "";
    const toolLine = s.status === "ready"
      ? `<div class="mcptools" title="${esc(names)}">工具 ${s.tool_count || 0}${ro}：${esc(names)}${(s.tool_count || 0) > 12 ? " …" : ""}</div>`
      : "";
    return `<div class="mcprow">
      <div class="mcptop">
        <span class="mcpname">${esc(name)}</span>
        ${agMcpChip(s.status)}
        <span class="mcpbtns">${btn}</span>
      </div>
      ${note}${prov}${hint}${err}${toolLine}
    </div>`;
  }).join("") || `<div class="panehint">data/mcp.json 里没有启用的服务</div>`;
}

async function agMcpRefresh() {
  try {
    S.agent.mcp = await api("/api/mcp/status");
  } catch (e) {
    S.agent.mcp = { servers: [], error: e.message };
  }
  renderMcp();
}

async function agMcpAct(name, act) {
  if (S.agent.mcpBusy) return;
  S.agent.mcpBusy = true;
  renderMcp();
  const isStart = act === "start";
  toast(isStart ? `正在启动 MCP：${name}（npx 首次下载可能较慢）` : `正在停止 ${name}`, "", 4000);
  try {
    await api(isStart ? "/api/mcp/start" : "/api/mcp/stop", {
      method: "POST", body: { name },
    });
    toast(isStart ? `${name} 已就绪` : `${name} 已停止`, isStart ? "ok" : "", 2200);
  } catch (e) {
    toast(e.message, "error", 8000);
  } finally {
    S.agent.mcpBusy = false;
    await agMcpRefresh();
  }
}

/* ============================ device projects ============================ */
function projLines(value) {
  return String(value || "").split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
}

async function projRefresh(selectId) {
  try {
    const r = await api("/api/projects");
    S.proj.list = r.projects || [];
    const cur = selectId || S.proj.id || $("#projSel").value;
    $("#projSel").innerHTML = `<option value="">设备工程…</option>` +
      S.proj.list.map((p) => `<option value="${esc(p.id)}">${esc(p.name)}</option>`).join("");
    $("#projList").innerHTML = S.proj.list.map((p) =>
      `<option value="${esc(p.id)}">${esc(p.name)} · ${esc(p.updated || "")}</option>`).join("")
      || `<option value="">（还没有工程）</option>`;
    if (cur) { $("#projSel").value = cur; $("#projList").value = cur; }
    $("#projStatus").textContent = `${S.proj.list.length} 个工程`;
    return r;
  } catch (e) {
    $("#projStatus").textContent = e.message;
    return null;
  }
}

async function projLoad(id, syncTop) {
  if (!id) return null;
  try {
    const doc = await api(`/api/projects/${encodeURIComponent(id)}`);
    S.proj.id = id;
    S.proj.doc = doc;
    $("#projName").value = doc.name || "";
    $("#projBoard").value = doc.board || "";
    if ($("#projHwmap")) $("#projHwmap").value = doc.hwmap || "";
    $("#projFirmware").value = doc.firmware || "";
    $("#projRootfs").value = (doc.rootfs || []).join("\n");
    $("#projTargets").value = (doc.targets || []).join("\n");
    if ($("#projModels")) $("#projModels").value = (doc.models || []).join("\n");
    $("#projNotes").value = doc.notes || "";
    $("#projStatus").textContent = `当前：${doc.name || id} · 更新 ${doc.updated || "?"}`;
    if (syncTop) $("#projSel").value = id;
    return doc;
  } catch (e) {
    toast(e.message, "error");
    return null;
  }
}

async function projNew() {
  try {
    const name = ($("#projName").value || "").trim() || "未命名工程";
    const doc = await api("/api/projects", { method: "POST", body: { name } });
    await projRefresh(doc.id);
    await projLoad(doc.id, true);
    toast(`已新建设备工程：${doc.name}`, "ok");
  } catch (e) { toast(e.message, "error"); }
}

async function projSave() {
  try {
    let id = S.proj.id;
    if (!id) {
      const created = await api("/api/projects", {
        method: "POST", body: { name: ($("#projName").value || "").trim() || "未命名工程" },
      });
      id = created.id;
      S.proj.id = id;
    }
    const patch = {
      name: ($("#projName").value || "").trim() || "未命名工程",
      board: ($("#projBoard").value || "").trim(),
      hwmap: (($("#projHwmap") && $("#projHwmap").value) || "").trim(),
      firmware: ($("#projFirmware").value || "").trim(),
      rootfs: projLines($("#projRootfs").value),
      targets: projLines($("#projTargets").value),
      models: projLines(($("#projModels") && $("#projModels").value) || ""),
      notes: $("#projNotes").value || "",
    };
    const doc = await api(`/api/projects/${encodeURIComponent(id)}`, { method: "POST", body: patch });
    S.proj.doc = doc;
    await projRefresh(id);
    $("#projStatus").textContent = `已保存 · ${doc.updated}`;
    toast("设备工程已保存", "ok");
  } catch (e) { toast(e.message, "error"); }
}

async function projDelete() {
  if (!S.proj.id) { toast("先选择一个工程", "error"); return; }
  if (!confirm("删除这个设备工程？只删工程记录，不会删除板图/固件/解包文件。")) return;
  try {
    await api(`/api/projects/${encodeURIComponent(S.proj.id)}`, { method: "DELETE" });
    S.proj.id = "";
    S.proj.doc = null;
    $("#projName").value = "";
    $("#projBoard").value = "";
    if ($("#projHwmap")) $("#projHwmap").value = "";
    $("#projFirmware").value = "";
    $("#projRootfs").value = "";
    $("#projTargets").value = "";
    if ($("#projModels")) $("#projModels").value = "";
    $("#projNotes").value = "";
    await projRefresh("");
    toast("工程已删除", "ok");
  } catch (e) { toast(e.message, "error"); }
}

function projApplyToWorkspace(doc) {
  let n = 0;
  if (doc.board) { $("#hwPath").value = doc.board; n++; }
  if (doc.hwmap) {
    if ($("#hwmapPath")) $("#hwmapPath").value = doc.hwmap;
    if ($("#hwCrossHwmap")) $("#hwCrossHwmap").value = doc.hwmap;
    n++;
  }
  if (doc.firmware) {
    $("#fwPath").value = doc.firmware;
    S.fwPath = doc.firmware;
    if ($("#hwCrossFw")) $("#hwCrossFw").value = doc.firmware;
    n++;
  }
  const root = (doc.rootfs || [])[0];
  if (root) {
    S.fwLastDir = root;
    $("#fwDiffA").value = root;
    if ($("#hwCrossRoot")) $("#hwCrossRoot").value = root;
    n++;
  }
  const target = (doc.targets || [])[0];
  if (target) { $("#filePath").value = target; n++; }
  const model0 = (doc.models || [])[0];
  if (model0) {
    if ($("#mdlPath")) $("#mdlPath").value = model0;
    if ($("#hwCrossModel")) $("#hwCrossModel").value = model0;
    n++;
  }
  toast(n ? `已填入 ${n} 个工程资产路径；可在各工作区打开或在硬件→联动页一键跑全链路分析` : "该工程还没有路径", n ? "ok" : "", 6000);
}

async function projOpenModal() {
  openModal("projModal");
  await projRefresh();
  const id = S.proj.id || (S.proj.list[0] && S.proj.list[0].id);
  if (id) await projLoad(id, true);
}

function projAppendCurrent(kind) {
  const getters = {
    board: () => (S.hw.state && S.hw.state.path) || $("#hwPath").value,
    hwmap: () => (window.taHwmapPath && window.taHwmapPath()) || ($("#hwCrossHwmap") && $("#hwCrossHwmap").value),
    firmware: () => S.fwPath || $("#fwPath").value,
    rootfs: () => S.fwLastDir || ($("#hwCrossRoot") && $("#hwCrossRoot").value),
    target: () => (S.meta && S.meta.path) || $("#filePath").value,
    models: () => (window.mdlState && window.mdlState().path) || ($("#mdlPath") && $("#mdlPath").value),
  };
  const value = String((getters[kind] || (() => ""))() || "").trim();
  if (!value) { toast("当前没有可添加的路径", "error"); return; }
  if (kind === "board") {
    $("#projBoard").value = value;
  } else if (kind === "hwmap") {
    if ($("#projHwmap")) $("#projHwmap").value = value;
  } else if (kind === "firmware") {
    $("#projFirmware").value = value;
  } else {
    const box = kind === "rootfs" ? $("#projRootfs") : (kind === "models" ? $("#projModels") : $("#projTargets"));
    if (box) {
      const lines = projLines(box.value);
      if (!lines.includes(value)) lines.push(value);
      box.value = lines.join("\n");
    }
  }
  toast("已加入工程（记得点保存）", "ok", 2500);
}

function wireProjects() {
  $("#btnProj").addEventListener("click", projOpenModal);
  $("#btnProjNew").addEventListener("click", projNew);
  $("#btnProjSave").addEventListener("click", projSave);
  $("#btnProjDelete").addEventListener("click", projDelete);
  $("#btnProjApply").addEventListener("click", async () => {
    const doc = await projLoad(S.proj.id, true);
    if (doc) projApplyToWorkspace(doc);
  });
  $("#btnProjBoard").addEventListener("click", () => projAppendCurrent("board"));
  if ($("#btnProjHwmap")) $("#btnProjHwmap").addEventListener("click", () => projAppendCurrent("hwmap"));
  $("#btnProjFw").addEventListener("click", () => projAppendCurrent("firmware"));
  $("#btnProjRootfs").addEventListener("click", () => projAppendCurrent("rootfs"));
  $("#btnProjTarget").addEventListener("click", () => projAppendCurrent("target"));
  if ($("#btnProjModels")) $("#btnProjModels").addEventListener("click", () => projAppendCurrent("models"));
  $("#projList").addEventListener("change", (e) => projLoad(e.target.value, true));
  $("#projSel").addEventListener("change", async (e) => {
    const id = e.target.value;
    if (!id) return;
    const doc = await projLoad(id, true);
    if (doc) projApplyToWorkspace(doc);
  });
  $("#projModal").addEventListener("click", (e) => {
    if (e.target.id === "projModal" || e.target.dataset.close) closeModal("projModal");
  });
  projRefresh();
}

/* ============================ modal helpers ============================ */
const modalLastFocus = new Map();
function openModal(id) {
  const el = $("#" + id);
  if (el) el.classList.remove("hidden");
  if (!el) return;
  modalLastFocus.set(id, document.activeElement);
  el.setAttribute("role", "dialog");
  el.setAttribute("aria-modal", "true");
  el.setAttribute("aria-hidden", "false");
  const first = el.querySelector("[autofocus]")
    || el.querySelector("input:not([disabled]), select:not([disabled]), textarea:not([disabled])")
    || el.querySelector("button:not([disabled])");
  if (first) setTimeout(() => { if (!el.classList.contains("hidden")) first.focus(); }, 0);
}
function closeModal(id) {
  const el = $("#" + id);
  if (id === "attachModal") procRequestSeq += 1;
  if (id === "browseModal") browseRequestSeq += 1;
  if (el) el.classList.add("hidden");
  if (!el) return;
  el.setAttribute("aria-hidden", "true");
  const previous = modalLastFocus.get(id);
  modalLastFocus.delete(id);
  if (previous && previous.isConnected && !previous.closest(".hidden")) {
    setTimeout(() => previous.focus(), 0);
  }
}

/* ============================ init ============================ */
(async function init() {
  wireTabs();
  wireEvents();
  wireBrowse();
  wireProjects();
  const rememberedWorkspace = uiSessionGet("takeapart.workspace");
  setWorkspace(WORKSPACE_MAP[rememberedWorkspace] ? rememberedWorkspace : "static");
  const resourceChip = $("#resourceChip");
  if (resourceChip) resourceChip.addEventListener("click", releaseResources);
  try {
    const h = await api("/api/health");
    S.settings = h.settings || {};
    updateGdbLabel();
    $("#dbgRemote").value = S.settings.remote || "";
    if (S.settings.last_path) $("#filePath").value = S.settings.last_path;
  } catch (e) {
    toast("无法连接后端: " + e.message, "error", 8000);
  }
  try {
    const st = await api("/api/static/status");
    if (st.job && st.job.state === "running") { setOpenBusy(true); pollOpenJob().catch((e) => { setOpenBusy(false); toast(e.message, "error"); }); }
    else if (st.meta) await onOpened(st.meta);
  } catch (e) { /* ignore */ }
  try {
    const hs = await api("/api/hw/state");
    if (hs.open) {
      S.hw.state = hs;
      S.hw.mode = hs.has_preview ? "preview" : "vector";
      $("#hwPath").value = hs.path || "";
      await hwRenderAll(hs);
    }
  } catch (e) { /* ignore */ }
  refreshResources();
  refreshTasks();
  await refreshDebug(true);
  agentLoadConfig();
  // 轮询节流：窗口不可见（最小化/被遮挡）且空闲时暂停；后台仍在执行的任务降频到每 4 拍（≈3.6s）；
  // 前台空闲时也降频，调试会话活跃、助手执行中或等待确认时保持 900ms。
  let dbgTick = 0, agTick = 0;
  setInterval(() => {
    dbgTick++;
    const wsActive = $("#wsDebug").classList.contains("active");
    if (!S.debug.active) {
      if (document.hidden || !wsActive || dbgTick % 4 !== 0) return;
    } else if (document.hidden && dbgTick % 4 !== 0) {
      return;
    }
    if (S.polling) return;
    S.polling = true;
    refreshDebug(false).finally(() => { S.polling = false; });
  }, 900);
  setInterval(() => {
    if (!document.hidden) { refreshResources(); refreshTasks(); }
  }, 5000);
  setInterval(() => {
    agTick++;
    const wsActive = $("#wsAgent").classList.contains("active");
    const busy = S.agent.running || S.agent.pending;
    if (!busy) {
      if (document.hidden || !wsActive || agTick % 4 !== 0) return;
    } else if (document.hidden && agTick % 4 !== 0) {
      return;
    }
    agentPoll();
  }, 900);
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) return;
    if (S.debug.active || $("#wsDebug").classList.contains("active")) refreshDebug(false);
    if ($("#wsAgent").classList.contains("active") || S.agent.running || S.agent.pending) agentPoll();
  });
})();
