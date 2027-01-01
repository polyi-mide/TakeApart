/* Browser popup handle regression. No browser or network is required. */
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const root = path.resolve(__dirname, "..");
const source = fs.readFileSync(path.join(root, "web", "js", "features.js"), "utf8");
const appSource = fs.readFileSync(path.join(root, "web", "js", "app.js"), "utf8");
// Execute the real initialization and pagehide handlers, including the branch
// conditions. Matching text across two unrelated handlers masked a regression.
async function exercisePopup(mode) {
  const calls = [], events = {}, init = [];
  let resolveRun;
  const ctx = {
    AbortSignal, setTimeout: fn => fn(),
    location: { search: "?popup=" + mode }, URLSearchParams,
    crypto: require("node:crypto"), POPUP_MODE: mode, POPUP_INIT_PATH: "",
    API_TOKEN: "test", browserPopupWatch: 0,
    document: { body: { dataset: {} }, createElement: () => ({}) },
    window: { addEventListener: (event, handler) => { events[event] = handler; } },
    $: id => id === "#wsAgent .aghead" ? { after: bar => init.push(bar.id) } : null,
    agentPoll: () => init.push("poll"), agMcpRefresh: () => init.push("mcp"),
    setInterval: (fn, ms) => { if (ms === 15000) ctx.heartbeat = fn; return 1; }, clearInterval() {},
    fetch: async (path, opts) => { calls.push([path, JSON.parse(opts.body).popup_task, opts.keepalive]); return { ok: true }; },
    api: async (path, opts) => {
      if (path.startsWith("/api/ui/sync")) return;
      if (path === "/api/ui/popup-reserve") return { popup_task: ctx.crypto.randomUUID() };
      calls.push([path, opts.body.popup_task]);
      if (opts.body.reject) throw Error("busy");
      if (path === "/api/model/run") return new Promise(resolve => { resolveRun = resolve; });
      return { started: true };
    },
  };
  const helpers = appSource.slice(appSource.indexOf("const popupKind ="), appSource.indexOf("const API_TIMEOUT_DEFAULT_MS ="));
  const setup = source.slice(source.indexOf("  function initFeatures()"), source.indexOf("    const btnAgentDock"));
  vm.runInNewContext(helpers + setup + "} initFeatures();", ctx);
  if (mode === "agent") assert.deepEqual(init, ["popupSyncBar", "poll", "mcp"]);
  events.pagehide();
  assert.deepEqual(calls, [], "observer must not stop anything");
  const route = mode === "agent" ? "/api/agent/chat" : "/api/model/run";
  await assert.rejects(ctx.launchTask(route, { body: { reject: true } }), /busy/);
  events.pagehide();
  assert.deepEqual(calls.splice(1), [["/api/ui/popup-stop", calls[0][1], true]]);
  vm.runInNewContext(appSource.slice(appSource.indexOf("async function agStop()"), appSource.indexOf("async function agReset()")), ctx);
  await ctx.agStop();
  assert.equal(calls.length, 1, "observer or rejected task stopped another task");
  // Exercise actual send/run entry points. Bypassing launchTask must fail here.
  const model = fs.readFileSync(path.join(root, "web", "js", "model.js"), "utf8");
  const node = { value: "", dataset: {}, focus() {}, setAttribute() {}, removeAttribute() {} };
  Object.assign(ctx, {
    S: { agent: {}, hw: {} }, MDL: { path: "sample.gguf", requestSeq: 1 }, MDL_RUN: {},
    mdlSaveRunCfg: async () => {}, mdlRunHintRefresh() {}, $: () => node,
    toast(message, level) { if (level === "error") throw Error(message); },
  });
  vm.runInNewContext(appSource.slice(appSource.indexOf("async function agSendText("), appSource.indexOf("function agSend()")) +
    model.slice(model.indexOf("async function mdlRun()"), model.indexOf("function mdlShowTab(")), ctx);
  const running = mode === "agent" ? ctx.agSendText("hello") : ctx.mdlRun();
  if (mode === "agent") await running;
  else await new Promise(setImmediate);
  assert.equal(calls[1][0], route);
  assert.ok(calls[1][1] && calls[0][1] !== calls[1][1]);
  events.pagehide();
  events.pagehide();
  assert.deepEqual(calls.slice(2), [["/api/ui/popup-stop", calls[1][1], true]]);
  if (resolveRun) resolveRun({ code: 0 });
  await running;
  const next = mode === "agent" ? ctx.agSendText("again") : ctx.mdlRun();
  if (mode === "agent") {
    await next;
    ctx.api = async () => ({ running: false });
    ctx.applyAgentState = () => {};
    vm.runInNewContext(appSource.slice(appSource.indexOf("async function agentPoll()"), appSource.indexOf("async function agentLoadConfig()")), ctx);
    await ctx.agentPoll();
  } else {
    await new Promise(setImmediate);
    resolveRun({ code: 0 });
    await next;
  }
  events.pagehide();
  assert.equal(calls.length, 4, "finished task retained ownership");

  let deliver;
  ctx.api = () => new Promise(resolve => { deliver = resolve; });
  const delayed = ctx.launchTask(route, { body: {} });
  events.pagehide();
  deliver({ popup_task: "late" });
  await assert.rejects(delayed, /取消/);
  assert.deepEqual(calls.at(-1), ["/api/ui/popup-stop", "late", true]);

  let attempts = 0, renewals = 0;
  ctx.fetch = async (url, opts) => {
    assert.equal(url, "/api/ui/popup-stop");
    assert.equal(JSON.parse(opts.body).popup_task, "owned");
    if (++attempts === 1) throw Error("disconnected");
    return { ok: attempts === 3 };
  };
  ctx.api = async (url, opts) => {
    if (url === "/api/ui/popup-heartbeat") {
      assert.equal(opts.body.popup_task, "owned");
      renewals++;
      return { active: true };
    }
    if (url === "/api/ui/popup-reserve") return { popup_task: "owned" };
    if (url === "/api/agent/chat") return { started: true };
    throw Error("unexpected global call: " + url);
  };
  ctx.agentPoll = () => {};
  await ctx.launchTask("/api/agent/chat", { body: {} });
  await ctx.heartbeat();
  assert.equal(renewals, 1);
  await ctx.agStop();
  assert.equal(attempts, 3);
  await ctx.agStop();
  assert.equal(attempts, 3, "manual stop repeated after release");
  ctx.fetch = async () => { attempts++; throw Error("offline"); };
  await ctx.launchTask("/api/agent/chat", { body: {} });
  assert.equal(await ctx.stopPopupTasks(), false);
  assert.equal(attempts, 6, "offline retries must be bounded");
  assert.equal(ctx.ownsPopupChat(), false);
}

const start = source.indexOf("  const browserPopups =");
const end = source.indexOf("  async function sendMainCommand", start);
assert.ok(start >= 0 && end > start, "popup lifecycle section missing");

let intervalCallback = null;
let intervalId = 0;
const opened = [];
const context = {
  window: {
    open: () => {
      const child = { closed: false, focused: 0, focus() { this.focused += 1; } };
      opened.push(child);
      return child;
    },
    pywebview: null,
  },
  API_TOKEN: "",
  POPUP_MODE: "",
  document: {
    body: { classList: { contains: () => false, toggle() {}, remove() {} } },
    querySelector: () => null,
  },
  $: () => null,
  toggleAgentDock() {},
  toggleModelFloat() {},
  toast() {},
  debounce(fn) { return fn; },
  setInterval(fn) { intervalCallback = fn; return ++intervalId; },
  clearInterval() { intervalCallback = null; },
  URLSearchParams,
  console,
};
vm.createContext(context);
vm.runInContext(
  source.slice(start, end) + "\nthis.__popup = { openPopupWindow, browserPopups };",
  context,
);

const deadline = setTimeout(() => { throw Error("popup test stalled"); }, 10000);
(async () => {
  await exercisePopup("agent");
  await exercisePopup("model");
  await context.__popup.openPopupWindow("agent");
  assert.equal(opened.length, 1);
  await context.__popup.openPopupWindow("agent");
  assert.equal(opened.length, 1, "a live popup must be reused");
  assert.equal(opened[0].focused, 1);
  opened[0].closed = true;
  intervalCallback();
  assert.equal(context.__popup.browserPopups.agent, null, "closed popup handle was not cleared");
  await context.__popup.openPopupWindow("agent");
  assert.equal(opened.length, 2, "a closed popup must be recreated");

  // --- P0: agent popup closing during agQuickOverview() ---
  {
    const calls = [];
    let resolveQuick;
    const quickCtx = {
      AbortController, AbortSignal, URLSearchParams, setTimeout: fn => fn(),
      setInterval: () => 1, clearInterval() {},
      location: { search: "?popup=agent" },
      window: {}, API_TOKEN: "tok", SESSION_ID: "popup-agent-1",
      S: { agent: { running: false, quickBusy: false }, fwPath: "", fwLastDir: "" },
      $: () => ({ value: "current_target", disabled: false, textContent: "" }),
      toast() {}, agentPoll: async () => {},
      fetch: async (url, opts) => { calls.push([url, JSON.parse(opts.body).popup_task]); return { ok: true }; },
      api: async (url, opts) => {
        if (url === "/api/ui/popup-reserve") return { popup_task: "quick-lease-1" };
        calls.push([url, opts.body.popup_task, Boolean(opts.signal)]);
        return new Promise((resolve, reject) => {
          resolveQuick = resolve;
          if (opts.signal) opts.signal.addEventListener("abort", () => reject(Object.assign(Error("aborted"), { name: "AbortError" })));
        });
      },
    };
    const h = appSource.slice(appSource.indexOf("const popupKind ="), appSource.indexOf("const API_TIMEOUT_DEFAULT_MS ="));
    const q = appSource.slice(appSource.indexOf("async function agQuickOverview()"), appSource.indexOf("async function agRefreshContext()"));
    vm.runInNewContext(h + q, quickCtx);
    const p = quickCtx.agQuickOverview();
    await new Promise(setImmediate);
    assert.deepEqual(calls[0], ["/api/agent/quick", "quick-lease-1", true]);
    await quickCtx.stopPopupTasks();
    await p;
    assert.ok(calls.some(c => c[0] === "/api/ui/popup-stop" && c[1] === "quick-lease-1"), calls);
  }

  // --- P0: model popup closing during mdlLoadStrings() ---
  {
    const calls = [];
    const modelSource = fs.readFileSync(path.join(root, "web", "js", "model.js"), "utf8");
    const node = { disabled: false, textContent: "", innerHTML: "" };
    const mdlCtx = {
      AbortController, AbortSignal, URLSearchParams, setTimeout: fn => fn(),
      setInterval: () => 1, clearInterval() {},
      location: { search: "?popup=model" },
      window: {}, API_TOKEN: "tok", SESSION_ID: "popup-model-1",
      MDL: { path: "sample.gguf", busy: false, stringsLoaded: false, requestSeq: 1 },
      $: () => node, esc: s => String(s), hx: n => "0x" + n.toString(16), fmtSize: n => String(n),
      toast() {},
      fetch: async (url, opts) => { calls.push([url, JSON.parse(opts.body).popup_task]); return { ok: true }; },
      api: async (url, opts) => {
        if (url === "/api/ui/popup-reserve") return { popup_task: "scan-lease-1" };
        calls.push([url, opts.headers && opts.headers["X-TakeApart-Popup-Task"], Boolean(opts.signal)]);
        return new Promise((_resolve, reject) => {
          if (opts.signal) opts.signal.addEventListener("abort", () => reject(Object.assign(Error("aborted"), { name: "AbortError" })));
        });
      },
    };
    const h = appSource.slice(appSource.indexOf("const popupKind ="), appSource.indexOf("const API_TIMEOUT_DEFAULT_MS ="));
    const s = modelSource.slice(modelSource.indexOf("async function mdlLoadStrings()"), modelSource.indexOf("function mdlReportText("));
    vm.runInNewContext(h + s, mdlCtx);
    const p = mdlCtx.mdlLoadStrings();
    await new Promise(setImmediate);
    assert.ok(calls[0][0].includes("popup_task=scan-lease-1"), calls[0]);
    assert.equal(calls[0][1], "scan-lease-1");
    assert.equal(calls[0][2], true);
    await mdlCtx.stopPopupTasks();
    await p;
    assert.ok(calls.some(c => c[0] === "/api/ui/popup-stop" && c[1] === "scan-lease-1"), calls);
  }

  // --- P0: observer popup role cannot claim owner tasks ---
  {
    const obsCtx = {
      AbortController, AbortSignal, URLSearchParams,
      location: { search: "?popup=agent&role=observer" },
      window: {}, API_TOKEN: "tok",
      api: async () => { throw Error("should not call reserve"); },
    };
    const h = appSource.slice(appSource.indexOf("const popupKind ="), appSource.indexOf("const API_TIMEOUT_DEFAULT_MS ="));
    vm.runInNewContext(h, obsCtx);
    assert.equal(obsCtx.isObserverPopup(), true);
    await assert.rejects(obsCtx.launchTask("/api/agent/quick", { method: "POST", body: {} }), /观察者/);
  }

  // --- P1: startup URL scrubbing removes token, path, and launch ---
  {
    const replaced = [];
    const bootCtx = {
      URLSearchParams, crypto: require("node:crypto"),
      window: {},
      location: { pathname: "/", search: "?popup=model&token=secret123&path=C%3A%5Csecret%5Cm.gguf&launch=abc999", hash: "" },
      history: { replaceState: (_s, _t, url) => replaced.push(url) },
    };
    const bootCode = appSource.slice(0, appSource.indexOf("/* ============================ state"));
    vm.runInNewContext(bootCode + "\nthis.__boot = { API_TOKEN, SESSION_ID };", bootCtx);
    assert.equal(bootCtx.__boot.API_TOKEN, "secret123");
    assert.ok(bootCtx.__boot.SESSION_ID.startsWith("popup-model-"), bootCtx.__boot.SESSION_ID);
    assert.equal(bootCtx.window.POPUP_SCRUBBED_PATH, "C:\\secret\\m.gguf");
    assert.equal(bootCtx.window.POPUP_LAUNCH_ID, "abc999");
    assert.deepEqual(replaced, ["/?popup=model"]);
  }

  // --- P1: api() workspace cancellation, timeout, and network disconnect state ---
  {
    const statusEl = { textContent: "", className: "", dataset: {} };
    const apiCtx = {
      AbortController, AbortSignal, URLSearchParams, setTimeout, clearTimeout,
      location: { search: "" }, window: {}, API_TOKEN: "tok", SESSION_ID: "main",
      $: id => id === "#statusMsg" ? statusEl : null,
      fetch: (_url, init) => new Promise((_resolve, reject) => {
        if (init.signal) {
          init.signal.addEventListener("abort", () => reject(Object.assign(Error("aborted"), { name: "AbortError" })));
        }
      }),
    };
    const block = appSource.slice(appSource.indexOf("const popupKind ="), appSource.indexOf("/* ============================ syntax coloring"));
    vm.runInNewContext(block, apiCtx);
    const req1 = apiCtx.api("/api/static/functions", { timeoutMs: 5000 });
    assert.equal(apiCtx.abortWorkspaceRequests("static"), 1);
    await assert.rejects(req1, /取消/);
    await assert.rejects(apiCtx.api("/api/static/functions", { timeoutMs: 25 }), /超时/);
    assert.equal(statusEl.dataset.netState, "disconnected");
    apiCtx.fetch = async () => { throw new TypeError("Failed to fetch"); };
    await assert.rejects(apiCtx.api("/api/health"), /断开连接/);
    apiCtx.fetch = async () => ({ ok: true, json: async () => ({ ok: true }), headers: { get: () => "" } });
    assert.deepEqual(await apiCtx.api("/api/health"), { ok: true });
    assert.equal(statusEl.dataset.netState, undefined);
  }

  console.log("POPUP UI SMOKE: PASS");
})().catch((error) => { console.error(error); process.exitCode = 1; }).finally(() => clearTimeout(deadline));
