/* Browser popup handle regression. No browser or network is required. */
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const root = path.resolve(__dirname, "..");
const source = fs.readFileSync(path.join(root, "web", "js", "features.js"), "utf8");
assert.match(source, /if \(POPUP_MODE === "agent"\)[\s\S]*\/api\/agent\/stop[\s\S]*keepalive:\s*true/,
  "closing an agent popup must always best-effort stop its backend task");
assert.match(source, /POPUP_MODE === "model"[\s\S]*\/api\/model\/close[\s\S]*keepalive:\s*true/,
  "closing a model popup must best-effort clear the backend model context");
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

(async () => {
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
  console.log("POPUP UI SMOKE: PASS");
})().catch((error) => { console.error(error); process.exitCode = 1; });
