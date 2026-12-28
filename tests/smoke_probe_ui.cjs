/* Run from repo root with Playwright installed and Edge available. */
const {chromium} = require("playwright");
const {spawn} = require("node:child_process");
const {randomUUID} = require("node:crypto");
const assert = require("node:assert/strict");
const {createServer} = require("node:net");

// Consecutive fake servers must not reuse a port still closing on Windows.
const usedPorts = new Set();
async function nextProbePort() {
  for (let attempt = 0; attempt < 20; attempt++) {
    const port = await new Promise((resolve, reject) => {
      const listener = createServer();
      listener.once("error", reject);
      listener.listen(0, "127.0.0.1", () => {
        const {port} = listener.address();
        listener.close(err => err ? reject(err) : resolve(port));
      });
    });
    if (port >= 1024 && port <= 65533 && !usedPorts.has(port)) {
      usedPorts.add(port);
      return port;
    }
  }
  throw Error("No distinct local probe port available");
}

const token = randomUUID();
const server = spawn("python", ["-u", "-c", `
import sys, socket, uvicorn
sys.path.insert(0,"tests")
import smoke_probe
from takeapart import server as app, probe
app.hw.path = "board"
app.hw.model = {"components":[dict(comment="STM32F407VGT6",designator="U1")]}
probe.detect = lambda: {k:sys.executable for k in ("openocd","pyocd","jlink")}
probe.arguments = smoke_probe.fake_args
sock = socket.socket()
sock.bind(("127.0.0.1",0))
print(sock.getsockname()[1])
uvicorn.Server(uvicorn.Config(app.app,lifespan="off",log_level="error")).run(sockets=[sock])
`], {env:{...process.env, TAKEAPART_TOKEN:token}, stdio:["ignore","pipe","inherit"]});
(async () => {
  let browser;
  try {
    const port = await new Promise((resolve,reject) => {
      server.stdout.once("data", d => resolve(Number(d.toString().trim())));
      server.once("exit", () => reject(Error("test server failed")));
    });
    browser = await chromium.launch({channel:"msedge",headless:true});
    const page = await browser.newPage({viewport:{width:1280,height:800}});
    page.setDefaultTimeout(10000);
    const errors = [];
    page.on("response", r => {
      if (r.status() >= 500) errors.push(new URL(r.url()).pathname);
    });
    page.on("pageerror", e => errors.push(e.message));
    const L = s => page.locator(s);
    await page.route("**/api/debug/probe", async route => {
      const response = await route.fetch();
      await route.fulfill({response,json:{...await response.json(),tools:{}}});
    }, {times:1});
    await page.goto("http://127.0.0.1:" + port + "/?token=" + token);
    await L('[data-ws="hardware"]').click();
    await L('[data-hwtab="debug"]').click();
    await L("#btnHwProbe").click();
    await page.waitForFunction(() => document.querySelector("#probeHint").textContent.includes("PATH"));
    assert(await L("#probeConnect").isDisabled());
    await L("#probeRefresh").click();
    await page.waitForFunction(() => !document.querySelector("#probeConnect").disabled);
    assert.equal(await L("#probeTarget").inputValue(), "stm32f4x");
    for (const [kind, target] of [["pyocd","stm32f407vg"],["jlink","STM32F407VG"],["openocd","stm32f4x"]]) {
      await L("#probeKind").selectOption(kind);
      assert.equal(await L("#probeTarget").inputValue(),target);
    }
    if (process.env.PROBE_PREVIEW) await L("#probePanel").screenshot({path:process.env.PROBE_PREVIEW});
    console.log("PASS detection, missing dependency, device defaults");
    await L("#probePort").fill(String(port));
    await L("#probeConnect").click();
    await page.waitForFunction(() => document.querySelector("#probeMessage").textContent.includes("占用"));
    for (const kind of ["openocd", "pyocd", "jlink"]) {
      await L("#probeKind").selectOption(kind);
      await L("#probePort").fill(String(await nextProbePort()));
      await L("#probeConnect").click();
      await L("#probeWatch, #probeMessage.error").filter({visible:true}).first().waitFor();
      assert(await L("#probeWatch").isVisible(), kind + ": " + await L("#probeMessage").innerText());
      await page.waitForTimeout(1100);
      assert.match(await L("#probeMessage").innerText(),/08000100/);
      await L("#probeAddr").fill("0x40020010");
      await L("#probeRead").click();
      await page.waitForFunction(() => document.querySelector("#probeValue").textContent === "0x00000002");
      assert(await L("#probeValue").evaluate(e=>e.classList.contains("changed")));
      assert(await L("#probePanel").evaluate(e=>e.scrollWidth<=e.clientWidth));
      await L(kind === "pyocd" ? "#btnDbgStop" : "#probeDisconnect").click();
      await L("#probeWatch").waitFor({state:"hidden"});
      await page.waitForFunction(() => !document.querySelector("#probeConnect").disabled);
      console.log("PASS",kind,"reset, two reads, disconnect");
    }
    assert.deepEqual(errors,[]);
  } finally {
    if (browser) await browser.close();
    server.kill();
  }
})().catch(e => {console.error(e); process.exitCode=1;});
