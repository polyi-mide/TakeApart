// Run in a disposable project copy with Playwright and Edge installed.
const {chromium} = require("playwright");
const {spawn} = require("node:child_process");
const {randomUUID} = require("node:crypto");
const assert = require("node:assert/strict");
const token = randomUUID();
const server = spawn("python", ["-u", "-c", `
import socket, sys, tempfile, uvicorn, json, threading
from pathlib import Path
sys.path[:0] = [".", "tests"]
from smoke_fw_images import rk, sparse, build_tiny_ext, fit, jffs, ubifs
from takeapart import server, firmware
with tempfile.TemporaryDirectory() as tmp:
    base = Path(tmp)
    firmware.__file__ = str(base / "lib/firmware.py")
    for name, data in [("update.img", rk(sparse(build_tiny_ext(True, True)))),
                       ("boot.itb", fit()), ("a.jffs2", jffs("<")), ("b.ubifs", ubifs())]:
        (base / name).write_bytes(data)
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    print(json.dumps([sock.getsockname()[1], tmp]))
    service = uvicorn.Server(uvicorn.Config(server.app, lifespan="off", log_level="error"))
    def shutdown():
        sys.stdin.read()
        service.should_exit = True
    threading.Thread(target=shutdown, daemon=True).start()
    service.run(sockets=[sock])
`], {env:{...process.env, TAKEAPART_TOKEN:token}, stdio:["pipe","pipe","inherit"]});

(async () => {
  let browser;
  try {
    const [port, dir] = await new Promise((resolve,reject) => {
      server.stdout.once("data", data => resolve(JSON.parse(data.toString())));
      server.once("exit", () => reject(Error("server failed")));
    });
    browser = await chromium.launch({channel:"msedge", headless:true});
    const page = await browser.newPage({viewport:{width:1280,height:800}});
    page.setDefaultTimeout(12000);
    const errors = [];
    page.on("pageerror", e => errors.push(e.message));
    page.on("response", r => { if (r.status() >= 500) errors.push(r.url()); });
    await page.goto("http://127.0.0.1:" + port + "/?token=" + token);
    await page.locator('[data-ws="firmware"]').click();
    const scan = async name => {
      await page.fill("#fwPath", dir + "/" + name);
      await page.click("#btnFwGo");
    };
    const extract = async label => {
      const row = page.locator("#fwResults .fwrow").filter({hasText:label}).first();
      const result = page.waitForResponse(r => r.url().endsWith("/api/fw/extract"));
      await row.locator('[data-act="extract"]').click();
      const info = await (await result).json();
      assert(info.dir, JSON.stringify(info));
      return info;
    };
    const next = name => page.locator("#fwText div").filter({hasText:name}).locator("button").click();
    await scan("update.img");
    await extract("Rockchip RKFW");
    await next("rootfs.img");
    await extract("Android Sparse");
    await next("raw.img");
    const root = await extract("ext2/3/4");
    assert.equal(root.files, 2);
    await page.getByText("固件解包体检报告", {exact:false}).first().waitFor();
    await scan("boot.itb");
    assert.equal((await extract("U-Boot FIT")).files, 3);
    await page.locator("#fwText button").nth(2).waitFor();
    for (const [name, label] of [["a.jffs2","JFFS2"], ["b.ubifs","UBIFS"]]) {
      await scan(name);
      assert.equal((await extract(label)).files, 1);
      await page.getByText("固件解包体检报告", {exact:false}).first().waitFor();
    }
    assert.deepEqual(errors, []);
    console.log("PASS Edge RKFW -> Sparse -> ext4, FIT, JFFS2, UBIFS");
  } finally {
    if (browser) await browser.close();
    server.stdin.end();
    setTimeout(() => server.kill(), 5000).unref();
  }
})().catch(e => {console.error(e); process.exitCode = 1;});
