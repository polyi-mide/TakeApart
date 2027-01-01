/* TakeApart 模型分析工作区 —— 通用模型文件静态分析（只读，不加载、不执行模型代码） */
const MDL = {
  path: "", data: null, busy: false, stringsLoaded: false, lastOffset: 0,
  closePromise: null, requestSeq: 0,
};
const MDL_RUN = { loaded: false, cfg: null, detected: {}, userSet: false, busy: false };
const MDL_STRUCT_FMTS = new Set(["gguf", "safetensors"]);
const MDL_META_EDITABLE = new Set(["UINT8", "INT8", "UINT16", "INT16", "UINT32", "INT32",
  "FLOAT32", "BOOL", "STRING", "UINT64", "INT64", "FLOAT64", "string"]);

function mdlState() { return MDL; }
window.mdlIsBusy = () => MDL.busy;

function mdlChip(text, cls) {
  const el = $("#mdlFormatChip");
  if (!el) return;
  el.textContent = text;
  el.className = "chip " + (cls || "gray");
}

function mdlParseOff(s) {
  s = String(s || "").trim().replace(/^0x/i, "");
  if (!s) return 0;
  const n = parseInt(s, 16);
  return Number.isFinite(n) && n >= 0 ? n : 0;
}

/* ---------------- open / close ---------------- */
async function mdlOpen(path) {
  path = String(path || "").trim().replace(/^"|"$/g, "");
  if (!path) { toast("请输入模型文件路径", "error"); return; }
  // Serialize opens behind any in-flight close.
  if (MDL.closePromise) await MDL.closePromise;
  if (MDL.busy) { toast("上一个文件还在分析中", "error", 2400); return; }
  const requestSeq = ++MDL.requestSeq;
  if (typeof abortWorkspaceRequests === "function") abortWorkspaceRequests("model", "switch-file");
  MDL.busy = true;
  mdlChip("分析中…", "busy");
  $("#mdlInfo").textContent = "";
  try {
    const d = await launchTask("/api/model/open", {
      method: "POST", workspace: "model", longTask: true, body: { path },
    });
    if (requestSeq !== MDL.requestSeq) return;
    MDL.path = d.path || path;
    MDL.data = d;
    MDL.stringsLoaded = false;
    const stringsBtn = $("#btnMdlStrings");
    if (stringsBtn) stringsBtn.disabled = false;
    $("#mdlPath").value = MDL.path;
    $("#mdlTensorFilter").value = "";
    const layerFilter = $("#mdlLayerFilter");
    if (layerFilter) layerFilter.value = "";
    $("#mdlMetaFilter").value = "";
    mdlChip(d.format_name || d.format || "未知", "ok");
    const counts = d.counts || {};
    const bits = [fmtSize(d.size || 0)];
    if (counts.tensors != null) bits.push(`${counts.tensors} 张量`);
    const layerCount = counts.layers != null ? counts.layers : (d.layers || []).length;
    if (layerCount > 0) bits.push(`${layerCount} 层`);
    if (counts.members != null) bits.push(`${counts.members} 成员`);
    $("#mdlInfo").textContent = bits.join(" · ");
    if (!document.body.classList.contains("model-floating") && !document.body.dataset.popup) {
      setWorkspace("model");
    }
    mdlRenderAll(d);
    await mdlLoadHex(0, requestSeq);
    if (requestSeq !== MDL.requestSeq) return;
    toast(`${d.name} · ${d.format_name || d.format}`, "ok", 2600);
  } catch (e) {
    if (requestSeq !== MDL.requestSeq) return;
    // A failed switch must invalidate the previous model view as well. Keep
    // stale tensors/metadata out of the UI and clear the assistant's active
    // model context before showing the error.
    await mdlClose();
    mdlChip("打开失败", "err");
    status(e.message, true);
    toast(e.message, "error", 6000);
  } finally {
    if (requestSeq === MDL.requestSeq) MDL.busy = false;
  }
}

async function _mdlCloseImpl() {
  // Invalidate queued requestAnimationFrame batches before clearing panes.
  // Otherwise a closed model can have rows appended back into the UI.
  for (const id of ["#mdlTensorList", "#mdlLayerList", "#mdlMetaList"]) {
    const box = $(id);
    if (box) box._mdlRenderToken = (box._mdlRenderToken || 0) + 1;
  }
  MDL.busy = true;
  MDL.path = "";
  MDL.data = null;
  MDL.stringsLoaded = false;
  if (typeof abortWorkspaceRequests === "function") abortWorkspaceRequests("model", "close");
  if (popupKind) {
    await stopPopupTasks();
  } else {
    try { await api("/api/model/stop", { method: "POST" }); } catch (e) { /* best effort */ }
    try { await api("/api/model/close", { method: "POST" }); } catch (e) { /* best effort */ }
  }
  mdlResetView();
}

function mdlResetView() {
  $("#mdlPath").value = "";
  mdlChip("未打开", "gray");
  $("#mdlInfo").textContent = "";
  $("#mdlSummaryList").innerHTML = "";
  $("#mdlTypes").innerHTML = "";
  $("#mdlTensorList").innerHTML = "";
  $("#mdlTensorCount").textContent = "";
  const layerList = $("#mdlLayerList");
  if (layerList) layerList.innerHTML = "";
  const layerCount = $("#mdlLayerCount");
  if (layerCount) layerCount.textContent = "";
  const layerFilter = $("#mdlLayerFilter");
  if (layerFilter) layerFilter.value = "";
  $("#mdlMetaList").innerHTML = "";
  $("#mdlSecurityList").innerHTML = `<div class="panehint">打开模型文件后显示安全审计结果</div>`;
  $("#mdlGlobals").innerHTML = "";
  $("#mdlStorages").innerHTML = "";
  $("#mdlStringList").innerHTML = "";
  $("#mdlStringsInfo").textContent = "按需扫描，默认读取前 8MB";
  const stringsBtn = $("#btnMdlStrings");
  if (stringsBtn) stringsBtn.disabled = false;
  $("#mdlHex").innerHTML = "";
  $("#mdlHexInfo").textContent = "";
  $("#mdlRunOut").textContent = "";
  $("#mdlRunInfo").textContent = "";
  $("#mdlRunInput").value = "";
  $("#mdlEditMsg").textContent = "";
  $("#mdlDetailTitle").textContent = "详情";
  $("#mdlDetail").className = "mdldetail dim";
  $("#mdlDetail").textContent = "点击张量 / 字符串 / 全局引用查看详情，并可跳转十六进制";
  MDL.busy = false;
}

async function mdlClose() {
  if (MDL.closePromise) return MDL.closePromise;
  // Invalidate every model request before waiting for the backend close. A
  // slow open/hex/strings response must not resurrect a model after the user
  // closed the page or its floating window.
  MDL.requestSeq += 1;
  // Serialize repeated close clicks so a second click cannot clear busy while
  // the first backend close request is still in flight.
  const task = _mdlCloseImpl();
  MDL.closePromise = task;
  try {
    await task;
  } finally {
    if (MDL.closePromise === task) MDL.closePromise = null;
  }
}

/* ---------------- renderers ---------------- */
function mdlKv(k, v) {
  return `<div class="mdlkv"><span class="k">${esc(k)}</span><span class="v">${esc(v)}</span></div>`;
}

function mdlRenderAll(d) {
  const sum = (d.summary || []).map(([k, v]) => mdlKv(k, v));
  for (const n of d.notes || []) sum.push(mdlKv("备注", n));
  $("#mdlSummaryList").innerHTML = sum.join("") || `<div class="panehint">无概要信息</div>`;

  const types = d.tensor_types || [];
  $("#mdlTypes").innerHTML = types.length
    ? types.map(([name, desc]) => `<div class="mdlrow"><span class="mn">${esc(name)}</span><span class="mt">${esc(desc)}</span></div>`).join("")
    : `<div class="panehint">无张量类型信息</div>`;

  mdlRenderTensors();
  mdlRenderLayers();
  mdlRenderMeta();
  mdlRenderSecurity(d);
}

function mdlRenderRows(container, rows, render, emptyHtml) {
  const box = $(container);
  if (!box) return;
  const token = (box._mdlRenderToken || 0) + 1;
  box._mdlRenderToken = token;
  box.innerHTML = "";
  if (!rows.length) {
    box.innerHTML = emptyHtml;
    return;
  }
  let pos = 0;
  // Bind the WebIDL method explicitly. Some embedded WebViews throw
  // "Illegal invocation" when requestAnimationFrame is detached.
  const schedule = typeof window.requestAnimationFrame === "function"
    ? (fn) => window.requestAnimationFrame(fn)
    : (fn) => window.setTimeout(fn, 0);
  const append = () => {
    if (box._mdlRenderToken !== token) return;
    const frag = document.createDocumentFragment();
    const end = Math.min(rows.length, pos + 200);
    for (; pos < end; pos++) {
      const holder = document.createElement("div");
      holder.innerHTML = render(rows[pos]);
      while (holder.firstChild) frag.appendChild(holder.firstChild);
    }
    box.appendChild(frag);
    if (pos < rows.length) schedule(append);
  };
  append();
}

function mdlRenderTensors() {
  const list = (MDL.data && MDL.data.tensors) || [];
  const q = ($("#mdlTensorFilter").value || "").trim().toLowerCase();
  const match = q ? list.filter((t) => (`${t.name} ${t.dtype}`).toLowerCase().includes(q)) : list;
  const shown = match.slice(0, 3000);
  mdlRenderRows("#mdlTensorList", shown,
    (t) => `<div class="mdlrow" data-tensor="${esc(t.name)}" title="${esc(t.name)} · ${esc(t.dtype)} · ${esc(t.shape)}">
        <span class="mn">${esc(t.name)}</span><span class="mt">${esc(t.dtype)}</span><span class="mo">${hx(t.offset)}</span>
      </div>`,
    `<div class="panehint">${list.length ? "没有匹配的张量" : "该格式没有解析出张量列表"}</div>`);
  $("#mdlTensorCount").textContent =
    `共 ${list.length} · 匹配 ${match.length}` + (match.length > shown.length ? ` · 仅显示前 ${shown.length}` : "");
}

function mdlLayerLabel(layer, idx) {
  const name = layer.name || `layer_${idx + 1}`;
  const op = layer.op_type || layer.type || layer.op || layer.dtype || "";
  const ins = layer.inputs || layer.bottoms || layer.bottom || [];
  const outs = layer.outputs || layer.tops || layer.top || [];
  const io = (ins.length || outs.length) ? `${ins.length}→${outs.length}` : (layer.blobs != null ? `${layer.blobs} blob` : "");
  return { name: String(name), op: String(op), io, ins, outs };
}

function mdlRenderLayers() {
  const box = $("#mdlLayerList");
  if (!box) return;
  const list = (MDL.data && MDL.data.layers) || [];
  const q = (($("#mdlLayerFilter") && $("#mdlLayerFilter").value) || "").trim().toLowerCase();
  const indexed = list.map((item, idx) => ({ item, idx }));
  const match = q ? indexed.filter(({ item, idx }) => {
    const info = mdlLayerLabel(item, idx);
    const hay = `${info.name} ${info.op} ${info.ins.join(" ")} ${info.outs.join(" ")}`.toLowerCase();
    return hay.includes(q);
  }) : indexed;
  const shown = match.slice(0, 3000);
  mdlRenderRows("#mdlLayerList", shown,
    ({ item, idx }) => {
      const info = mdlLayerLabel(item, idx);
      return `<div class="mdlrow" data-layer-idx="${idx}" title="${esc(info.name)} · ${esc(info.op)}">
        <span class="mn">#${idx + 1} ${esc(info.name)}</span>
        <span class="mt">${esc(info.op)}</span>
        <span class="mo">${esc(info.io)}</span>
      </div>`;
    },
    `<div class="panehint">${list.length ? "没有匹配的算子层" : "该格式没有解析出算子/网络层级（常见于 Paddle / Caffe / TFLite / ncnn / ONNX）"}</div>`);
  const cnt = $("#mdlLayerCount");
  if (cnt) {
    const total = (MDL.data && MDL.data.counts && MDL.data.counts.layers) || list.length;
    const truncNote = total > list.length ? `（总计 ${total}，仅返回前 ${list.length}）` : "";
    cnt.textContent = `已解析 ${list.length} · 匹配 ${match.length}${truncNote}`
      + (match.length > shown.length ? ` · 仅显示前 ${shown.length}` : "");
  }
}

function mdlSelectLayer(idx) {
  const list = (MDL.data && MDL.data.layers) || [];
  const layer = list[idx];
  if (!layer) return;
  $$("#mdlLayerList .mdlrow").forEach((r) => r.classList.toggle("active", Number(r.dataset.layerIdx) === idx));
  const info = mdlLayerLabel(layer, idx);
  const rows = [
    ["序号", `#${idx + 1}`],
    ["名称", info.name],
    ["算子 / 类型", info.op || "-"],
  ];
  if (layer.subgraph != null) rows.push(["子图", String(layer.subgraph)]);
  if (info.ins.length) rows.push(["输入 / Bottom", info.ins.join(", ")]);
  if (info.outs.length) rows.push(["输出 / Top", info.outs.join(", ")]);
  if (layer.blobs != null) rows.push(["权重 Blob 数", String(layer.blobs)]);
  if (layer.blob_bytes != null) rows.push(["Blob 体积", fmtSize(layer.blob_bytes)]);
  if (layer.shape != null) rows.push(["形状", Array.isArray(layer.shape) ? `[${layer.shape.join(" × ")}]` : String(layer.shape)]);
  if (layer.params_text) rows.push(["参数", String(layer.params_text)]);
  if (layer.attrs && typeof layer.attrs === "object" && Object.keys(layer.attrs).length) {
    rows.push(["属性", JSON.stringify(layer.attrs).slice(0, 600)]);
  }
  mdlShowDetail(`层级：${info.name}`, rows, layer.offset > 0 ? layer.offset : null);
}

function mdlRenderMeta() {
  const list = (MDL.data && MDL.data.metadata) || [];
  const q = ($("#mdlMetaFilter").value || "").trim().toLowerCase();
  const match = q ? list.filter((m) => (`${m.key} ${m.value}`).toLowerCase().includes(q)) : list;
  const shown = match.slice(0, 3000);
  mdlRenderRows("#mdlMetaList", shown, (m) => mdlKv(m.key, m.value),
    `<div class="panehint">${list.length ? "没有匹配项" : "该格式没有元数据"}</div>`);
}

const MDL_LEVEL_CLASS = { high: "high", warn: "warn", info: "info", ok: "ok", danger: "danger", external: "external" };
const MDL_LEVEL_BADGE = { danger: "危险", warn: "可疑", external: "外部", ok: "常规" };

function mdlRenderSecurity(d) {
  const findings = d.findings || [];
  $("#mdlSecurityList").innerHTML = findings.length
    ? findings.map((f) => {
        const cls = MDL_LEVEL_CLASS[f.level] || "info";
        const badge = f.level === "high" ? "高危" : f.level === "warn" ? "警告" : "提示";
        return `<div class="mdlfind ${cls}"><div class="ft">${esc(badge)} · ${esc(f.title)}</div><div class="fd">${esc(f.detail)}</div></div>`;
      }).join("")
    : `<div class="mdlfind ok"><div class="ft">未发现安全风险项</div><div class="fd">静态审计没有发现危险全局引用或结构异常；这不等于文件绝对安全。</div></div>`;

  const globals = d.globals || [];
  $("#mdlGlobals").innerHTML = globals.length
    ? globals.map((g) => `<div class="mdlrow" data-global="${esc(g.name)}" data-pos="${g.pos}">
        <span class="mn"><span class="mdlbadge ${MDL_LEVEL_CLASS[g.level] || "external"}">${MDL_LEVEL_BADGE[g.level] || esc(g.level)}</span>${esc(g.name)}</span>
        <span class="mo">×${g.count}</span><span class="mo">${hx(g.pos)}</span>
      </div>`).join("")
    : `<div class="panehint">无（该格式不包含 pickle 全局引用）</div>`;

  const st = d.storages || [];
  $("#mdlStorages").innerHTML = st.length
    ? st.map((s) => `<div class="mdlrow" data-storage="${esc(s.key)}">
        <span class="mn">${esc(s.member || ("data/" + s.key))}</span>
        <span class="mt">${esc(s.dtype)}</span><span class="mo">${s.numel} 元素 / ${fmtSize(s.bytes || 0)}</span>
      </div>`).join("")
    : `<div class="panehint">无独立存储块</div>`;
}

/* ---------------- detail ---------------- */
function mdlShowDetail(title, rows, offset) {
  $("#mdlDetailTitle").textContent = title;
  const box = $("#mdlDetail");
  box.className = "mdldetail";
  box.innerHTML = rows.map(([k, v]) => mdlKv(k, v)).join("") +
    (offset != null ? `<div style="margin-top:8px;"><button id="mdlDetailJump" class="ghost small">跳转十六进制 ${hx(offset)}</button></div>` : "");
  if (offset != null) {
    const btn = $("#mdlDetailJump");
    if (btn) btn.addEventListener("click", () => mdlLoadHex(offset));
  }
}

function mdlSelectTensor(name) {
  const t = ((MDL.data && MDL.data.tensors) || []).find((x) => x.name === name);
  if (!t) return;
  $$("#mdlTensorList .mdlrow").forEach((r) => r.classList.toggle("active", r.dataset.tensor === name));
  const shape = Array.isArray(t.shape) ? `[${t.shape.join(" × ")}]` : String(t.shape || "?");
  mdlShowDetail(`张量：${t.name}`, [
    ["名称", t.name],
    ["dtype", t.dtype],
    ["shape", shape],
    ["参数量", Number(t.params || 0).toLocaleString()],
    ["字节数", fmtSize(t.bytes || 0)],
    ["文件偏移", hx(t.offset)],
  ], t.offset);
}

function mdlSelectGlobal(name, pos) {
  const g = ((MDL.data && MDL.data.globals) || []).find((x) => x.name === name);
  $$("#mdlGlobals .mdlrow").forEach((r) => r.classList.toggle("active", r.dataset.global === name));
  if (!g) return;
  const lv = { danger: "危险（反序列化可能执行）", warn: "可疑（需结合来源判断）", external: "外部 / 自定义引用", ok: "常规库引用" }[g.level] || g.level;
  mdlShowDetail(`全局引用：${g.name}`, [
    ["名称", g.name],
    ["判定", lv],
    ["出现次数", g.count],
    ["首次位置", hx(g.pos)],
  ], pos);
}

/* ---------------- hex ---------------- */
async function mdlLoadHex(offset, requestSeq = MDL.requestSeq) {
  if (!MDL.path) return;
  const path = MDL.path;
  offset = Math.max(0, Number(offset) || 0);
  const len = Math.min(65536, Math.max(16, parseInt($("#mdlHexLen").value, 10) || 512));
  try {
    const r = await launchTask(
      `/api/model/hex?path=${encodeURIComponent(path)}&offset=${offset}&size=${len}`,
      { method: "GET", workspace: "model" },
    );
    if (requestSeq !== MDL.requestSeq || MDL.path !== path) return;
    $("#mdlHex").innerHTML = (r.lines || []).map((l) => {
      const hex = l.hex.split(" ").map((b) => b.padEnd(2, " ")).join(" ").padEnd(47, " ");
      return `<div class="hexline"><span class="ha">${l.addr.toString(16).padStart(8, "0")}</span>  <span class="hb">${esc(hex)}</span>  <span class="hc">${esc(l.ascii)}</span></div>`;
    }).join("") || `<div class="panehint">没有数据（偏移超出文件末尾？）</div>`;
    $("#mdlHexInfo").textContent = `${hx(r.offset)} · ${fmtSize(r.size)} / 文件 ${fmtSize(r.file_size)}`;
    $("#mdlHexAddr").value = hx(r.offset);
    MDL.lastOffset = r.offset;
  } catch (e) {
    if (requestSeq !== MDL.requestSeq || MDL.path !== path) return;
    toast(e.message, "error", 4000);
  }
}

/* ---------------- strings ---------------- */
async function mdlLoadStrings() {
  if (!MDL.path || MDL.busy) return;
  if (MDL.stringsLoaded) return;
  const requestSeq = MDL.requestSeq;
  const path = MDL.path;
  const btn = $("#btnMdlStrings");
  btn.disabled = true;
  $("#mdlStringsInfo").textContent = "扫描中…";
  try {
    const r = await launchTask(
      `/api/model/strings?path=${encodeURIComponent(path)}&max_bytes=${8 * 1024 * 1024}&limit=3000`,
      { method: "GET", workspace: "model", longTask: true },
    );
    if (requestSeq !== MDL.requestSeq || MDL.path !== path) return;
    const rows = r.strings || [];
    MDL.stringsLoaded = true;
    $("#mdlStringList").innerHTML = rows.slice(0, 2000).map((s) =>
      `<div class="mdlstr" data-off="${s.offset}" data-enc="${esc(s.enc)}" title="${esc(s.text)}">
        <span class="sa">${hx(s.offset)}</span><span class="st">${esc(s.text)}</span></div>`).join("")
      || `<div class="panehint">没有发现可打印字符串</div>`;
    $("#mdlStringsInfo").textContent =
      `扫描 ${fmtSize(r.scanned)} · 命中 ${rows.length}` + (r.truncated ? " · 仅前 8MB" : "");
  } catch (e) {
    if (requestSeq !== MDL.requestSeq || MDL.path !== path) return;
    $("#mdlStringsInfo").textContent = "扫描失败";
    toast(e.message, "error", 4000);
  } finally {
    if (requestSeq === MDL.requestSeq && MDL.path === path) btn.disabled = false;
  }
}

/* ---------------- export ---------------- */
function mdlReportText(d) {
  const lines = [];
  lines.push("TakeApart 模型分析报告");
  lines.push(`文件: ${d.path}`);
  lines.push(`格式: ${d.format_name || d.format}`);
  lines.push(`大小: ${d.size} 字节`);
  lines.push(`时间: ${new Date().toLocaleString()}`);
  lines.push("", "[概览]");
  for (const [k, v] of d.summary || []) lines.push(`${k}: ${v}`);
  if ((d.notes || []).length) lines.push("", "[备注]"), lines.push(...d.notes);
  const md = d.metadata || [];
  if (md.length) {
    lines.push("", `[元数据] (${md.length})`);
    for (const m of md.slice(0, 1000)) lines.push(`${m.key} = ${m.value}`);
    if (md.length > 1000) lines.push(`… 其余 ${md.length - 1000} 条省略`);
  }
  const ts = d.tensors || [];
  if (ts.length) {
    lines.push("", `[张量] (${ts.length})`);
    for (const t of ts.slice(0, 5000)) {
      lines.push(`${t.name}\t${t.dtype}\t[${(t.shape || []).join(",")}]\toffset=${hx(t.offset)}\tbytes=${t.bytes}`);
    }
    if (ts.length > 5000) lines.push(`… 其余 ${ts.length - 5000} 个省略`);
  }
  const ls = d.layers || [];
  if (ls.length) {
    lines.push("", `[算子 / 网络层级] (${ls.length})`);
    for (let i = 0; i < Math.min(ls.length, 3000); i++) {
      const info = mdlLayerLabel(ls[i], i);
      lines.push(`#${i + 1}\t${info.name}\t${info.op}\tin=[${info.ins.join(",")}]\tout=[${info.outs.join(",")}]`);
    }
    if (ls.length > 3000) lines.push(`… 其余 ${ls.length - 3000} 层省略`);
  }
  const fs = d.findings || [];
  if (fs.length) {
    lines.push("", "[安全审计]");
    for (const f of fs) lines.push(`- (${f.level}) ${f.title}：${f.detail}`);
  }
  const gs = d.globals || [];
  if (gs.length) {
    lines.push("", "[全局引用]");
    for (const g of gs) lines.push(`${g.level}\t${g.name}\t×${g.count}\t@${hx(g.pos)}`);
  }
  const ss = d.storages || [];
  if (ss.length) {
    lines.push("", "[持久化存储]");
    for (const s of ss) lines.push(`${s.member}\t${s.dtype}\t${s.numel} 元素\t${s.bytes} 字节`);
  }
  return lines.join("\n") + "\n";
}

async function mdlExport() {
  if (!MDL.data) { toast("先打开一个模型文件", "error"); return; }
  const name = basename(MDL.data.path || MDL.path).replace(/\.[^.]+$/, "") + ".model.txt";
  try {
    const r = await api("/api/export", { method: "POST", body: { name, text: mdlReportText(MDL.data) } });
    toast(`报告已导出：${r.path}`, "ok", 5000);
  } catch (e) {
    toast(e.message, "error", 5000);
  }
}

/* ---------------- edit / save-as ---------------- */
function mdlSuggestOut(p) {
  const m = /(\.[^./\\]+)$/.exec(p || "");
  return m ? p.slice(0, -m[1].length) + ".edited" + m[1] : (p || "") + ".edited";
}

function mdlMetaEditable(fmt, type, value) {
  if (!MDL_META_EDITABLE.has(type)) return false;
  if (type === "STRING" && String(value).endsWith("…")) return false;
  return fmt === "gguf" || (fmt === "safetensors" && type === "string");
}

function mdlEditRenderTensors() {
  const list = (MDL.data && MDL.data.tensors) || [];
  const q = ($("#mdlEditTensorFilter").value || "").trim().toLowerCase();
  const match = q ? list.filter((t) => t.name.toLowerCase().includes(q)) : list;
  const shown = match.slice(0, 300);
  $("#mdlEditTensors").innerHTML = shown.map((t) => `<div class="mdleditrow" data-tensor="${esc(t.name)}">
      <span class="ek" title="${esc(t.name)}">${esc(t.name)}</span>
      <input data-mrename spellcheck="false" placeholder="新名称（留空不变）">
      <span class="del"><label><input type="checkbox" data-tdel> 删除</label></span>
    </div>`).join("") || `<div class="panehint">${list.length ? "没有匹配的张量" : "该格式没有张量列表"}</div>`;
  if (match.length > shown.length) {
    $("#mdlEditTensors").insertAdjacentHTML("beforeend",
      `<div class="panehint">仅显示前 ${shown.length} / 匹配 ${match.length}，请用过滤缩小范围</div>`);
  }
}

function mdlAddPatchRow(prefill) {
  const box = $("#mdlEditPatches");
  const div = document.createElement("div");
  div.className = "mdleditrow patchrow";
  div.innerHTML = `<input data-poff class="pro" spellcheck="false" placeholder="偏移 0x0" value="${prefill ? hx(prefill) : ""}">
    <input data-phex class="pro" spellcheck="false" placeholder="十六进制字节，如 90 90 48 8B">
    <button class="ghost small" data-pdel title="移除这一行">×</button>`;
  box.appendChild(div);
  div.querySelector("[data-pdel]").addEventListener("click", () => div.remove());
}

function mdlOpenEdit() {
  const d = MDL.data;
  if (!d) { toast("先打开模型文件", "error"); return; }
  $("#mdlEditOut").value = mdlSuggestOut(MDL.path);
  $("#mdlEditMsg").textContent = "";
  const structural = MDL_STRUCT_FMTS.has(d.format);
  $("#mdlEditStruct").style.display = structural ? "" : "none";
  $("#mdlEditHint").textContent = structural
    ? "保存后会重新解析新文件并自检（结构 + 抽样哈希 + 元数据差异），然后自动打开它。原文件不会被改动。"
    : "当前格式不支持结构化编辑，只能用字节补丁另存；保存后会自动自检并打开新文件。";
  if (structural) {
    const rows = d.metadata || [];
    const cap = rows.slice(0, 300);
    $("#mdlEditMeta").innerHTML = cap.map((m) => {
      const orig = String(m.value ?? "");
      const can = mdlMetaEditable(d.format, m.type, orig);
      return `<div class="mdleditrow" data-key="${esc(m.key)}" data-orig="${esc(orig)}">
        <span class="ek" title="${esc(m.key)}">${esc(m.key)}<span class="dim"> · ${esc(m.type)}</span></span>
        <input data-mval spellcheck="false" value="${esc(orig)}"${can ? "" : ` disabled title="数组 / 复合类型或超长文本，暂不支持编辑"`}>
        <span class="del">${can ? '<label><input type="checkbox" data-mdel> 删除</label>' : ""}</span>
      </div>`;
    }).join("") || `<div class="panehint">该格式没有可编辑的元数据</div>`;
    $("#mdlEditMetaNote").textContent = rows.length > 300 ? `（显示前 300 / 共 ${rows.length}）` : "";
  }
  $("#mdlEditTensorFilter").value = "";
  mdlEditRenderTensors();
  $("#mdlEditPatches").innerHTML = "";
  mdlAddPatchRow(MDL.lastOffset || 0);
  openModal("mdlEditModal");
}

async function mdlSaveEdit() {
  const d = MDL.data;
  if (!d) return;
  const src = MDL.path;
  const requestSeq = MDL.requestSeq;
  const out = ($("#mdlEditOut").value || "").trim();
  const msg = $("#mdlEditMsg");
  if (!out) { msg.textContent = "请填写输出路径"; return; }
  const norm = (p) => p.replace(/\//g, "\\").toLowerCase();
  if (norm(out) === norm(src)) { msg.textContent = "输出路径不能与原文件相同（原文件必须保留）"; return; }

  const structural = MDL_STRUCT_FMTS.has(d.format);
  const meta = [], metaDelete = [], rename = [], delTensors = [];
  if (structural) {
    $$("#mdlEditMeta .mdleditrow").forEach((row) => {
      const key = row.dataset.key;
      const val = row.querySelector("[data-mval]");
      if (!val || val.disabled) return;
      const del = row.querySelector("[data-mdel]");
      if (del && del.checked) { metaDelete.push(key); return; }
      if (val.value !== row.dataset.orig) meta.push({ key, value: val.value });
    });
    $$("#mdlEditTensors .mdleditrow").forEach((row) => {
      const name = row.dataset.tensor;
      if (!name) return;
      const del = row.querySelector("[data-tdel]");
      if (del && del.checked) { delTensors.push(name); return; }
      const inp = row.querySelector("[data-mrename]");
      const nn = inp ? inp.value.trim() : "";
      if (nn && nn !== name) rename.push({ old: name, new: nn });
    });
  }
  const patches = [];
  let badPatch = "";
  $$("#mdlEditPatches .mdleditrow").forEach((row) => {
    const off = (row.querySelector("[data-poff]").value || "").trim();
    const hex = (row.querySelector("[data-phex]").value || "").trim();
    if (!off && !hex) return;
    if (!off || !hex) { badPatch = "补丁行的偏移和十六进制都要填写"; return; }
    patches.push({ offset: off, hex });
  });
  if (badPatch) { msg.textContent = badPatch; return; }
  const structCount = meta.length + metaDelete.length + rename.length + delTensors.length;
  if (structCount && patches.length) {
    msg.textContent = "结构化编辑与字节补丁请分两步：先另存结构化修改，再对新文件打补丁"; return;
  }
  if (!structural && !patches.length) { msg.textContent = "当前格式只能用字节补丁修改"; return; }
  if (!structCount && !patches.length) { msg.textContent = "没有任何修改"; return; }

  let exists = false;
  try { await api(`/api/model/probe?path=${encodeURIComponent(out)}`); exists = true; } catch (e) { exists = false; }
  if (requestSeq !== MDL.requestSeq || MDL.path !== src) return;
  if (exists && !window.confirm(`输出文件已存在，覆盖它？\n${out}`)) return;

  const btn = $("#btnMdlEditSave");
  btn.disabled = true;
  msg.textContent = "保存中…（大文件需要一段时间，原文件不会改动）";
  try {
    let r;
    if (structCount) {
      r = await launchTask("/api/model/edit", { method: "POST", workspace: "model", longTask: true, body: {
        path: src, out_path: out, meta, meta_delete: metaDelete,
        tensor_rename: rename, tensor_delete: delTensors } });
    } else {
      r = await launchTask("/api/model/patch", { method: "POST", workspace: "model", longTask: true, body: { path: src, out_path: out, patches } });
    }
    if (requestSeq !== MDL.requestSeq || MDL.path !== src) return;
    closeModal("mdlEditModal");
    toast(`已另存：${r.out_path}`, "ok", 4200);
    await mdlOpen(r.out_path);
    mdlRenderSelftest(r.selftest, "编辑结果自检");
    const ok = r.selftest && r.selftest.ok;
    toast(ok ? "自检通过" : "自检发现问题，见右下详情", ok ? "ok" : "error", 4500);
  } catch (e) {
    msg.textContent = e.message;
    toast(e.message, "error", 7000);
  } finally {
    btn.disabled = false;
  }
}

function mdlRenderSelftest(report, title) {
  if (!report) { toast("没有自检结果", "error"); return; }
  const rows = [["结论", report.ok ? "✓ 通过" : "✗ 存在问题"]];
  for (const c of report.checks || []) rows.push([c.name, (c.ok ? "✓ " : "✗ ") + c.detail]);
  const s = report.stats || {};
  if (s.size != null) rows.push(["新文件大小",
    fmtSize(s.size) + (s.ref_size != null ? `（原 ${fmtSize(s.ref_size)}）` : "")]);
  if (s.checked) rows.push(["抽样校验", `${s.matched}/${s.checked} 一致`]);
  for (const [k, label] of [["removed", "删除张量"], ["added", "新增张量"], ["changed", "内容变化张量"]]) {
    if ((s[k] || []).length) rows.push([label, s[k].join(", ")]);
  }
  for (const df of (s.meta_changes || []).slice(0, 15)) {
    rows.push([`元数据 ${df.key}`,
      `${df.from == null ? "（无）" : df.from} → ${df.to == null ? "（无）" : df.to}`]);
  }
  mdlShowDetail(title || "自检", rows.map(([k, v]) => [k, String(v)]), null);
}

async function mdlSelfTest() {
  if (!MDL.path) { toast("先打开模型文件", "error"); return; }
  const requestSeq = MDL.requestSeq;
  const path = MDL.path;
  try {
    const r = await launchTask("/api/model/selftest", {
      method: "POST", workspace: "model", longTask: true, body: { path },
    });
    if (requestSeq !== MDL.requestSeq || MDL.path !== path) return;
    mdlRenderSelftest(r, "结构自检");
    toast(r.ok ? "自检通过" : "自检发现问题", r.ok ? "ok" : "error");
  } catch (e) {
    if (requestSeq !== MDL.requestSeq || MDL.path !== path) return;
    toast(e.message, "error", 5000);
  }
}

/* ---------------- 试跑（默认关闭） ---------------- */
async function mdlRunInit(force) {
  if (MDL_RUN.loaded && !force) return;
  try {
    const r = await api("/api/model/runtimes");
    MDL_RUN.loaded = true;
    MDL_RUN.cfg = r.cfg;
    MDL_RUN.detected = r.detected || {};
    const c = r.cfg || {};
    if (!MDL_RUN.userSet) {
      $("#mdlRunEnable").checked = !!c.enabled;
      if (c.command) $("#mdlRunCmd").value = c.command;
      else if (MDL_RUN.detected.llama_cli) {
        $("#mdlRunCmd").value =
          `"${MDL_RUN.detected.llama_cli}" -m "{model}" -p "{prompt}" -n {max_tokens} -c {ctx} -t {threads}`;
      }
      $("#mdlRunThreads").value = c.threads || 4;
      $("#mdlRunCtx").value = c.ctx || 512;
      $("#mdlRunMax").value = c.max_tokens || 64;
      $("#mdlRunTimeout").value = c.timeout || 120;
    }
    mdlRunHintRefresh();
  } catch (e) {
    $("#mdlRunHint").textContent = "读取试跑配置失败：" + e.message;
  }
}

function mdlRunHintRefresh() {
  const en = $("#mdlRunEnable").checked;
  const busy = !!MDL_RUN.busy;
  const det = MDL_RUN.detected || {};
  const extra = det.llama_cli ? `检测到 llama-cli：${det.llama_cli}`
    : det.ollama ? "检测到 ollama（需先导入模型；建议用 llama.cpp 的 llama-cli 直接跑 GGUF）"
    : "未检测到 llama-cli；可手动填写本机运行器命令";
  $("#mdlRunHint").textContent =
    (busy ? "运行中：请等待当前任务结束" : en ? "已启用：只有点“运行”时才会启动本地进程" : "未启用（默认关闭）") + " · " + extra;
  $("#btnMdlRun").disabled = busy || !en;
}

async function mdlSaveRunCfg() {
  const body = {
    enabled: $("#mdlRunEnable").checked,
    command: $("#mdlRunCmd").value.trim(),
    threads: parseInt($("#mdlRunThreads").value, 10) || 4,
    ctx: parseInt($("#mdlRunCtx").value, 10) || 512,
    max_tokens: parseInt($("#mdlRunMax").value, 10) || 64,
    timeout: parseInt($("#mdlRunTimeout").value, 10) || 120,
  };
  const r = await api("/api/model/testcfg", { method: "POST", body });
  MDL_RUN.cfg = r;
  return r;
}

async function mdlRun() {
  if (!MDL.path) { toast("先打开模型文件", "error"); return; }
  if (MDL_RUN.busy) return;
  const requestSeq = MDL.requestSeq;
  const path = MDL.path;
  MDL_RUN.busy = true;
  const btn = $("#btnMdlRun");
  btn.disabled = true;
  // Keep a stable machine-readable state. Localized status text alone made
  // automation mistake an immediately rejected runner for a hung request.
  btn.dataset.runState = "running";
  btn.setAttribute("aria-busy", "true");
  $("#mdlRunInfo").textContent = "运行中…（首次加载大模型可能很慢）";
  $("#mdlRunOut").textContent = "";
  try {
    await mdlSaveRunCfg();
    // The configuration request can be slow. Do not launch a runner for a
    // model that was closed or replaced while the settings were being saved.
    if (requestSeq !== MDL.requestSeq || MDL.path !== path) return;
    const r = await launchTask("/api/model/run", { method: "POST", workspace: "model", longTask: true, body: {
      path,
      prompt: $("#mdlRunPrompt").value,
      input: $("#mdlRunInput").value.trim(),
    } });
    if (requestSeq !== MDL.requestSeq || MDL.path !== path) return;
    $("#mdlRunOut").textContent = r.output || "(无输出)";
    $("#mdlRunInfo").textContent = `退出码 ${r.code} · ${r.elapsed}s`;
    btn.dataset.runState = r.ok === false || r.code !== 0 ? "error" : "done";
  } catch (e) {
    if (requestSeq !== MDL.requestSeq || MDL.path !== path) return;
    $("#mdlRunInfo").textContent = "失败";
    $("#mdlRunOut").textContent = e.message;
    btn.dataset.runState = "error";
  } finally {
    MDL_RUN.busy = false;
    btn.removeAttribute("aria-busy");
    mdlRunHintRefresh();
  }
}

/* ---------------- wiring ---------------- */
function mdlShowTab(id) {
  $$("#mdlTabs button").forEach((b) => b.classList.toggle("active", b.dataset.mtab === id));
  $$(".mdlside .pane").forEach((p) => p.classList.remove("active"));
  const pane = $("#mdlPane" + id.charAt(0).toUpperCase() + id.slice(1));
  if (pane) pane.classList.add("active");
  if (id === "strings") mdlLoadStrings();
  if (id === "run") mdlRunInit();
}

function wireModel() {
  if (!$("#wsModel")) return;
  $("#btnMdlOpen").addEventListener("click", () => mdlOpen($("#mdlPath").value));
  $("#mdlPath").addEventListener("keydown", (e) => { if (e.key === "Enter") mdlOpen($("#mdlPath").value); });
  $("#btnMdlBrowse").addEventListener("click", () => openBrowse("model"));
  $("#btnMdlClose").addEventListener("click", mdlClose);
  $("#btnMdlHex").addEventListener("click", () => mdlLoadHex(mdlParseOff($("#mdlHexAddr").value)));
  $("#mdlHexAddr").addEventListener("keydown", (e) => { if (e.key === "Enter") mdlLoadHex(mdlParseOff($("#mdlHexAddr").value)); });
  $("#btnMdlExport").addEventListener("click", mdlExport);
  $("#btnMdlStrings").addEventListener("click", () => { MDL.stringsLoaded = false; mdlLoadStrings(); });
  $("#btnMdlEdit").addEventListener("click", mdlOpenEdit);
  $("#btnMdlSelfTest").addEventListener("click", mdlSelfTest);
  $("#btnMdlEditCancel").addEventListener("click", () => closeModal("mdlEditModal"));
  $("#mdlEditModal").addEventListener("click", (e) => {
    if (e.target.id === "mdlEditModal" || e.target.dataset.close !== undefined) closeModal("mdlEditModal");
  });
  $("#btnMdlEditSave").addEventListener("click", mdlSaveEdit);
  $("#btnMdlAddPatch").addEventListener("click", () => mdlAddPatchRow(0));
  $("#mdlEditTensorFilter").addEventListener("input", debounce(mdlEditRenderTensors));
  $("#btnMdlEditOut").addEventListener("click", () => openBrowse("mdlout"));
  $("#mdlRunEnable").addEventListener("change", async () => {
    MDL_RUN.userSet = true;
    mdlRunHintRefresh();
    try { await mdlSaveRunCfg(); } catch (e) { toast(e.message, "error", 5000); }
  });
  $("#btnMdlRun").addEventListener("click", mdlRun);

  $("#mdlTabs").addEventListener("click", (e) => {
    const b = e.target.closest("button"); if (!b) return;
    mdlShowTab(b.dataset.mtab);
  });

  $("#mdlTensorFilter").addEventListener("input", debounce(mdlRenderTensors));
  const layerFilterEl = $("#mdlLayerFilter");
  if (layerFilterEl) layerFilterEl.addEventListener("input", debounce(mdlRenderLayers));
  $("#mdlMetaFilter").addEventListener("input", debounce(mdlRenderMeta));

  $("#mdlTensorList").addEventListener("click", (e) => {
    const row = e.target.closest("[data-tensor]"); if (!row) return;
    mdlSelectTensor(row.dataset.tensor);
  });
  const layerListEl = $("#mdlLayerList");
  if (layerListEl) {
    layerListEl.addEventListener("click", (e) => {
      const row = e.target.closest("[data-layer-idx]"); if (!row) return;
      mdlSelectLayer(Number(row.dataset.layerIdx));
    });
  }
  $("#mdlGlobals").addEventListener("click", (e) => {
    const row = e.target.closest("[data-global]"); if (!row) return;
    mdlSelectGlobal(row.dataset.global, Number(row.dataset.pos) || 0);
  });
  $("#mdlStorages").addEventListener("click", (e) => {
    const row = e.target.closest("[data-storage]"); if (!row) return;
    const s = ((MDL.data && MDL.data.storages) || []).find((x) => String(x.key) === row.dataset.storage);
    if (s) mdlShowDetail(`存储块：${s.member}`, [
      ["成员", s.member], ["dtype", s.dtype], ["元素数", s.numel], ["字节数", fmtSize(s.bytes || 0)],
    ]);
  });
  $("#mdlStringList").addEventListener("click", (e) => {
    const row = e.target.closest("[data-off]"); if (!row) return;
    const off = Number(row.dataset.off) || 0;
    const text = row.querySelector(".st") ? row.querySelector(".st").textContent : "";
    $$("#mdlStringList .mdlstr").forEach((r) => r.classList.toggle("active", r === row));
    mdlShowDetail("字符串", [["偏移", hx(off)], ["编码", row.dataset.enc], ["内容", text]], off);
  });

  // Initializing a document must never close another window’s model.
  mdlResetView();
}

window.mdlOpen = mdlOpen;
wireModel();
