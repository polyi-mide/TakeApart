"use strict";

/* TakeApart 增强交互模块：
   1. 分析助手侧栏伴随小窗（Ctrl+J）+ 原生独立弹出小窗（/?popup=agent）
   2. 模型分析悬浮小窗 + 原生独立弹出小窗（/?popup=model）
   3. 跨窗口实时焦点同步与反向定位总线（/api/ui/context + /api/ui/command）
   4. 静态分析导航历史栈（← / → / Alt+← / Alt+→）、基本块控制流图（CFG）与裸机 MMIO 外设引用弹窗
   5. 硬件工程（.PrjPcb）多图纸/关联 PCB 视图切换与原理图 ↔ PCB 交叉探针（Cross-Probing）
*/
(function () {
  const POPUP_MODE = (() => {
    try {
      return (new URLSearchParams(location.search).get("popup") || "").toLowerCase();
    } catch (e) {
      return "";
    }
  })();
  const POPUP_INIT_PATH = (() => {
    try {
      return (typeof window !== "undefined" && window.POPUP_SCRUBBED_PATH)
        || new URLSearchParams(location.search).get("path") || "";
    } catch (e) {
      return "";
    }
  })();
  const POPUP_LAUNCH_TICKET = (() => {
    try {
      return (typeof window !== "undefined" && window.POPUP_LAUNCH_ID)
        || new URLSearchParams(location.search).get("launch") || "";
    } catch (e) {
      return "";
    }
  })();

  /* -------------------- 1. 静态分析：导航历史栈 -------------------- */
  const NAV = { stack: [], idx: -1, suppressing: false };

  function updateNavBtns() {
    const b = $("#btnNavBack"), f = $("#btnNavFwd");
    if (b) b.disabled = NAV.idx <= 0;
    if (f) f.disabled = NAV.idx < 0 || NAV.idx >= NAV.stack.length - 1;
  }

  window.taNavClear = function () {
    NAV.stack = [];
    NAV.idx = -1;
    updateNavBtns();
  };

  window.taNavRecord = function () {
    if (NAV.suppressing || !S.meta || !S.curEA) return;
    const item = {
      path: S.meta.path,
      ea: S.curEA,
      funcEA: S.curFuncEA || 0,
      funcName: S.curFuncName || "",
      view: S.view || "disasm",
    };
    const cur = NAV.stack[NAV.idx];
    if (cur && cur.path === item.path && cur.ea === item.ea && cur.funcEA === item.funcEA) {
      cur.view = item.view;
      return;
    }
    NAV.stack = NAV.stack.slice(0, NAV.idx + 1);
    NAV.stack.push(item);
    if (NAV.stack.length > 80) NAV.stack.shift();
    NAV.idx = NAV.stack.length - 1;
    updateNavBtns();
  };

  async function navRestore(targetIdx) {
    if (targetIdx < 0 || targetIdx >= NAV.stack.length) return;
    const it = NAV.stack[targetIdx];
    if (!S.meta || S.meta.path !== it.path) return;
    NAV.suppressing = true;
    NAV.idx = targetIdx;
    updateNavBtns();
    try {
      if (it.funcEA) await openFunction(it.funcEA, it.funcName);
      else await gotoAddress(it.ea);
      if (it.ea && it.ea !== it.funcEA) {
        const row = $(`#disasm .line[data-ea="${it.ea}"]`);
        if (row) { selectLine(row); row.scrollIntoView({ block: "center" }); }
      }
      if (it.view && it.view !== S.view) showView(it.view);
    } finally {
      NAV.suppressing = false;
    }
  }

  /* -------------------- 2. 静态分析：函数基本块控制流图（CFG） -------------------- */
  const BR_UNCOND = /^(?:jmp|b|bra|j|jal)$|^b\.al$/i;
  const BR_RET = /^(?:ret[fn]?|iret[dq]?|bx\s+lr|jr\s+\$?ra|mret|sret|hlt|ud2)$/i;
  const BR_COND = /^(?:j(?!mp)[a-z]{1,3}|loop[a-z]*|b\.[a-z]{2}|b(?:eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le|eqz|nez|ltz|gez|gtz|lez|ltu|geu)|cbn?z|tbn?z)$/i;

  function parseBranchTarget(line) {
    const txt = String(line.text || "").trim();
    const parts = txt.split(/\s+/);
    const mnem = (parts[0] || "").toLowerCase();
    const full = txt.toLowerCase();
    if (BR_RET.test(mnem) || BR_RET.test(full)) return { kind: "ret", target: 0 };
    const isUncond = BR_UNCOND.test(mnem) && !(mnem === "jal" || mnem === "bl");
    const isCond = !isUncond && BR_COND.test(mnem);
    if (!isUncond && !isCond) return null;
    let target = (line.ref != null && Number.isFinite(Number(line.ref))) ? Number(line.ref) : 0;
    if (!target) {
      const hexMatches = txt.match(/0x[0-9a-fA-F]+/g);
      if (hexMatches && hexMatches.length) {
        target = parseInt(hexMatches[hexMatches.length - 1], 16) || 0;
      }
    }
    return { kind: isUncond ? "jmp" : "cond", target };
  }

  window.taRenderCfg = function (core) {
    const box = $("#cfgGraph");
    if (!box) return;
    const lines = S.lastDisasmLines || [];
    if (!S.meta || !lines.length) {
      box.innerHTML = `<div class="panehint">先打开文件并选择一个函数查看基本块控制流图（CFG）</div>`;
      return;
    }
    const usingCore = core && Array.isArray(core.blocks) && Array.isArray(core.instructions);
    const brInfo = new Map();
    let blocks = [];
    if (usingCore) {
      const byId = new Map(core.instructions.map((line) => [line.evidence_id, {
        ea: Number(line.address), text: String(line.text || ""), ref: line.target,
      }]));
      const coreBlocks = core.blocks.slice(0, 140);
      const blockByEvidence = new Map();
      coreBlocks.forEach((raw, index) => {
        const linesForBlock = (raw.instructions || []).map((id) => byId.get(id)).filter(Boolean);
        const block = { id: index, evidenceId: raw.evidence_id, start: Number(raw.start),
          lines: linesForBlock, succ: [] };
        blocks.push(block);
        blockByEvidence.set(block.evidenceId, block);
      });
      (core.edges || []).forEach((edge) => {
        const source = blockByEvidence.get(edge.source);
        const target = blockByEvidence.get(edge.target);
        if (!source || !target) return;
        const kind = edge.kind === "fallthrough" ? "fall" : edge.kind === "branch" ? "taken" : "jmp";
        if (!source.succ.some((item) => item.to === target.id && item.kind === kind)) {
          source.succ.push({ to: target.id, kind });
        }
      });
    } else {
      const lineIdx = new Map();
      lines.forEach((l, i) => lineIdx.set(l.ea, i));
      const leaders = new Set([lines[0].ea]);
      for (let i = 0; i < lines.length; i++) {
        const br = parseBranchTarget(lines[i]);
        if (!br) continue;
        brInfo.set(lines[i].ea, br);
        if (br.target && lineIdx.has(br.target)) leaders.add(br.target);
        if (i + 1 < lines.length) leaders.add(lines[i + 1].ea);
      }
      let cur = null;
      for (let i = 0; i < lines.length; i++) {
        const l = lines[i];
        if (leaders.has(l.ea) || !cur) {
          cur = { id: blocks.length, start: l.ea, lines: [], succ: [] };
          blocks.push(cur);
        }
        cur.lines.push(l);
        if (blocks.length >= 140) break;
      }
    }
    const blockByStart = new Map();
    blocks.forEach((b) => blockByStart.set(b.start, b));
    for (let i = 0; !usingCore && i < blocks.length; i++) {
      const b = blocks[i];
      const last = b.lines[b.lines.length - 1];
      const br = brInfo.get(last.ea);
      const nextB = blocks[i + 1] || null;
      if (!br) {
        if (nextB) b.succ.push({ to: nextB.id, kind: "jmp" });
      } else if (br.kind === "jmp") {
        const tb = blockByStart.get(br.target);
        if (tb) b.succ.push({ to: tb.id, kind: "jmp" });
      } else if (br.kind === "cond") {
        const tb = blockByStart.get(br.target);
        if (tb) b.succ.push({ to: tb.id, kind: "taken" });
        if (nextB && (!tb || tb.id !== nextB.id)) b.succ.push({ to: nextB.id, kind: "fall" });
      }
    }
    // BFS 分层布局
    const level = new Array(blocks.length).fill(-1);
    const q = [0];
    level[0] = 0;
    while (q.length) {
      const u = q.shift();
      for (const e of blocks[u].succ) {
        if (level[e.to] < 0) {
          level[e.to] = level[u] + 1;
          q.push(e.to);
        }
      }
    }
    let maxLv = 0;
    for (let i = 0; i < blocks.length; i++) {
      if (level[i] < 0) level[i] = ++maxLv;
      else if (level[i] > maxLv) maxLv = level[i];
    }
    const layers = Array.from({ length: maxLv + 1 }, () => []);
    blocks.forEach((b, i) => layers[level[i]].push(b));

    const NODE_W = 370, GAP_X = 44, GAP_Y = 42, LINE_H = 15, MAX_SHOW = 16;
    let curY = 20;
    let maxW = 600;
    for (const row of layers) {
      const rowW = row.length * NODE_W + Math.max(0, row.length - 1) * GAP_X;
      if (rowW + 60 > maxW) maxW = rowW + 60;
    }
    for (const row of layers) {
      const rowW = row.length * NODE_W + Math.max(0, row.length - 1) * GAP_X;
      let startX = Math.max(24, (maxW - rowW) / 2);
      let rowMaxH = 0;
      for (const b of row) {
        const shown = Math.min(b.lines.length, MAX_SHOW) + (b.lines.length > MAX_SHOW ? 1 : 0);
        b.w = NODE_W;
        b.h = 28 + shown * LINE_H + 8;
        b.x = startX;
        b.y = curY;
        startX += NODE_W + GAP_X;
        if (b.h > rowMaxH) rowMaxH = b.h;
      }
      curY += rowMaxH + GAP_Y;
    }
    const totalH = Math.max(260, curY + 20);
    const edgesSvg = [];
    for (const b of blocks) {
      for (const e of b.succ) {
        const t = blocks[e.to];
        if (!t) continue;
        const x1 = b.x + (e.kind === "taken" ? b.w * 0.35 : e.kind === "fall" ? b.w * 0.65 : b.w * 0.5);
        const y1 = b.y + b.h;
        const x2 = t.x + t.w * 0.5;
        const y2 = t.y;
        let d;
        if (y2 >= y1) {
          const my = (y1 + y2) / 2;
          d = `M ${x1.toFixed(1)} ${y1.toFixed(1)} C ${x1.toFixed(1)} ${my.toFixed(1)}, ${x2.toFixed(1)} ${my.toFixed(1)}, ${x2.toFixed(1)} ${y2.toFixed(1)}`;
        } else {
          // 回边（循环）绕节点右侧弯曲
          const sideX = Math.max(b.x + b.w, t.x + t.w) + 24;
          d = `M ${x1.toFixed(1)} ${y1.toFixed(1)} L ${sideX.toFixed(1)} ${(y1 + 12).toFixed(1)} L ${sideX.toFixed(1)} ${(y2 - 12).toFixed(1)} L ${x2.toFixed(1)} ${y2.toFixed(1)}`;
        }
        edgesSvg.push(`<path class="cfgedge ${e.kind}" d="${d}" marker-end="url(#cfgArrow-${e.kind})"/>`);
      }
    }
    const nodesSvg = blocks.map((b, idx) => {
      const shownLines = b.lines.slice(0, MAX_SHOW);
      const rows = shownLines.map((l, li) => {
        const yy = 38 + li * LINE_H;
        const txt = String(l.text || "").slice(0, 44);
        const sp = txt.indexOf(" ");
        const mnem = sp > 0 ? txt.slice(0, sp) : txt;
        const rest = sp > 0 ? txt.slice(sp) : "";
        return `<text x="${(b.x + 10).toFixed(1)}" y="${(b.y + yy).toFixed(1)}">` +
          `<tspan class="cfgaddr">${hx(l.ea)} </tspan>` +
          `<tspan class="cfgkw">${esc(mnem)}</tspan>` +
          `<tspan class="cfgins">${esc(rest)}</tspan></text>`;
      });
      if (b.lines.length > MAX_SHOW) {
        rows.push(`<text x="${(b.x + 10).toFixed(1)}" y="${(b.y + 38 + MAX_SHOW * LINE_H).toFixed(1)}" class="cfgaddr">… 其余 ${b.lines.length - MAX_SHOW} 条指令（双击跳转反汇编）</text>`);
      }
      return `<g class="cfgnode${idx === 0 ? " entry" : ""}" data-cfg-ea="${b.start}">
        <rect x="${b.x.toFixed(1)}" y="${b.y.toFixed(1)}" width="${b.w}" height="${b.h}"/>
        <text x="${(b.x + 10).toFixed(1)}" y="${(b.y + 18).toFixed(1)}" class="cfghdr">BB#${b.id} · ${hx(b.start)}（${b.lines.length} 条）</text>
        ${rows.join("")}
      </g>`;
    });

    box.innerHTML = `<svg xmlns="http://www.w3.org/2000/svg" width="${maxW}" height="${totalH}" viewBox="0 0 ${maxW} ${totalH}">
      <defs>
        <marker id="cfgArrow-taken" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M 0 1 L 10 5 L 0 9 z" style="fill:var(--cfg-edge-taken)"/></marker>
        <marker id="cfgArrow-fall" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M 0 1 L 10 5 L 0 9 z" style="fill:var(--cfg-edge-fall)"/></marker>
        <marker id="cfgArrow-jmp" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M 0 1 L 10 5 L 0 9 z" style="fill:var(--cfg-edge-jmp)"/></marker>
      </defs>
      ${edgesSvg.join("")}
      ${nodesSvg.join("")}
    </svg>`;
  };

  // Prefer the bounded backend decoder so the visible CFG uses the same
  // evidence and confidence data as the API and assistant.  The existing
  // line-based renderer remains a local fallback when the provider is busy or
  // an older server does not expose /api/static/cfg.
  const taRenderCfgLocal = window.taRenderCfg;
  let cfgRequestSerial = 0;

  function cfgJumpAddress(value) {
    if (typeof value === "number" && Number.isSafeInteger(value) && value >= 0) return value;
    const text = String(value == null ? "" : value).trim();
    if (!/^(?:0x[0-9a-f]+|[0-9]+)$/i.test(text)) return null;
    const parsed = Number(text);
    return Number.isSafeInteger(parsed) && parsed >= 0 && parsed <= Number.MAX_SAFE_INTEGER ? parsed : null;
  }

  function cfgJumpButton(value, label) {
    const ea = cfgJumpAddress(value);
    if (ea == null) return esc(label || "未知地址");
    return `<button type="button" class="ghost small cfg-evidence-jump" data-cfg-jump="${ea}">${esc(label || (`0x${ea.toString(16)}`))}</button>`;
  }

  function renderCfgEvidenceSummary(box, graph, reverseGraph) {
    if (!box) return;
    const old = box.querySelector("[data-cfg-summary]");
    if (old) old.remove();
    const flow = graph && graph.dataflow && typeof graph.dataflow === "object" ? graph.dataflow : {};
    const links = Array.isArray(flow.links) ? flow.links.slice(0, 24) : [];
    const unknown = Array.isArray(flow.unknown) ? flow.unknown.slice(0, 16) : [];
    const directUnknown = Array.isArray(graph && graph.unknown) ? graph.unknown.slice(0, 12) : [];
    const parts = [];
    if (links.length || unknown.length || directUnknown.length) {
      const linkRows = links.map((link) => {
        const conf = Number(link.confidence);
        const confidence = Number.isFinite(conf) ? conf.toFixed(2) : "?";
        return `<div class="cfg-evidence-row"><span class="chip ok">数据流</span><span class="cfg-evidence-main">${esc(link.register || "reg")} · ${cfgJumpButton(link.definition_address, link.definition_address || "定义")} → ${cfgJumpButton(link.use_address, link.use_address || "使用")}</span><span class="dim small">${confidence}</span></div>`;
      }).join("");
      const unknownRows = unknown.map((item) => `<div class="cfg-evidence-row"><span class="chip err">未解析</span><span class="cfg-evidence-main">${esc(item.register || "reg")} @ ${cfgJumpButton(item.address || item.use, item.address || item.use || "?")}</span></div>`).join("");
      const directRows = directUnknown.map((item) => `<div class="cfg-evidence-row"><span class="chip busy">未知跳转</span><span class="cfg-evidence-main">${esc(item.kind || "indirect")} @ ${cfgJumpButton(item.address || item.target, item.address || item.target || "?")}</span></div>`).join("");
      parts.push(`<div class="cfg-evidence-group"><div class="cfg-evidence-title">寄存器 reaching-definition <span class="chip gray">${links.length} 条 · 未解析 ${unknown.length + directUnknown.length}</span></div>${linkRows}${unknownRows}${directRows}</div>`);
    }
    if (reverseGraph && Array.isArray(reverseGraph.nodes)) {
      const nodes = reverseGraph.nodes.slice(0, 32);
      const byId = new Map(nodes.map((node) => [String(node.evidence_id), node]));
      const rows = nodes.map((node) => {
        const incoming = (node.incoming || []).slice(0, 4).map((id) => byId.get(String(id))).filter(Boolean).map((item) => item.name || item.evidence_id).join(", ");
        const outgoing = (node.outgoing || []).slice(0, 4).map((id) => byId.get(String(id))).filter(Boolean).map((item) => item.name || item.evidence_id).join(", ");
        const role = node.external ? "external" : (node.role || "internal");
        const address = node.ea == null ? "" : cfgJumpButton(node.ea, `0x${Number(node.ea).toString(16)}`);
        return `<div class="cfg-evidence-row"><span class="chip ${node.external ? "busy" : "gray"}">${esc(role)}</span><span class="cfg-evidence-main"><b>${esc(node.name || node.evidence_id || "function")}</b> ${address}<span class="dim small">调用者 ${esc(incoming || "—")} · 被调用 ${esc(outgoing || "—")}</span></span></div>`;
      }).join("");
      const stats = reverseGraph.stats || {};
      parts.push(`<div class="cfg-evidence-group"><div class="cfg-evidence-title">函数 dossier / 调用图 <span class="chip gray">${stats.nodes || nodes.length} 节点 · ${stats.edges || 0} 边 · external ${stats.external_nodes || 0}</span>${reverseGraph.truncated ? '<span class="chip busy">已截断</span>' : ""}</div>${rows || '<div class="panehint">没有调用关系</div>'}</div>`);
    }
    if (!parts.length) return;
    const summary = document.createElement("div");
    summary.className = "cfg-evidence-summary";
    summary.dataset.cfgSummary = "1";
    summary.innerHTML = parts.join("");
    box.appendChild(summary);
  }

  window.taRenderCfg = function () {
    const box = $("#cfgGraph");
    const lines = S.lastDisasmLines || [];
    if (!box || !S.meta || !lines.length || typeof api !== "function") {
      return taRenderCfgLocal();
    }
    const candidate = S.curFuncEA || S.curEA || lines[0].ea;
    const ea = Number(candidate);
    if (!Number.isFinite(ea)) return taRenderCfgLocal();
    const serial = ++cfgRequestSerial;
    box.innerHTML = `<div class="panehint">正在生成自研指令 IR 和控制流图…</div>`;
    const reversePromise = Promise.resolve(api(`/api/static/reverse?ea=${encodeURIComponent(ea)}&depth=2&max_nodes=40&max_edges=80`)).catch(() => null);
    Promise.resolve(api(`/api/static/cfg?ea=${encodeURIComponent(ea)}&max_bytes=65536`))
      .then((graph) => {
        if (serial !== cfgRequestSerial) return;
        if (!graph || !graph.decoder_available || !Array.isArray(graph.blocks) || !graph.blocks.length) {
          taRenderCfgLocal();
          reversePromise.then((reverseGraph) => {
            if (serial === cfgRequestSerial && reverseGraph) renderCfgEvidenceSummary(box, graph, reverseGraph);
          });
          return;
        }
        taRenderCfgLocal(graph);
        const note = graph.truncated ? " · 已截断" : "";
        const stats = graph.stats || {};
        const flow = graph.dataflow || {};
        const hint = document.createElement("div");
        hint.className = "panehint";
        hint.textContent = `TakeApart CFG · ${stats.instructions || 0} 条指令 · ${stats.blocks || 0} 个基本块 · ${stats.edges || 0} 条边 · 数据流 ${(flow.links || []).length} 条，未解析 ${(flow.unknown || []).length} 条${note}`;
        box.insertBefore(hint, box.firstChild);
        renderCfgEvidenceSummary(box, graph, null);
        reversePromise.then((reverseGraph) => {
          if (serial === cfgRequestSerial && reverseGraph) renderCfgEvidenceSummary(box, graph, reverseGraph);
        });
      })
      .catch(() => {
        if (serial === cfgRequestSerial) {
          taRenderCfgLocal();
          reversePromise.then((reverseGraph) => {
            if (serial === cfgRequestSerial && reverseGraph) renderCfgEvidenceSummary(box, null, reverseGraph);
          });
        }
      });
  };

  /* -------------------- 3. 设备树 (.dtb/.dts) · SVD 外设映射与软硬联动工作台 -------------------- */
  const HWMAP_UI = { tab: "xrefs", state: null, mmio: null, filter: "", correlateOverride: null, requestSeq: 0 };

  function renderHwmapSlots() {
    const box = $("#hwmapSlots");
    if (!box) return;
    const st = HWMAP_UI.state || {};
    const slots = st.hwmap_slots || {};
    const svd = slots.svd || (st.open && st.kind === "svd" ? st : null);
    const dt = slots.dt || (st.open && st.kind && st.kind !== "svd" ? st : null);
    const svdChip = svd
      ? `<span class="hwmap-slot" title="${esc(svd.path || svd.name || "")}"><span class="chip ok">SVD</span><span class="sname">${esc(svd.name || basename(svd.path || ""))}</span><span class="dim">(${(svd.peripherals || []).length || ((st.kind === "svd" && st.stats) ? st.stats.peripherals_total : 0)})</span></span>`
      : `<span class="hwmap-slot"><span class="chip gray">SVD</span><span class="dim">未载入</span></span>`;
    const dtChip = dt
      ? `<span class="hwmap-slot" title="${esc(dt.path || dt.name || "")}"><span class="chip ok">设备树</span><span class="sname">${esc(dt.name || basename(dt.path || ""))}</span><span class="dim">(${(dt.peripherals || []).length || ((st.kind !== "svd" && st.stats) ? st.stats.peripherals_total : 0)})</span></span>`
      : `<span class="hwmap-slot"><span class="chip gray">设备树</span><span class="dim">未载入</span></span>`;
    const corrBtn = (svd && dt)
      ? `<button id="btnHwmapCorrelate" class="ghost small" type="button" title="对当前已载入的 SVD 与设备树执行只读基址与芯片标识核对">刷新 SVD ↔ 设备树核对</button>`
      : `<span class="dim small">同时载入 SVD 与设备树后自动核对同板芯片与外设基址</span>`;
    box.innerHTML = `${svdChip}<span class="sep" aria-hidden="true"></span>${dtChip}<span class="grow"></span>${corrBtn}`;
  }

  function renderSvdDtPair(pair, flt) {
    if (!pair) return "";
    const statusMap = {
      match: ["ok", "芯片标识一致"],
      family_match: ["warn", "同家族不同具体型号"],
      mismatch: ["err", "芯片标识不一致"],
      unknown: ["gray", "芯片标识不足"],
    };
    const [cls, label] = statusMap[pair.chip_status] || ["gray", pair.chip_status || "未知"];
    const items = (pair.items || []).filter((it) => !flt ||
      [it.dt, ...(it.svd || []), "0x" + Number(it.base || 0).toString(16)].join(" ").toLowerCase().includes(flt));
    const unmatchedDt = (pair.unmatched_dt || []).filter((it) => !flt ||
      `${it.name || ""} 0x${Number(it.base || 0).toString(16)}`.toLowerCase().includes(flt));
    const unmatchedSvd = (pair.unmatched_svd || []).filter((it) => !flt ||
      `${it.name || ""} ${it.base_hex || ""}`.toLowerCase().includes(flt));
    const tokLine = ((pair.svd_tokens || []).length || (pair.dt_tokens || []).length)
      ? `<div class="dim small" style="margin-top:3px">标识证据 · SVD: <code>${esc((pair.svd_tokens || []).join(", ") || "-")}</code> · 设备树: <code>${esc((pair.dt_tokens || []).join(", ") || "-")}</code></div>`
      : "";
    const unmatchedDtHtml = unmatchedDt.length
      ? `<details class="hwmap-regs"><summary class="small dim">展开设备树未命中 SVD 基址项（${unmatchedDt.length}）</summary><div class="hwmap-reggrid">${
          unmatchedDt.slice(0, 60).map((it) => `<div><span class="mono">${esc("0x" + Number(it.base || 0).toString(16))}</span> <b>${esc(it.name || "")}</b></div>`).join("")
        }</div></details>` : "";
    const unmatchedSvdHtml = unmatchedSvd.length
      ? `<details class="hwmap-regs"><summary class="small dim">展开 SVD 未在设备树出现的外设（${unmatchedSvd.length}）</summary><div class="hwmap-reggrid">${
          unmatchedSvd.slice(0, 60).map((it) => `<div><span class="mono">${esc(it.base_hex || ("0x" + Number(it.base || 0).toString(16)))}</span> <b>${esc(it.name || "")}</b></div>`).join("")
        }</div></details>` : "";
    return `<div class="hwcrossblock">
      <div class="hwname"><b>${esc(pair.dt || "设备树")} × ${esc(pair.svd || "SVD")}</b> <span class="chip ${cls}">${esc(label)}</span></div>
      <div class="small" style="margin-top:3px">${esc(pair.chip_message || "")} · 物理基址匹配 <b>${pair.matched || 0}/${pair.dt_total || 0}</b>（SVD 共 ${pair.svd_total || 0} 个外设）</div>
      ${tokLine}
      <div style="margin-top:6px">${items.map((it) => `<div>${esc(it.dt)} · <span class="mono">0x${Number(it.base || 0).toString(16)}</span> ↔ ${esc((it.svd || []).join(" / "))}
        ${it.aliases > 8 ? "…" : ""} <span class="chip ${it.status === "okay" ? "ok" : "gray"}">${it.status === "okay" ? "启用" : "禁用"}</span></div>`).join("") || `<div class="dim small">无匹配基址项</div>`}</div>
      ${unmatchedDtHtml}${unmatchedSvdHtml}
      ${(pair.notes || []).map((note) => `<div class="dim small">${esc(note)}</div>`).join("")}
    </div>`;
  }

  window.taOnStaticClosed = function () {
    HWMAP_UI.requestSeq += 1;
    HWMAP_UI.mmio = null;
  };
  window.taOnHwClosed = function () {
    HWMAP_UI.requestSeq += 1;
    if (HWMAP_UI.state && HWMAP_UI.state.open) {
      HWMAP_UI.state.board_correlation = { available: false, items: [], summary: {} };
    }
  };

  function updateHwmapHeader() {
    const chip = $("#hwmapChip");
    const btnApply = $("#btnHwmapApply");
    const btnClose = $("#btnHwmapClose");
    const st = HWMAP_UI.state;
    if (!chip) return;
    if (st && st.open) {
      const k = String(st.kind || "dtb").toUpperCase();
      const stats = st.stats || {};
      chip.className = "chip ok";
      chip.textContent = `${k} · ${st.title || st.name || ""} (${stats.peripherals_enabled || 0} 外设)`;
      if (btnClose) btnClose.classList.remove("hidden");
      if (btnApply) btnApply.classList.toggle("hidden", !S.meta);
      const inp = $("#hwmapPath");
      if (inp && !inp.value && st.path) inp.value = st.path;
    } else {
      chip.className = "chip gray";
      chip.textContent = "未加载设备树/SVD";
      if (btnClose) btnClose.classList.add("hidden");
      if (btnApply) btnApply.classList.add("hidden");
    }
  }

  function renderHwmapSummary() {
    const el = $("#mmioSummary");
    if (!el) return;
    const st = HWMAP_UI.state;
    const m = HWMAP_UI.mmio;
    const parts = [];
    if (st && st.open) {
      const s = st.stats || {};
      parts.push(`已载入 [${String(st.kind || "").toUpperCase()}] ${st.title || st.name}：启用外设 ${s.peripherals_enabled || 0}/${s.peripherals_total || 0} · 寄存器 ${s.registers || 0} · 从设备 ${s.subdevices || 0}`);
      const cinfo = ((st.chosen || {}).console) || {};
      if (cinfo.periph) {
        parts.push(`控制台：${cinfo.periph}${cinfo.base_hex ? " @ " + cinfo.base_hex : ""}${cinfo.baud ? " (" + cinfo.baud + ")" : ""}`);
      }
      if (st.applied_to_static) {
        const inj = st.inject;
        parts.push(inj ? `已注入反编译（结构体 ${inj.structs_added || 0} / 符号 ${inj.labels_added || 0}）` : "已注入当前静态目标");
      } else if (S.meta) {
        parts.push("点右上“注入反编译”即可将外设结构体挂载到当前静态目标");
      } else {
        parts.push("后续打开固件/ELF 时将自动挂载此外设映射");
      }
      if (st.svd_dt) parts.push(`SVD 与设备树基址匹配 ${st.svd_dt.matched}/${st.svd_dt.dt_total}，仅当前文件用于注入`);
      else parts.push("继续加载另一种映射（SVD 或设备树）可对照两份文件的外设基址");
      for (const note of (st.notes || [])) parts.push(note);
    } else if (m && m.supported) {
      parts.push(`内置芯片映射族：${m.family} · 命中 ${(m.items || []).length} 个被代码引用的外设寄存器（也可在上方加载真实 .dtb / .dts / .svd）`);
    } else {
      parts.push("在上方选择 .dtb / .dts / .dtsi / .svd（或内嵌 FDT 的固件/resource.img），可自动将外设寄存器 C 结构体注入 Ghidra 反编译并与原理图交叉核对。");
    }
    el.textContent = parts.join(" · ");
  }

  function renderHwmapTab() {
    const box = $("#mmioList");
    if (!box) return;
    $$("#hwmapTabs button").forEach((b) => b.classList.toggle("active", b.dataset.hmtab === HWMAP_UI.tab));
    updateHwmapHeader();
    renderHwmapSlots();
    renderHwmapSummary();
    const flt = (HWMAP_UI.filter || "").trim().toLowerCase();
    const st = HWMAP_UI.state;
    const m = HWMAP_UI.mmio;

    if (HWMAP_UI.tab === "xrefs") {
      if (!S.meta) {
        box.innerHTML = `<div class="panehint">尚未打开静态分析目标（固件 / ELF）。${st && st.open ? "你已加载设备树/SVD，可先切到右侧标签查看“设备树 ↔ 原理图核对”与“外设与寄存器表”，或在静态分析页打开目标后自动识别代码中的 MMIO 访问。" : "可先在上方加载 .dtb / .dts / .svd，或在静态分析页打开固件。"}</div>`;
        return;
      }
      if (!m) {
        box.innerHTML = `<div class="panehint">正在扫描静态目标的外设 MMIO 交叉引用…</div>`;
        return;
      }
      if (!m.supported) {
        box.innerHTML = `<div class="panehint">当前静态目标未匹配默认裸机 MCU 映射，且尚未加载设备树/SVD。请在上方加载目标板卡的 <b>.dtb / .dts / .svd</b> 并注入，即可精确识别 U-Boot / ATF / 内核驱动 / 裸机固件的外设寄存器访问。</div>`;
        return;
      }
      const items = (m.items || []).filter((it) => {
        if (!flt) return true;
        const blob = `${it.register} ${it.peripheral} ${it.mmio_hex} ${it.desc || ""} ${(it.board_nets || []).join(" ")}`.toLowerCase();
        return blob.includes(flt);
      });
      if (!items.length) {
        box.innerHTML = `<div class="panehint">${(m.items || []).length ? "没有匹配过滤条件的外设引用。" : "未在当前二进制中发现对已挂载外设物理基址的直接访问（若为带 MMU 虚拟地址的内核模块，或尚未注入板级 .dtb/.svd，请在上方加载对应映射）。"}</div>`;
        return;
      }
      box.innerHTML = items.map((it) => {
        const fnBtns = (it.functions || []).map((f) =>
          `<button class="ghost small" data-mmio-fn="${f.ea}" title="跳转到函数 ${esc(f.name)} @ ${hx(f.ea)}">${esc(f.name)} (${hx(f.ea)})</button>`
        ).join(" ");
        const nets = (it.board_nets || []).length
          ? `<div class="dim small" style="color:var(--green)">板图网络联动：${esc(it.board_nets.join(" · "))}</div>`
          : "";
        const consoleBadge = it.is_console ? ` <span class="chip warn">控制台串口</span>` : "";
        return `<div class="hwcrossblock">
          <div class="hwname"><b>${esc(it.register)}</b> <span class="chip gray">${esc(it.mmio_hex)}</span> <span class="chip ok">${esc(it.peripheral)}</span>${consoleBadge} <span class="dim small">${esc(it.desc || "")}</span></div>
          ${nets}
          <div style="margin-top:5px;display:flex;flex-wrap:wrap;gap:5px">${fnBtns}</div>
        </div>`;
      }).join("");
      return;
    }

    if (!st || !st.open) {
      if (HWMAP_UI.tab === "board" && HWMAP_UI.correlateOverride) {
        box.innerHTML = renderSvdDtPair(HWMAP_UI.correlateOverride, flt);
        return;
      }
      box.innerHTML = `<div class="panehint">请先在上方加载 <b>.dtb / .dts / .dtsi / .svd</b>（或内嵌 FDT 的固件镜像），也可直接展开上方“双文件核对”对比任意 SVD 与设备树。</div>`;
      return;
    }

    if (HWMAP_UI.tab === "board") {
      const pair = HWMAP_UI.correlateOverride || st.svd_dt;
      const comparison = renderSvdDtPair(pair, flt);
      const corr = st.board_correlation || {};
      if (!corr.available) {
        box.innerHTML = comparison || `<div class="panehint">${esc(corr.note || "请先在“硬件分析”页打开 Altium / KiCad 原理图或 PCB，即可与当前设备树做逐项软硬核对。")}</div>`;
        return;
      }
      const sm = corr.summary || {};
      const badgeOf = (v) => ({
        matched: `<span class="chip ok">软硬一致</span>`,
        mismatch: `<span class="chip err">状态冲突</span>`,
        board_only: `<span class="chip warn">仅板图存在</span>`,
        dt_only: `<span class="chip gray">仅设备树存在</span>`,
      }[v] || `<span class="chip gray">${esc(v)}</span>`);
      const rows = (corr.items || []).filter((it) => {
        if (!flt) return true;
        return `${it.dt_side} ${it.board_side} ${(it.components || []).join(" ")} ${(it.nets || []).join(" ")}`.toLowerCase().includes(flt);
      });
      const headBar = `<div class="hwmap-statbar">
        <span class="chip ok">软硬一致 ${sm.matched || 0}</span>
        <span class="chip err">状态冲突(板上存在但DT禁用) ${sm.mismatch || 0}</span>
        <span class="chip warn">仅板图存在(DT缺失) ${sm.board_only || 0}</span>
        <span class="chip gray">仅设备树存在(核心板/公版冗余) ${sm.dt_only || 0}</span>
      </div>`;
      box.innerHTML = comparison + headBar + (rows.map((it) => {
        const jumpBtns = [
          ...(it.components || []).map((c) => `<button class="ghost small" data-hwmap-comp="${esc(c)}" title="定位到板图器件 ${esc(c)}">器件 ${esc(c)}</button>`),
          ...(it.nets || []).map((n) => `<button class="ghost small" data-hwmap-net="${esc(n)}" title="高亮板图网络 ${esc(n)}">网络 ${esc(n)}</button>`),
        ].join(" ");
        return `<div class="hwcrossblock">
          <div class="hwname">${badgeOf(it.verdict)} <b>${esc(it.dt_side)}</b></div>
          <div class="small" style="margin-top:3px">${esc(it.board_side)}</div>
          ${jumpBtns ? `<div style="margin-top:5px;display:flex;flex-wrap:wrap;gap:5px">${jumpBtns}</div>` : ""}
        </div>`;
      }).join("") || `<div class="panehint">没有匹配的交叉核对项</div>`);
      return;
    }

    if (HWMAP_UI.tab === "periphs") {
      const arr = (st.peripherals || []).filter((p) => {
        if (!flt) return true;
        const blob = `${p.name} ${p.node} ${p.base_hex} ${(p.compatible || []).join(" ")} ${p.category} ${(p.pins || []).join(" ")}`.toLowerCase();
        return blob.includes(flt);
      });
      if (!arr.length) {
        box.innerHTML = `<div class="panehint">没有匹配的外设节点</div>`;
        return;
      }
      box.innerHTML = arr.slice(0, 200).map((p) => {
        const stChip = p.status === "okay" ? `<span class="chip ok">okay</span>` : `<span class="chip gray">disabled</span>`;
        const conChip = p.is_console ? `<span class="chip warn">stdout 控制台</span>` : "";
        const baseChip = p.base_hex ? `<span class="chip gray mono">${esc(p.base_hex)}${p.size_hex ? " (" + esc(p.size_hex) + ")" : ""}</span>` : `<span class="chip gray">无基址(仅overlay片段)</span>`;
        const compat = (p.compatible || []).length ? `<span class="dim small">${esc(p.compatible.join(", "))}</span>` : "";
        const pinLine = (p.pins || []).length ? `<div class="dim small">SoC 引脚复用：${esc(p.pins.join(", "))}</div>` : "";
        const netLine = (p.board_nets || []).length ? `<div class="dim small" style="color:var(--green)">原理图网络：${esc(p.board_nets.join(" · "))}</div>` : "";
        const regs = p.regs || [];
        const regDetails = regs.length ? `<details class="hwmap-regs"><summary class="small dim">展开 ${regs.length} 个寄存器偏移定义</summary><div class="hwmap-reggrid">${
          regs.slice(0, 80).map((r) => `<div><span class="mono" style="color:var(--accent)">${esc(r.addr_hex)}</span> <b>${esc(r.name)}</b> <span class="dim small">${esc(r.desc || "")}</span></div>`).join("")
        }</div></details>` : "";
        return `<div class="hwcrossblock">
          <div class="hwname"><b>${esc(p.name)}</b> ${baseChip} ${stChip} ${conChip} ${compat}</div>
          ${pinLine}${netLine}${regDetails}
        </div>`;
      }).join("");
      return;
    }

    if (HWMAP_UI.tab === "subbus") {
      const subs = (st.subdevices || []).filter((s) => {
        if (!flt) return true;
        return `${s.bus} ${s.name} ${s.compatible} ${s.addr} ${(s.gpios || []).join(" ")}`.toLowerCase().includes(flt);
      });
      const parts = st.partitions || [];
      let html = "";
      if (parts.length) {
        html += `<div class="hwcrossblock"><div class="hwname"><b>Flash / MTD 分区表（${parts.length} 个）</b></div><div class="hwmap-reggrid" style="margin-top:4px">${
          parts.map((pt) => `<div><span class="chip gray">${esc(pt.bus)}</span> <b>${esc(pt.label)}</b> <span class="mono dim">${esc(pt.offset)}${pt.size ? " · " + esc(pt.size) : ""}${pt.read_only ? " (RO)" : ""}</span></div>`).join("")
        }</div></div>`;
      }
      html += subs.map((s) => {
        const stChip = s.status === "okay" ? `<span class="chip ok">okay</span>` : `<span class="chip gray">disabled</span>`;
        const addrChip = s.addr ? `<span class="chip gray mono">${esc(s.addr)}</span>` : "";
        const gp = (s.gpios || []).length ? `<div class="dim small">GPIO：${esc(s.gpios.join(" · "))}</div>` : "";
        return `<div class="hwcrossblock">
          <div class="hwname"><span class="chip ok">${esc(s.bus)}</span> <b>${esc(s.name)}</b> ${addrChip} ${stChip} <span class="dim small">${esc(s.compatible || "")}</span></div>
          ${gp}
        </div>`;
      }).join("");
      box.innerHTML = html || `<div class="panehint">当前文件未声明 I2C/SPI 从设备或 Flash 分区（SVD 芯片文件仅包含片上 MMIO 外设）。</div>`;
    }
  }

  async function refreshHwmapData(preferTab) {
    const requestSeq = ++HWMAP_UI.requestSeq;
    let state;
    try {
      state = await api("/api/hwmap/state");
    } catch (e) {
      state = { open: false };
    }
    if (requestSeq !== HWMAP_UI.requestSeq) return false;
    HWMAP_UI.state = state;
    if (S.meta) {
      try {
        const mmio = await api("/api/static/mmio");
        if (requestSeq !== HWMAP_UI.requestSeq) return false;
        HWMAP_UI.mmio = mmio;
      } catch (e) {
        if (requestSeq !== HWMAP_UI.requestSeq) return false;
        HWMAP_UI.mmio = null;
      }
    } else {
      HWMAP_UI.mmio = null;
    }
    if (preferTab) {
      HWMAP_UI.tab = preferTab;
    } else if (!S.meta && HWMAP_UI.state && HWMAP_UI.state.open && HWMAP_UI.tab === "xrefs") {
      HWMAP_UI.tab = (HWMAP_UI.state.svd_dt || (S.hw && S.hw.state)) ? "board" : "periphs";
    }
    if (requestSeq !== HWMAP_UI.requestSeq) return false;
    if (!document.querySelector("#mmioModal")?.classList.contains("hidden")) renderHwmapTab();
    return true;
  }

  async function refreshStaticAfterHwmap(requestSeq = HWMAP_UI.requestSeq) {
    if (!S.meta || requestSeq !== HWMAP_UI.requestSeq) return false;
    try {
      await loadNames();
      if (requestSeq !== HWMAP_UI.requestSeq) return false;
      if (S.curFuncEA) await openFunction(S.curFuncEA, S.curFuncName);
      else if (S.curEA) await gotoEA(S.curEA);
      return requestSeq === HWMAP_UI.requestSeq;
    } catch (e) {
      return requestSeq === HWMAP_UI.requestSeq;
    }
  }

  window.taLoadHwmap = async function (path, offset = 0) {
    path = String(path || ($("#hwmapPath") && $("#hwmapPath").value) || "").trim().replace(/^"|"$/g, "");
    if (!path) { toast("请选择 .dtb / .dts / .dtsi / .svd 文件路径", "error"); return; }
    openModal("mmioModal");
    if ($("#hwmapPath")) $("#hwmapPath").value = path;
    $("#mmioSummary").textContent = `正在解析 ${basename(path)} 并对齐硬件映射…`;
    const btn = $("#btnHwmapLoad");
    if (btn) { btn.disabled = true; btn.textContent = "解析中…"; }
    const requestSeq = ++HWMAP_UI.requestSeq;
    try {
      const st = await api("/api/hwmap/load", { method: "POST", body: { path, offset: Number(offset) || 0, apply_static: true } });
      if (requestSeq !== HWMAP_UI.requestSeq) return;
      HWMAP_UI.state = st;
      HWMAP_UI.correlateOverride = null;
      if (S.meta) {
        try {
          HWMAP_UI.mmio = await api("/api/static/mmio");
          if (requestSeq !== HWMAP_UI.requestSeq) return;
        } catch (e) {
          if (requestSeq !== HWMAP_UI.requestSeq) return;
          HWMAP_UI.mmio = null;
        }
        if (!await refreshStaticAfterHwmap(requestSeq)) return;
      }
      if (st.svd_dt) {
        HWMAP_UI.tab = "board";
      } else if (!S.meta) {
        HWMAP_UI.tab = (S.hw && S.hw.state) ? "board" : "periphs";
      } else {
        HWMAP_UI.tab = (HWMAP_UI.mmio && (HWMAP_UI.mmio.items || []).length) ? "xrefs" : ((S.hw && S.hw.state) ? "board" : "periphs");
      }
      if (requestSeq !== HWMAP_UI.requestSeq) return;
      renderHwmapTab();
      const s = st.stats || {};
      toast(`已加载 ${st.title || st.name}（启用外设 ${s.peripherals_enabled || 0} 个${st.applied_to_static ? " · 已注入 Ghidra 反编译" : ""}）`, "ok", 4500);
    } catch (e) {
      if (requestSeq !== HWMAP_UI.requestSeq) return;
      $("#mmioSummary").textContent = "加载失败：" + e.message;
      toast(e.message, "error", 6000);
    } finally {
      if (requestSeq === HWMAP_UI.requestSeq && btn) {
        btn.disabled = false;
        btn.textContent = "加载并注入";
      }
    }
  };

  async function openMmioModal(preferTab) {
    openModal("mmioModal");
    $("#mmioSummary").textContent = "正在读取外设映射与交叉引用…";
    await refreshHwmapData(typeof preferTab === "string" ? preferTab : "");
  }

  window.taHwmapPath = function () {
    return (HWMAP_UI.state && HWMAP_UI.state.open && HWMAP_UI.state.path)
      || ($("#hwmapPath") && $("#hwmapPath").value.trim()) || "";
  };

  window.taOpenMmioFiltered = async function (filterText, preferTab) {
    HWMAP_UI.filter = String(filterText || "").trim();
    const inp = $("#hwmapFilter");
    if (inp) inp.value = HWMAP_UI.filter;
    await openMmioModal(preferTab || "periphs");
  };

  /* -------------------- 4. 硬件工程视图切换 & 原理图↔PCB 交叉探针 -------------------- */
  window.taSyncHwViews = function (st) {
    const sel = $("#hwViewSel");
    if (!sel) return;
    const views = (st && st.views) || [];
    if (!views.length) {
      sel.classList.add("hidden");
      sel.innerHTML = "";
      return;
    }
    sel.classList.remove("hidden");
    sel.innerHTML = views.map((v) =>
      `<option value="${esc(v.id)}">${esc(v.label)}</option>`
    ).join("");
    if (st.active_view) sel.value = st.active_view;
  };

  async function hwSwitchView(viewId, afterSelect) {
    if (!S.hw.state || !viewId) return;
    const viewSeq = ++S.hw.viewSeq;
    try {
      $("#hwStatusLine").textContent = `正在切换视图 ${viewId} …`;
      const st = await api("/api/hw/view", { method: "POST", body: { view: viewId } });
      if (viewSeq !== S.hw.viewSeq) return;
      S.hw.state = st;
      S.hw.zoom = 1;
      S.hw.mode = st.has_preview ? "preview" : "vector";
      await hwRenderAll(st, S.hw.openSeq, viewSeq);
      if (viewSeq !== S.hw.viewSeq) return;
      if (afterSelect) afterSelect();
    } catch (e) {
      if (viewSeq !== S.hw.viewSeq) return;
      toast(e.message, "error", 5000);
    }
  }

  window.taRenderCrossProbe = async function () {
    const st = S.hw.state;
    const box = $("#hwSelection");
    if (!st || !box) return;
    const requestSeq = (S.hw.crossProbeSeq || 0) + 1;
    S.hw.crossProbeSeq = requestSeq;
    const viewSeq = S.hw.viewSeq;
    const statePath = st.path || "";
    box.querySelectorAll(".hwxprobe").forEach((el) => el.remove());
    const comp = S.hw.activeComp || "";
    const net = S.hw.activeNet || "";
    if (!comp && !net) return;
    const views = st.views || [];
    if (views.length <= 1) return;
    try {
      const qs = new URLSearchParams({ designator: comp, net }).toString();
      const loc = await api(`/api/hw/locate?${qs}`);
      if (requestSeq !== S.hw.crossProbeSeq || viewSeq !== S.hw.viewSeq || !S.hw.state
          || S.hw.state.path !== statePath || S.hw.activeComp !== comp || S.hw.activeNet !== net) return;
      const btns = [];
      for (const sh of (loc.sch || []).slice(0, 6)) {
        if (sh.view && sh.view !== st.active_view) {
          btns.push(`<button class="ghost small" data-xprobe-view="${esc(sh.view)}" data-xprobe-comp="${esc(comp)}" data-xprobe-net="${esc(net)}">原理图: ${esc(sh.sheet)}</button>`);
        }
      }
      if (loc.pcb && loc.pcb.view && loc.pcb.view !== st.active_view) {
        btns.push(`<button class="ghost small" data-xprobe-view="${esc(loc.pcb.view)}" data-xprobe-comp="${esc(comp)}" data-xprobe-net="${esc(net)}">⇄ 定位到 PCB (${loc.pcb.pad_count || 0} 焊盘 @ ${loc.pcb.x}, ${loc.pcb.y})</button>`);
      }
      if (!btns.length) return;
      const div = document.createElement("div");
      div.className = "hwxprobe";
      div.innerHTML = `<div class="xtitle">原理图 ↔ PCB 交叉探针</div><div class="xbtns">${btns.join("")}</div>`;
      box.appendChild(div);
    } catch (e) { /* ignore */ }
  };

  /* -------------------- 5. 双独立小窗架构 & 跨窗口实时同步 -------------------- */
  let remoteCtx = {};
  let lastCmdSeq = 0;
  const browserPopups = { agent: null, model: null };
  let browserPopupWatch = 0;

  function popupIsClosed(win) {
    if (!win) return true;
    try { return !!win.closed; } catch (_) { return true; }
  }

  function forgetBrowserPopup(kind) {
    browserPopups[kind] = null;
    if (!browserPopups.agent && !browserPopups.model && browserPopupWatch) {
      clearInterval(browserPopupWatch);
      browserPopupWatch = 0;
    }
  }

  function watchBrowserPopups() {
    if (browserPopupWatch) return;
    browserPopupWatch = setInterval(() => {
      for (const kind of ["agent", "model"]) {
        const win = browserPopups[kind];
        if (win && popupIsClosed(win)) forgetBrowserPopup(kind);
      }
    }, 500);
  }

  function rememberBrowserPopup(kind, win) {
    browserPopups[kind] = win;
    watchBrowserPopups();
  }

  window.taRemoteCtxText = function () {
    const c = remoteCtx || {};
    const bits = [];
    if (c.ws) bits.push(`主窗: ${c.ws}`);
    if (c.func || c.addr) bits.push(`${c.func || ""} ${c.addr || ""}`.trim());
    if (c.hw_comp || c.hw_net) bits.push(`板图[${c.hw_comp || c.hw_net}]`);
    if (c.fw_path) bits.push(`固件 ${basename(c.fw_path)}`);
    return bits.join(" · ");
  };

  window.taBuildChatContext = function () {
    if (POPUP_MODE === "agent" && remoteCtx && remoteCtx.ws) {
      return {
        addr: remoteCtx.addr || "",
        func: remoteCtx.func || "",
        view: remoteCtx.view || "",
        ws: remoteCtx.ws || "",
        hw_comp: remoteCtx.hw_comp || "",
        hw_net: remoteCtx.hw_net || "",
        hw_view: remoteCtx.hw_view || "",
        fw_path: remoteCtx.fw_path || "",
        fw_dir: remoteCtx.fw_dir || "",
      };
    }
    return {
      addr: S.curEA ? hx(S.curEA) : "",
      func: S.curFuncName || "",
      view: S.view || "",
      ws: S.ws || "",
      hw_comp: (S.hw && S.hw.activeComp) || "",
      hw_net: (S.hw && S.hw.activeNet) || "",
      hw_view: (S.hw && S.hw.state && S.hw.state.active_view) || "",
      fw_path: S.fwPath || "",
      fw_dir: S.fwLastDir || "",
    };
  };

  const pushUiContextDebounced = debounce(() => {
    if (POPUP_MODE) return;
    api("/api/ui/context", {
      method: "POST",
      body: window.taBuildChatContext(),
    }).catch(() => {});
  }, 180);

  window.taSyncUiContext = function () {
    const ctxEl = $("#agCtx");
    if (ctxEl) ctxEl.textContent = agCtxText();
    pushUiContextDebounced();
  };

  function toggleAgentDock(forceState) {
    if (POPUP_MODE) return;
    const on = typeof forceState === "boolean"
      ? forceState
      : !document.body.classList.contains("agent-docked");
    if (on && S.ws === "agent") {
      setWorkspace("static");
    }
    document.body.classList.toggle("agent-docked", on);
    const btn = $("#btnAgentDock");
    if (btn) btn.classList.toggle("on", on);
    if (on) {
      agentPoll();
      agMcpRefresh();
      window.taSyncUiContext();
      setTimeout(() => { const inp = $("#agInput"); if (inp) inp.focus(); }, 40);
    }
  }

  function toggleModelFloat(forceState, modelPath) {
    if (POPUP_MODE) return;
    const on = typeof forceState === "boolean"
      ? forceState
      : !document.body.classList.contains("model-floating");
    if (on && S.ws === "model") {
      setWorkspace("static");
    }
    document.body.classList.toggle("model-floating", on);
    const btn = $("#btnModelFloat");
    if (btn) btn.classList.toggle("on", on);
    if (on && modelPath && window.mdlOpen) {
      window.mdlOpen(modelPath);
    }
  }
  window.taOpenModelFloat = function (modelPath) {
    toggleModelFloat(true, modelPath || "");
  };

  async function openPopupWindow(kind, targetPath) {
    targetPath = targetPath || "";
    // 1) 桌面原生模式（pywebview 多窗口桥）
    if (window.pywebview && window.pywebview.api && window.pywebview.api.open_popup) {
      try {
        const res = await window.pywebview.api.open_popup(kind, targetPath);
        if (res && res.ok) {
          if (kind === "agent") toggleAgentDock(false);
          if (kind === "model") toggleModelFloat(false);
          toast(`已弹出独立的${kind === "agent" ? "分析助手" : "模型分析"}原生小窗`, "ok", 2500);
          return;
        }
      } catch (e) { /* 回退到浏览器弹窗 */ }
    }
    // 2) 浏览器模式：window.open 独立子窗口
    const current = browserPopups[kind];
    if (current && !popupIsClosed(current)) {
      try { current.focus(); } catch (_) { /* focus is best effort */ }
      return;
    }
    if (current) forgetBrowserPopup(kind);
    const qs = new URLSearchParams({ popup: kind });
    if (API_TOKEN) qs.set("token", API_TOKEN);
    if (targetPath) {
      let launchId = "";
      if (typeof api === "function") {
        try {
          const ticketRes = await api("/api/ui/popup-launch", {
            method: "POST",
            body: { kind, path: targetPath, role: "owner" },
          });
          launchId = (ticketRes && ticketRes.launch_id) || "";
        } catch (_) { /* fallback below */ }
      }
      if (launchId) qs.set("launch", launchId);
      else qs.set("path", targetPath);
    }
    const feat = kind === "agent"
      ? "width=540,height=820,resizable=yes,scrollbars=yes"
      : "width=960,height=720,resizable=yes,scrollbars=yes";
    const w = window.open(`/?${qs.toString()}`, `takeapart_${kind}`, feat);
    if (w) {
      rememberBrowserPopup(kind, w);
      if (kind === "agent") toggleAgentDock(false);
      if (kind === "model") toggleModelFloat(false);
      toast(`已在独立小窗打开${kind === "agent" ? "分析助手" : "模型分析"}`, "ok", 2400);
    } else {
      // 浏览器拦截弹窗时自动降级为页内悬浮/伴随小窗
      if (kind === "agent") toggleAgentDock(true);
      else toggleModelFloat(true, targetPath);
    }
  }

  async function sendMainCommand(action, payload) {
    if (!POPUP_MODE) return false;
    try {
      await api("/api/ui/command", { method: "POST", body: { action, payload } });
      toast("已联动主窗口定位", "ok", 1600);
      return true;
    } catch (e) {
      return false;
    }
  }

  async function handleMainCommand(cmd) {
    const act = cmd.action;
    const p = cmd.payload || {};
    if (act === "goto_addr" && p.addr) {
      setWorkspace("static");
      await doGoto(String(p.addr));
    } else if (act === "open_static" && p.path) {
      $("#filePath").value = p.path;
      await openFile(p.path);
    } else if (act === "select_hw") {
      setWorkspace("hardware");
      if (p.comp) hwSelectComp(p.comp);
      else if (p.net) hwSelectNet(p.net);
    }
  }

  /* -------------------- 事件绑定与初始化 -------------------- */
  function initFeatures() {
    if (POPUP_MODE === "agent" || POPUP_MODE === "model") {
      document.body.dataset.popup = POPUP_MODE;
      document.title = POPUP_MODE === "agent" ? "TakeApart · 分析助手小窗" : "TakeApart · 模型分析小窗";
      if (POPUP_MODE === "agent") {
        const head = $("#wsAgent .aghead");
        if (head) {
          const bar = document.createElement("div");
          bar.id = "popupSyncBar";
          bar.className = "popup-syncbar";
          bar.textContent = "已连接主窗口 · 点击回复中的 0x 地址可直接联动主窗口跳转";
          head.after(bar);
        }
        agentPoll();
        agMcpRefresh();
      } else if (POPUP_MODE === "model") {
        const launchTicket = typeof POPUP_LAUNCH_TICKET !== "undefined" ? POPUP_LAUNCH_TICKET : "";
        if (launchTicket && typeof api === "function") {
          api(`/api/ui/popup-launch/${encodeURIComponent(launchTicket)}`).then((info) => {
            const resolved = (info && info.path) || POPUP_INIT_PATH || ($("#mdlPath") && $("#mdlPath").value);
            if (resolved && window.mdlOpen) window.mdlOpen(resolved);
          }).catch(() => {
            const fallback = POPUP_INIT_PATH || ($("#mdlPath") && $("#mdlPath").value);
            if (fallback && window.mdlOpen) window.mdlOpen(fallback);
          });
        } else {
          const initP = POPUP_INIT_PATH || ($("#mdlPath") && $("#mdlPath").value);
          if (initP && window.mdlOpen) {
            setTimeout(() => window.mdlOpen(initP), 120);
          }
        }
      }
    }

    // 跨窗口同步轮询（仅在独立小窗或有小窗联动需求时轻量同步）
    api("/api/ui/sync?since_cmd=0").then((r) => {
      if (r) {
        lastCmdSeq = r.cmd_seq || 0;
        remoteCtx = r.context || {};
      }
    }).catch(() => {});

    let syncBusy = false;
    const syncTimer = setInterval(async () => {
      if (syncBusy || (document.hidden && !POPUP_MODE)) return;
      syncBusy = true;
      try {
        const r = await api(`/api/ui/sync?since_cmd=${lastCmdSeq}`);
        if (!r) return;
        if (POPUP_MODE === "agent") {
          remoteCtx = r.context || {};
          const bar = $("#popupSyncBar");
          if (bar) {
            const txt = window.taRemoteCtxText();
            bar.textContent = txt ? `实时联动 · ${txt}` : "已连接主窗口（等待主窗口打开目标或选择图元）";
          }
          const ctxEl = $("#agCtx");
          if (ctxEl) ctxEl.textContent = agCtxText();
          agentPoll();
        } else if (!POPUP_MODE && (r.commands || []).length) {
          for (const c of r.commands) {
            lastCmdSeq = Math.max(lastCmdSeq, c.seq || 0);
            await handleMainCommand(c);
          }
        }
        lastCmdSeq = Math.max(lastCmdSeq, r.cmd_seq || 0);
      } catch (e) { /* silent */ }
      finally { syncBusy = false; }
    }, 1100);

    window.addEventListener("pagehide", () => {
      clearInterval(syncTimer);
      if (browserPopupWatch) {
        clearInterval(browserPopupWatch);
        browserPopupWatch = 0;
      }
      if (typeof abortAllRequests === "function") {
        abortAllRequests("pagehide");
      }
      if (POPUP_MODE) {
        // Invalidate a queued runner still waiting for its settings to save.
        if (typeof MDL !== "undefined") MDL.requestSeq++;
        void stopPopupTasks();
      }
    });

    // 顶部与面板小窗按钮
    const btnAgentDock = $("#btnAgentDock");
    if (btnAgentDock) btnAgentDock.addEventListener("click", () => toggleAgentDock());
    const btnAgDockClose = $("#btnAgDockClose");
    if (btnAgDockClose) btnAgDockClose.addEventListener("click", () => toggleAgentDock(false));
    const btnAgPopout = $("#btnAgPopout");
    if (btnAgPopout) btnAgPopout.addEventListener("click", () => openPopupWindow("agent"));

    const btnModelFloat = $("#btnModelFloat");
    if (btnModelFloat) btnModelFloat.addEventListener("click", () => toggleModelFloat());
    const btnMdlFloatClose = $("#btnMdlFloatClose");
    if (btnMdlFloatClose) btnMdlFloatClose.addEventListener("click", () => toggleModelFloat(false));
    const btnMdlPopout = $("#btnMdlPopout");
    if (btnMdlPopout) {
      btnMdlPopout.addEventListener("click", () => {
        const curModel = (window.mdlState && window.mdlState().path) || ($("#mdlPath") && $("#mdlPath").value) || "";
        openPopupWindow("model", curModel);
      });
    }

    // 静态导航与 CFG / 设备树·SVD·MMIO 交互
    const btnBack = $("#btnNavBack"), btnFwd = $("#btnNavFwd");
    if (btnBack) btnBack.addEventListener("click", () => navRestore(NAV.idx - 1));
    if (btnFwd) btnFwd.addEventListener("click", () => navRestore(NAV.idx + 1));
    const btnMmio = $("#btnMmio");
    if (btnMmio) btnMmio.addEventListener("click", () => openMmioModal());
    const btnHwDtb = $("#btnHwDtb");
    if (btnHwDtb) btnHwDtb.addEventListener("click", () => openMmioModal("board"));
    const btnHwmapBrowse = $("#btnHwmapBrowse");
    if (btnHwmapBrowse) btnHwmapBrowse.addEventListener("click", () => openBrowse("hwmap"));
    const btnHwmapLoad = $("#btnHwmapLoad");
    if (btnHwmapLoad) btnHwmapLoad.addEventListener("click", () => window.taLoadHwmap());
    const hwmapPathInp = $("#hwmapPath");
    if (hwmapPathInp) hwmapPathInp.addEventListener("keydown", (e) => { if (e.key === "Enter") window.taLoadHwmap(); });
    const btnHwmapApply = $("#btnHwmapApply");
    if (btnHwmapApply) {
      btnHwmapApply.addEventListener("click", async () => {
        const requestSeq = ++HWMAP_UI.requestSeq;
        try {
          btnHwmapApply.disabled = true;
          const st = await api("/api/hwmap/apply", { method: "POST" });
          if (requestSeq !== HWMAP_UI.requestSeq) return;
          HWMAP_UI.state = st;
          if (S.meta) {
            HWMAP_UI.mmio = await api("/api/static/mmio");
            if (requestSeq !== HWMAP_UI.requestSeq) return;
          }
          if (!await refreshStaticAfterHwmap(requestSeq)) return;
          if (requestSeq !== HWMAP_UI.requestSeq) return;
          renderHwmapTab();
          toast("已将外设结构体与寄存器符号注入当前反编译目标", "ok", 3200);
        } catch (e) {
          if (requestSeq !== HWMAP_UI.requestSeq) return;
          toast(e.message, "error", 5000);
        } finally {
          if (requestSeq === HWMAP_UI.requestSeq) btnHwmapApply.disabled = false;
        }
      });
    }
    const btnHwmapClose = $("#btnHwmapClose");
    if (btnHwmapClose) {
      btnHwmapClose.addEventListener("click", async () => {
        const requestSeq = ++HWMAP_UI.requestSeq;
        try {
          await api("/api/hwmap/close", { method: "POST" });
          if (requestSeq !== HWMAP_UI.requestSeq) return;
          HWMAP_UI.state = { open: false };
          HWMAP_UI.correlateOverride = null;
          if ($("#hwmapPath")) $("#hwmapPath").value = "";
          if (S.meta) {
            try {
              const mmio = await api("/api/static/mmio");
              if (requestSeq !== HWMAP_UI.requestSeq) return;
              HWMAP_UI.mmio = mmio;
            } catch (e) {
              if (requestSeq !== HWMAP_UI.requestSeq) return;
              HWMAP_UI.mmio = null;
            }
          }
          if (requestSeq !== HWMAP_UI.requestSeq) return;
          renderHwmapTab();
          toast("已卸载设备树/SVD 映射并释放缓存", "ok", 2500);
        } catch (e) {
          if (requestSeq !== HWMAP_UI.requestSeq) return;
          toast(e.message, "error");
        }
      });
    }
    const runHwmapCorrelate = async (pathA = "", pathB = "") => {
      const requestSeq = ++HWMAP_UI.requestSeq;
      try {
        const pair = await api("/api/hwmap/correlate", {
          method: "POST",
          body: { path_a: pathA, path_b: pathB },
        });
        if (requestSeq !== HWMAP_UI.requestSeq) return;
        HWMAP_UI.correlateOverride = pair;
        HWMAP_UI.tab = "board";
        renderHwmapTab();
        toast(`核对完成：${pair.chip_message || ""}（匹配 ${pair.matched || 0}/${pair.dt_total || 0}）`,
          pair.chip_status === "mismatch" ? "error" : "ok", 4200);
      } catch (e) {
        if (requestSeq !== HWMAP_UI.requestSeq) return;
        toast(e.message, "error", 5500);
      }
    };
    const btnCorrBrowseA = $("#btnHwmapCorrBrowseA");
    const btnCorrBrowseB = $("#btnHwmapCorrBrowseB");
    const btnCorrRun = $("#btnHwmapCorrRun");
    if (btnCorrBrowseA) btnCorrBrowseA.addEventListener("click", () => openBrowse("input", "#hwmapCorrA"));
    if (btnCorrBrowseB) btnCorrBrowseB.addEventListener("click", () => openBrowse("input", "#hwmapCorrB"));
    if (btnCorrRun) {
      btnCorrRun.addEventListener("click", () => {
        const a = ($("#hwmapCorrA") && $("#hwmapCorrA").value || "").trim().replace(/^"|"$/g, "");
        const b = ($("#hwmapCorrB") && $("#hwmapCorrB").value || "").trim().replace(/^"|"$/g, "");
        runHwmapCorrelate(a, b);
      });
    }
    const hwmapSlots = $("#hwmapSlots");
    if (hwmapSlots) {
      hwmapSlots.addEventListener("click", (e) => {
        if (e.target.closest("#btnHwmapCorrelate")) runHwmapCorrelate("", "");
      });
    }
    const hwmapTabs = $("#hwmapTabs");
    if (hwmapTabs) {
      hwmapTabs.addEventListener("click", (e) => {
        const b = e.target.closest("[data-hmtab]");
        if (!b) return;
        HWMAP_UI.tab = b.dataset.hmtab;
        renderHwmapTab();
      });
    }
    const hwmapFilter = $("#hwmapFilter");
    if (hwmapFilter) {
      hwmapFilter.addEventListener("input", (e) => {
        HWMAP_UI.filter = e.target.value || "";
        renderHwmapTab();
      });
    }
    const mmioModal = $("#mmioModal");
    if (mmioModal) {
      mmioModal.addEventListener("click", async (e) => {
        if (e.target.id === "mmioModal" || e.target.dataset.close) {
          closeModal("mmioModal");
          return;
        }
        const fnBtn = e.target.closest("[data-mmio-fn]");
        if (fnBtn) {
          closeModal("mmioModal");
          setWorkspace("static");
          await gotoAddress(Number(fnBtn.dataset.mmioFn));
          return;
        }
        const compBtn = e.target.closest("[data-hwmap-comp]");
        if (compBtn) {
          closeModal("mmioModal");
          setWorkspace("hardware");
          hwSelectComp(compBtn.dataset.hwmapComp);
          return;
        }
        const netBtn = e.target.closest("[data-hwmap-net]");
        if (netBtn) {
          closeModal("mmioModal");
          setWorkspace("hardware");
          hwSelectNet(netBtn.dataset.hwmapNet);
        }
      });
    }
    const cfgGraph = $("#cfgGraph");
    if (cfgGraph) {
      cfgGraph.addEventListener("click", async (e) => {
        const jump = e.target.closest("[data-cfg-jump]");
        if (!jump) return;
        const ea = cfgJumpAddress(jump.dataset.cfgJump);
        if (ea == null) return;
        showView("disasm");
        await gotoAddress(ea);
      });
      cfgGraph.addEventListener("dblclick", async (e) => {
        const node = e.target.closest("[data-cfg-ea]");
        if (!node) return;
        const ea = Number(node.dataset.cfgEa);
        showView("disasm");
        const row = $(`#disasm .line[data-ea="${ea}"]`);
        if (row) { selectLine(row); row.scrollIntoView({ block: "center" }); }
      });
    }

    // 硬件视图下拉与交叉探针点击
    const hwViewSel = $("#hwViewSel");
    if (hwViewSel) {
      hwViewSel.addEventListener("change", (e) => hwSwitchView(e.target.value));
    }
    document.addEventListener("click", async (e) => {
      const xp = e.target.closest("[data-xprobe-view]");
      if (xp) {
        const v = xp.dataset.xprobeView;
        const comp = xp.dataset.xprobeComp;
        const net = xp.dataset.xprobeNet;
        await hwSwitchView(v, () => {
          if (comp) hwSelectComp(comp);
          else if (net) hwSelectNet(net);
        });
        return;
      }
      const mwin = e.target.closest("[data-open-model-win]");
      if (mwin) {
        const mp = mwin.dataset.openModelWin;
        toggleModelFloat(true, mp);
        return;
      }
      const agAddr = e.target.closest("[data-ag-addr]");
      if (agAddr) {
        const addr = agAddr.dataset.agAddr;
        if (POPUP_MODE === "agent") {
          await sendMainCommand("goto_addr", { addr });
        } else if (S.meta) {
          setWorkspace("static");
          await doGoto(addr);
        }
      }
    });

    // 全局快捷键：Ctrl+J 呼出/收起右侧分析助手小窗；Alt+← / Alt+→ 静态浏览历史后退/前进
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && !POPUP_MODE) {
        // Match desktop IDE overlay behavior: Escape dismisses the most
        // prominent floating tool before it reaches the active workspace.
        if (document.body.classList.contains("model-floating")) {
          e.preventDefault();
          toggleModelFloat(false);
          return;
        }
        if (document.body.classList.contains("agent-docked")) {
          e.preventDefault();
          toggleAgentDock(false);
          return;
        }
      }
      if (e.ctrlKey && !e.altKey && !e.shiftKey && e.key.toLowerCase() === "j") {
        e.preventDefault();
        toggleAgentDock();
        return;
      }
      if (e.altKey && !e.ctrlKey && S.ws === "static") {
        if (e.key === "ArrowLeft") {
          e.preventDefault();
          navRestore(NAV.idx - 1);
        } else if (e.key === "ArrowRight") {
          e.preventDefault();
          navRestore(NAV.idx + 1);
        }
      }
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initFeatures);
  } else {
    initFeatures();
  }
})();
