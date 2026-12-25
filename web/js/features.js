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
      return new URLSearchParams(location.search).get("path") || "";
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

  window.taRenderCfg = function () {
    const box = $("#cfgGraph");
    if (!box) return;
    const lines = S.lastDisasmLines || [];
    if (!S.meta || !lines.length) {
      box.innerHTML = `<div class="panehint">先打开文件并选择一个函数查看基本块控制流图（CFG）</div>`;
      return;
    }
    const lineIdx = new Map();
    lines.forEach((l, i) => lineIdx.set(l.ea, i));
    const leaders = new Set([lines[0].ea]);
    const brInfo = new Map();
    for (let i = 0; i < lines.length; i++) {
      const br = parseBranchTarget(lines[i]);
      if (!br) continue;
      brInfo.set(lines[i].ea, br);
      if (br.target && lineIdx.has(br.target)) leaders.add(br.target);
      if (i + 1 < lines.length) leaders.add(lines[i + 1].ea);
    }
    const blocks = [];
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
    const blockByStart = new Map();
    blocks.forEach((b) => blockByStart.set(b.start, b));
    for (let i = 0; i < blocks.length; i++) {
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
        <marker id="cfgArrow-taken" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M 0 1 L 10 5 L 0 9 z" fill="#5cc98a"/></marker>
        <marker id="cfgArrow-fall" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M 0 1 L 10 5 L 0 9 z" fill="#ff7b72"/></marker>
        <marker id="cfgArrow-jmp" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M 0 1 L 10 5 L 0 9 z" fill="#5da8e8"/></marker>
      </defs>
      ${edgesSvg.join("")}
      ${nodesSvg.join("")}
    </svg>`;
  };

  /* -------------------- 3. 裸机 MMIO 外设交叉引用弹窗 -------------------- */
  async function openMmioModal() {
    if (!S.meta) { toast("先在静态分析页打开裸机固件", "error"); return; }
    openModal("mmioModal");
    $("#mmioSummary").textContent = "正在扫描外设 MMIO 寄存器交叉引用（若已打开原理图将自动关联引脚网络）…";
    $("#mmioList").innerHTML = "";
    try {
      const r = await api("/api/static/mmio");
      if (!r.supported) {
        $("#mmioSummary").textContent = "当前目标未匹配裸机 MCU 外设映射表（适用于 STM32 / GD32 / CH32V / nRF52 / RP2040 等 Cortex-M / RV32 裸机固件）。";
        return;
      }
      const items = r.items || [];
      $("#mmioSummary").textContent = `芯片映射族：${r.family} · 命中 ${items.length} 个被代码引用的硬件外设寄存器`;
      if (!items.length) {
        $("#mmioList").innerHTML = `<div class="panehint">未发现对已知外设 MMIO 地址的直接引用（可能是带 OS 的用户态程序，或载入基址未对齐）。</div>`;
        return;
      }
      $("#mmioList").innerHTML = items.map((it) => {
        const fnBtns = (it.functions || []).map((f) =>
          `<button class="ghost small" data-mmio-fn="${f.ea}" title="跳转到函数 ${esc(f.name)} @ ${hx(f.ea)}">${esc(f.name)} (${hx(f.ea)})</button>`
        ).join(" ");
        const nets = (it.board_nets || []).length
          ? `<div class="dim small" style="color:var(--green)">板图引脚联动：${esc(it.board_nets.join(" · "))}</div>`
          : "";
        return `<div class="hwcrossblock">
          <div class="hwname"><b>${esc(it.register)}</b> <span class="chip gray">${esc(it.mmio_hex)}</span> <span class="chip ok">${esc(it.peripheral)}</span> <span class="dim small">${esc(it.desc || "")}</span></div>
          ${nets}
          <div style="margin-top:5px;display:flex;flex-wrap:wrap;gap:5px">${fnBtns}</div>
        </div>`;
      }).join("");
    } catch (e) {
      $("#mmioSummary").textContent = "读取失败：" + e.message;
    }
  }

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
    try {
      $("#hwStatusLine").textContent = `正在切换视图 ${viewId} …`;
      const st = await api("/api/hw/view", { method: "POST", body: { view: viewId } });
      S.hw.state = st;
      S.hw.zoom = 1;
      S.hw.mode = st.has_preview ? "preview" : "vector";
      await hwRenderAll(st);
      if (afterSelect) afterSelect();
    } catch (e) {
      toast(e.message, "error", 5000);
    }
  }

  window.taRenderCrossProbe = async function () {
    const st = S.hw.state;
    const box = $("#hwSelection");
    if (!st || !box) return;
    const comp = S.hw.activeComp || "";
    const net = S.hw.activeNet || "";
    if (!comp && !net) return;
    const views = st.views || [];
    if (views.length <= 1) return;
    try {
      const qs = new URLSearchParams({ designator: comp, net }).toString();
      const loc = await api(`/api/hw/locate?${qs}`);
      if (S.hw.activeComp !== comp || S.hw.activeNet !== net) return;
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
    const qs = new URLSearchParams({ popup: kind });
    if (API_TOKEN) qs.set("token", API_TOKEN);
    if (targetPath) qs.set("path", targetPath);
    const feat = kind === "agent"
      ? "width=540,height=820,resizable=yes,scrollbars=yes"
      : "width=960,height=720,resizable=yes,scrollbars=yes";
    const w = window.open(`/?${qs.toString()}`, `takeapart_${kind}`, feat);
    if (w) {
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
        const initP = POPUP_INIT_PATH || ($("#mdlPath") && $("#mdlPath").value);
        if (initP && window.mdlOpen) {
          setTimeout(() => window.mdlOpen(initP), 120);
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

    // 静态导航与 CFG / MMIO 交互
    const btnBack = $("#btnNavBack"), btnFwd = $("#btnNavFwd");
    if (btnBack) btnBack.addEventListener("click", () => navRestore(NAV.idx - 1));
    if (btnFwd) btnFwd.addEventListener("click", () => navRestore(NAV.idx + 1));
    const btnMmio = $("#btnMmio");
    if (btnMmio) btnMmio.addEventListener("click", openMmioModal);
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
          await gotoAddress(Number(fnBtn.dataset.mmioFn));
        }
      });
    }
    const cfgGraph = $("#cfgGraph");
    if (cfgGraph) {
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
