/* TakeApart Extended Workbench Panels
 * Surfaces backend capabilities directly in the UI without modifying core workflows:
 *  1. Native static triage & Ghidra cross-comparison (/api/static/native-header|analyze|compare)
 *  2. Unified lifecycle task monitor modal (/api/tasks)
 *  3. Full-chain pipeline version diff & evidence-graph diff (/api/pipeline/diff)
 *  4. Offline reverse skill catalog & workflow planner (/api/agent/skills)
 */
(function () {
  /* -------------------- 1. Native Static Triage & Ghidra Compare -------------------- */
  const NATIVE_UI = {
    tab: "overview",
    filter: "",
    header: null,
    analysis: null,
    comparison: null,
    busy: false,
    requestSeq: 0,
  };

  function nativeTargetPath() {
    const inp = $("#nativePath");
    const typed = inp ? inp.value.trim().replace(/^"|"$/g, "") : "";
    if (typed) return typed;
    const openPath = (S.meta && S.meta.path) || ($("#filePath") && $("#filePath").value.trim()) || "";
    if (openPath && inp) inp.value = openPath;
    return openPath.replace(/^"|"$/g, "");
  }

  function nativeReqPayload() {
    return {
      path: nativeTargetPath(),
      proc: ($("#nativeArch") && $("#nativeArch").value.trim()) || ($("#fwArch") && $("#fwArch").value.trim()) || "",
      base: ($("#nativeBase") && $("#nativeBase").value.trim()) || ($("#fwBase") && $("#fwBase").value.trim()) || "",
      entry: ($("#nativeEntry") && $("#nativeEntry").value.trim()) || ($("#fwEntry") && $("#fwEntry").value.trim()) || "",
    };
  }

  function setNativeBusy(busy, label) {
    NATIVE_UI.busy = busy;
    for (const id of ["#btnNativeHeader", "#btnNativeAnalyze", "#btnNativeCompare"]) {
      const b = $(id);
      if (b) b.disabled = busy;
    }
    const chip = $("#nativeChip");
    if (chip && busy) {
      chip.className = "chip busy";
      chip.textContent = label || "分析中…";
    }
  }

  function updateNativeHeader() {
    const chip = $("#nativeChip");
    const sum = $("#nativeSummary");
    const data = NATIVE_UI.analysis;
    const hdr = NATIVE_UI.header;
    if (data && data.image) {
      const img = data.image;
      const cov = data.coverage || {};
      const st = data.stats || {};
      const ok = cov.status === "complete";
      if (chip) {
        chip.className = ok ? "chip ok" : "chip warn";
        chip.textContent = `${img.format || "BIN"} · ${img.arch || "unknown"} · ${ok ? "完整" : "部分覆盖"}`;
      }
      if (sum) {
        sum.textContent = `入口 ${img.entry != null ? hx(img.entry) : "-"} · 函数 ${st.functions || 0} · 段 ${st.segments || 0} · 符号 ${st.symbols || 0} · 硬件线索 ${(data.hardware_hints || []).length}`;
      }
      return;
    }
    if (hdr) {
      const endian = hdr.endianness || hdr.endian || "";
      if (chip) {
        chip.className = hdr.format && hdr.format !== "unknown" ? "chip ok" : "chip gray";
        chip.textContent = `${hdr.format || "unknown"} · ${hdr.arch || "unknown"}`;
      }
      if (sum) {
        sum.textContent = `头部快读：${hdr.bits || "?"} 位 ${endian} · 入口 ${hdr.entry != null ? hx(hdr.entry) : "-"} · 大小 ${fmtSize(hdr.size || hdr.file_size || 0)}`;
      }
      return;
    }
    if (chip) {
      chip.className = "chip gray";
      chip.textContent = "未分析";
    }
    if (sum) {
      sum.textContent = "无需启动 Ghidra JVM，即可做有界头部解析、段/符号/函数发现与硬件路径提取。";
    }
  }

  function nativeMetadata(img) {
    const resNames = img.resources?.type_names?.length ? img.resources.type_names.join(", ") : img.resources?.type_ids?.join(", ");
    const modParts = [];
    if (img.modinfo?.license) modParts.push("license=" + img.modinfo.license);
    if (img.modinfo?.depends) modParts.push("depends=" + img.modinfo.depends);
    const elfDesc = [img.elf_type, img.linking].filter(Boolean).join(" · ");
    const fields = [
      ["ELF 类型 / 链接", elfDesc],
      ["动态解释器", img.interpreter],
      ["PE 子系统", img.subsystem != null ? img.subsystem_name + " (" + img.subsystem + ")" : ""],
      ["文件版本", img.file_version],
      ["产品版本", img.product_version && img.product_version !== img.file_version ? img.product_version : ""],
      ["文件描述", img.file_description],
      ["PE 资源类型", resNames],
      ["模块 vermagic", img.vermagic],
      ["模块属性", modParts.join(" · ")],
      ["Java class 版本", img.class_major != null ? img.class_major + "." + img.class_minor : ""],
    ];
    return fields.filter(([, value]) => value).map(([key, value]) =>
      `<div class="wb-kv"><div class="k">${esc(key)}</div><div class="v">${esc(String(value))}</div></div>`
    ).join("");
  }

  function renderNativeTab() {
    const box = $("#nativeBody");
    if (!box) return;
    $$("#nativeTabs button").forEach((b) => b.classList.toggle("active", b.dataset.ntab === NATIVE_UI.tab));
    updateNativeHeader();
    const flt = (NATIVE_UI.filter || "").trim().toLowerCase();
    const data = NATIVE_UI.analysis;
    const hdr = NATIVE_UI.header;

    if (NATIVE_UI.tab === "compare") {
      const cmp = NATIVE_UI.comparison || (data && data.provider_comparison);
      if (!cmp) {
        box.innerHTML = `<div class="panehint">尚未执行交叉比对。先在静态分析页通过 Ghidra 打开同一文件，再点击上方 <b>与 Ghidra 比对</b>，即可显式查看两边函数发现的重合度与差异地址。</div>`;
        return;
      }
      const m = cmp.metrics || {};
      const nativeOnly = (cmp.native_only || []).filter((a) => !flt || String(a).toLowerCase().includes(flt));
      const provOnly = (cmp.provider_only || []).filter((a) => !flt || String(a).toLowerCase().includes(flt));
      const matched = (cmp.matched || []).filter((a) => !flt || String(a).toLowerCase().includes(flt));
      const jumpChip = (addr) => `<button class="ghost small mono" data-native-ea="${esc(addr)}" title="在静态分析视图跳转到 ${esc(addr)}">${esc(addr)}</button>`;
      box.innerHTML = `
        <div class="wb-kvgrid">
          <div class="wb-kv"><div class="k">比对状态</div><div class="v">${esc(cmp.status === "match" ? "完全一致" : "存在差异")}</div></div>
          <div class="wb-kv"><div class="k">重合函数</div><div class="v">${cmp.matched_count || 0} / ${m.union || 0}</div></div>
          <div class="wb-kv"><div class="k">Native / ${esc(cmp.provider || "Ghidra")}</div><div class="v">${cmp.native_count || 0} / ${cmp.provider_count || 0}</div></div>
          <div class="wb-kv"><div class="k">Precision / Recall / F1</div><div class="v">${((m.precision || 0) * 100).toFixed(1)}% / ${((m.recall || 0) * 100).toFixed(1)}% / ${((m.f1 || 0) * 100).toFixed(1)}%</div></div>
        </div>
        ${(cmp.diagnostics || []).length ? `<div class="wb-section"><div class="wb-section-head">诊断提示</div><div class="wb-section-body"><ul class="wb-note-list">${cmp.diagnostics.map((d) => `<li>${esc(d)}</li>`).join("")}</ul></div></div>` : ""}
        <div class="wb-section">
          <div class="wb-section-head">仅 Native 发现（${nativeOnly.length}）</div>
          <div class="wb-section-body"><div class="wb-chiplist">${nativeOnly.slice(0, 120).map(jumpChip).join("") || `<span class="dim small">无</span>`}</div></div>
        </div>
        <div class="wb-section">
          <div class="wb-section-head">仅 ${esc(cmp.provider || "Ghidra")} 发现（${provOnly.length}）</div>
          <div class="wb-section-body"><div class="wb-chiplist">${provOnly.slice(0, 120).map(jumpChip).join("") || `<span class="dim small">无</span>`}</div></div>
        </div>
        <div class="wb-section">
          <div class="wb-section-head">两边一致函数（${matched.length}）</div>
          <div class="wb-section-body"><div class="wb-chiplist">${matched.slice(0, 120).map(jumpChip).join("") || `<span class="dim small">无</span>`}</div></div>
        </div>`;
      return;
    }

    if (!data && hdr) {
      const endian = hdr.endianness || hdr.endian || "-";
      box.innerHTML = `
        <div class="wb-kvgrid">
          <div class="wb-kv"><div class="k">文件格式</div><div class="v">${esc(hdr.format || "unknown")}</div></div>
          <div class="wb-kv"><div class="k">目标架构</div><div class="v">${esc(hdr.arch || "unknown")}</div></div>
          <div class="wb-kv"><div class="k">位宽 / 端序</div><div class="v">${esc((hdr.bits || "?") + " bit · " + endian)}</div></div>
          <div class="wb-kv"><div class="k">入口地址</div><div class="v">${hdr.entry != null ? esc(hx(hdr.entry)) : "-"}</div></div>
          ${nativeMetadata(hdr)}
          <div class="wb-kv"><div class="k">运行时入口</div><div class="v">${hdr.runtime_entry != null ? esc(hx(hdr.runtime_entry)) : "-"}</div></div>
          <div class="wb-kv"><div class="k">文件体积</div><div class="v">${esc(fmtSize(hdr.size || hdr.file_size || 0))}</div></div>
        </div>
        <div class="panehint">已完成头部识别，PE 文件会按需读取版本资源。点上方 <b>原生分析</b> 可进一步发现段、符号、有界 CFG 函数与硬件设备线索。</div>`;
      return;
    }

    if (!data) {
      box.innerHTML = `<div class="panehint">输入或浏览本地 ELF / PE / 裸固件文件，点 <b>快读头部</b>（毫秒级）或 <b>原生分析</b>（无需 Ghidra）。如静态分析页已加载同文件，也可直接点 <b>与 Ghidra 比对</b>。</div>`;
      return;
    }

    if (NATIVE_UI.tab === "overview") {
      const img = data.image || {};
      const st = data.stats || {};
      const cov = data.coverage || {};
      const lims = cov.limitations || [];
      const diags = cov.diagnostics || [];
      const endian = img.endianness || img.endian || "-";
      const baseVal = img.image_base != null ? img.image_base : img.load_base;
      box.innerHTML = `
        <div class="wb-kvgrid">
          <div class="wb-kv"><div class="k">格式 / 架构</div><div class="v">${esc((img.format || "unknown") + " · " + (img.arch || "unknown"))}</div></div>
          <div class="wb-kv"><div class="k">位宽 / 端序</div><div class="v">${esc((img.bits || "?") + " bit · " + endian)}</div></div>
          ${nativeMetadata(img)}
          <div class="wb-kv"><div class="k">入口 / 基址</div><div class="v">${img.entry != null ? esc(hx(img.entry)) : "-"} / ${baseVal != null ? esc(hx(baseVal)) : "0x0"}</div></div>
          <div class="wb-kv"><div class="k">文件体积</div><div class="v">${esc(fmtSize(img.file_size || img.raw_size || 0))}</div></div>
          <div class="wb-kv"><div class="k">函数 / 关系</div><div class="v">${st.functions || 0} / ${st.relations || 0}</div></div>
          <div class="wb-kv"><div class="k">段 / 符号 / 字符串</div><div class="v">${st.segments || 0} / ${st.symbols || 0} / ${st.strings || 0}</div></div>
        </div>
        ${img.sha256 ? `<div class="dim small mono" style="margin-bottom:8px">SHA-256: ${esc(img.sha256)}</div>` : ""}
        <div class="wb-section">
          <div class="wb-section-head">覆盖度与分析边界 <span class="chip ${cov.status === "complete" ? "ok" : "warn"}">${esc(cov.status || "partial")}</span></div>
          <div class="wb-section-body">
            ${lims.length ? `<ul class="wb-note-list">${lims.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>` : `<div class="dim small">无额外边界截断</div>`}
            ${diags.length ? `<div class="dim small" style="margin-top:6px">诊断：${esc(diags.join("；"))}</div>` : ""}
          </div>
        </div>`;
      return;
    }

    if (NATIVE_UI.tab === "functions") {
      const fns = (data.functions || []).filter((fn) => {
        if (!flt) return true;
        const ea = fn.address != null ? hx(fn.address) : "";
        return `${fn.name || ""} ${ea} ${fn.source || ""} ${fn.evidence_id || ""}`.toLowerCase().includes(flt);
      });
      if (!fns.length) {
        box.innerHTML = `<div class="panehint">未发现匹配的函数。</div>`;
        return;
      }
      box.innerHTML = `<div class="wb-section"><table class="wb-table">
        <thead><tr><th>地址</th><th>函数名</th><th>来源</th><th>大小</th><th>块 / 边</th><th>操作</th></tr></thead>
        <tbody>${fns.slice(0, 200).map((fn) => {
          const ea = fn.address != null ? hx(fn.address) : "-";
          const stats = (fn.cfg && fn.cfg.stats) || {};
          return `<tr>
            <td>${esc(ea)}</td>
            <td><b>${esc(fn.name || ea)}</b></td>
            <td><span class="chip gray">${esc(fn.source || "-")}</span></td>
            <td>${fn.size ? esc(fn.size + " B") : "-"}</td>
            <td>${stats.blocks || 0} / ${stats.edges || 0}</td>
            <td>${fn.address != null ? `<button class="ghost small" data-native-ea="${esc(ea)}">跳转</button>` : ""}</td>
          </tr>`;
        }).join("")}</tbody>
      </table></div>`;
      return;
    }

    if (NATIVE_UI.tab === "segments") {
      const segs = (data.segments || []).filter((s) => !flt || `${s.name || ""} ${hx(s.vaddr || 0)}`.toLowerCase().includes(flt));
      const syms = (data.symbols || []).filter((s) => !flt || `${s.name || ""} ${hx(s.address || 0)}`.toLowerCase().includes(flt));
      box.innerHTML = `
        <div class="wb-section">
          <div class="wb-section-head">段表（${segs.length}）</div>
          <table class="wb-table">
            <thead><tr><th>名称</th><th>虚拟地址</th><th>大小</th><th>文件偏移</th><th>属性</th></tr></thead>
            <tbody>${segs.slice(0, 100).map((s) => {
              const foff = s.file_offset != null ? s.file_offset : (s.offset || 0);
              const perms = `${s.executable ? "X" : ""}${s.writable ? "W" : ""}` || "R";
              return `<tr>
                <td><b>${esc(s.name || "-")}</b></td>
                <td>${esc(hx(s.vaddr || 0))}</td>
                <td>${esc(fmtSize(s.size || 0))}</td>
                <td>${esc(hx(foff))}</td>
                <td><span class="chip ${s.executable ? "ok" : (s.writable ? "warn" : "gray")}">${esc(perms)}</span></td>
              </tr>`;
            }).join("") || `<tr><td colspan="5" class="dim">无段信息</td></tr>`}</tbody>
          </table>
        </div>
        <div class="wb-section">
          <div class="wb-section-head">符号（${syms.length}）</div>
          <table class="wb-table">
            <thead><tr><th>地址</th><th>名称</th><th>类型</th></tr></thead>
            <tbody>${syms.slice(0, 150).map((s) => `<tr>
              <td>${s.address != null ? esc(hx(s.address)) : "-"}</td>
              <td>${esc(s.name || "-")}</td>
              <td>${esc(s.kind || s.source || "-")}</td>
            </tr>`).join("") || `<tr><td colspan="3" class="dim">无符号表（目标可能已 strip）</td></tr>`}</tbody>
          </table>
        </div>`;
      return;
    }

    if (NATIVE_UI.tab === "hints") {
      const hints = (data.hardware_hints || []).filter((h) => !flt || JSON.stringify(h).toLowerCase().includes(flt));
      const strs = (data.strings || []).filter((s) => !flt || `${s.text || s.value || ""}`.toLowerCase().includes(flt));
      box.innerHTML = `
        <div class="wb-section">
          <div class="wb-section-head">硬件与设备节点线索（${hints.length}）</div>
          <div class="wb-section-body">${hints.slice(0, 120).map((h) => {
            const val = typeof h === "string" ? h : (h.path || h.text || h.value || JSON.stringify(h));
            const kind = typeof h === "object" && h ? (h.kind || h.category || "hint") : "path";
            const addr = typeof h === "object" && h && h.address != null ? hx(h.address) : "";
            return `<div class="diff-item"><span class="chip ok">${esc(kind)}</span> <code>${esc(val)}</code> ${addr ? `<span class="dim mono">${esc(addr)}</span>` : ""}</div>`;
          }).join("") || `<div class="dim small">未在读入窗口内发现 /dev、/sys 或 MMIO 硬件线索</div>`}</div>
        </div>
        <div class="wb-section">
          <div class="wb-section-head">可读字符串样本（${strs.length}）</div>
          <div class="wb-section-body">${strs.slice(0, 120).map((s) => {
            const txt = typeof s === "string" ? s : (s.text || s.value || "");
            const addr = typeof s === "object" && s && s.address != null ? hx(s.address) : (s?.file_offset != null ? "文件偏移 " + hx(s.file_offset) : "");
            const seg = typeof s === "object" && s && s.segment ? `[${s.segment}] ` : "";
            return `<div class="diff-item">${addr ? `<span class="dim mono">${esc(seg + addr)}</span> ` : ""}<code>${esc(txt)}</code></div>`;
          }).join("") || `<div class="dim small">无匹配字符串</div>`}</div>
        </div>`;
    }
  }

  async function runNativeAction(mode) {
    const req = nativeReqPayload();
    if (!req.path) {
      toast("请先选择或输入待分析的本地文件路径", "error");
      return;
    }
    const requestSeq = ++NATIVE_UI.requestSeq;
    // A header-only read is a new target inspection.  Do not let a previous
    // full analysis win the renderer's data precedence and make the user
    // believe the new path was analyzed.  The same reset also prevents a
    // comparison result from being shown for the wrong file.
    if (mode === "header") {
      NATIVE_UI.analysis = null;
      NATIVE_UI.comparison = null;
    }
    const labels = { header: "读取头部…", analyze: "原生分析中…", compare: "交叉比对中…" };
    setNativeBusy(true, labels[mode]);
    try {
      if (mode === "header") {
        const header = await api("/api/static/native-header", { method: "POST", body: req });
        if (requestSeq !== NATIVE_UI.requestSeq) return;
        NATIVE_UI.header = header;
        NATIVE_UI.tab = "overview";
      } else if (mode === "analyze") {
        const analysis = await api("/api/static/native-analyze", { method: "POST", body: req });
        if (requestSeq !== NATIVE_UI.requestSeq) return;
        NATIVE_UI.analysis = analysis;
        NATIVE_UI.header = NATIVE_UI.analysis.image || null;
        if (NATIVE_UI.tab === "compare") NATIVE_UI.tab = "overview";
      } else if (mode === "compare") {
        const res = await api("/api/static/native-compare", { method: "POST", body: req });
        if (requestSeq !== NATIVE_UI.requestSeq) return;
        NATIVE_UI.analysis = res;
        NATIVE_UI.comparison = res.provider_comparison || null;
        NATIVE_UI.tab = "compare";
      }
      renderNativeTab();
    } catch (e) {
      if (requestSeq !== NATIVE_UI.requestSeq) return;
      toast(e.message, "error", 6000);
      const chip = $("#nativeChip");
      if (chip) { chip.className = "chip err"; chip.textContent = "失败"; }
    } finally {
      if (requestSeq === NATIVE_UI.requestSeq) {
        setNativeBusy(false);
        updateNativeHeader();
      }
    }
  }

  function openNativeModal() {
    openModal("nativeModal");
    nativeTargetPath();
    renderNativeTab();
  }

  /* -------------------- 2. Unified Lifecycle Task Center (/api/tasks) -------------------- */
  function taskStateBadge(state) {
    const map = {
      running: ["busy", "运行中"],
      queued: ["busy", "排队中"],
      succeeded: ["ok", "已完成"],
      idle: ["gray", "空闲"],
      failed: ["err", "失败"],
      timeout: ["err", "超时"],
      cancelled: ["warn", "已取消"],
    };
    const [cls, txt] = map[state] || ["gray", state || "未知"];
    return `<span class="chip ${cls}">${esc(txt)}</span>`;
  }

  function renderTaskModal(snapshot) {
    const list = $("#taskModalList");
    const count = $("#taskModalCount");
    if (!list) return;
    const rows = Array.isArray(snapshot && snapshot.tasks) ? snapshot.tasks : [];
    const active = rows.filter((r) => r && (r.state === "running" || r.state === "queued")).length;
    const failed = rows.filter((r) => r && (r.state === "failed" || r.state === "timeout")).length;
    if (count) {
      count.className = failed ? "chip err" : (active ? "chip busy" : "chip gray");
      count.textContent = `${rows.length} 项 · ${active} 运行中${failed ? ` · ${failed} 异常` : ""}`;
    }
    if (!rows.length) {
      list.innerHTML = `<div class="panehint">当前没有记录到的任务条目。</div>`;
      return;
    }
    list.innerHTML = rows.map((r) => {
      const pct = typeof r.progress === "number" && r.progress >= 0 && r.progress <= 100
        ? `<div class="task-bar"><span style="width:${Math.round(r.progress)}%"></span></div>` : "";
      // lifecycle.task_snapshot() exposes task_id/updated.  Keep the opaque
      // identifier visible so users can correlate a row with API logs.
      const taskId = r.task_id || r.id || "";
      const updated = r.updated || r.updated_at || "";
      const meta = [r.kind, taskId, updated].filter(Boolean).join(" · ");
      const err = r.error ? `<div class="task-err">${esc(r.error)}</div>` : "";
      return `<div class="task-row">
        <div class="task-main">
          <div class="task-title"><span>${esc(r.label || taskId || "任务")}</span>${taskStateBadge(r.state)}</div>
          <div class="task-meta">${esc(meta)}</div>
          ${pct}${err}
        </div>
      </div>`;
    }).join("");
  }

  // A slow response from an earlier click must never overwrite a newer
  // refresh, or repopulate a modal after the user has closed it.  This is
  // especially easy to hit while a Ghidra job is changing task state.
  let taskRequestSeq = 0;
  window.taInvalidatePanelModal = (id) => {
    if (id === "nativeModal") {
      NATIVE_UI.requestSeq += 1;
      setNativeBusy(false);
    }
    if (id === "taskModal") taskRequestSeq += 1;
    if (id === "skillsModal") skillsRequestSeq += 1;
    if (id === "pipeDiffModal") {
      pipeOptionsSeq += 1;
      pipeRunSeq += 1;
      const btn = $("#btnPipeDiffRun");
      if (btn) btn.disabled = false;
    }
  };
  async function openTaskModal() {
    const requestSeq = ++taskRequestSeq;
    openModal("taskModal");
    const list = $("#taskModalList");
    if (list) list.innerHTML = `<div class="panehint">正在读取子系统任务状态…</div>`;
    try {
      const snap = await api("/api/tasks");
      if (requestSeq !== taskRequestSeq) return;
      S.tasks.last = snap;
      renderTaskModal(snap);
    } catch (e) {
      if (requestSeq !== taskRequestSeq) return;
      if (list) list.innerHTML = `<div class="panehint">${esc(e.message)}</div>`;
    }
  }

  /* -------------------- 3. Pipeline Report Diff (/api/pipeline/diff) -------------------- */
  const DIFF_UI = { snapshots: [], result: null, seq: 0 };

  function pushPipeSnapshot(label, report) {
    if (!report || typeof report !== "object") return null;
    DIFF_UI.seq += 1;
    const id = `snap_${DIFF_UI.seq}`;
    const ps = report.summary || {};
    const timeStr = new Date().toLocaleTimeString("zh-CN", { hour12: false });
    DIFF_UI.snapshots.unshift({
      id,
      label: `${label} [${timeStr}]（${ps.stages_active || 0}/4 层 · ${ps.findings_total || 0} 发现）`,
      report,
    });
    if (DIFF_UI.snapshots.length > 12) DIFF_UI.snapshots.length = 12;
    return id;
  }

  async function currentPipeReport() {
    if (S.hw && S.hw.pipeline) return S.hw.pipeline;
    try {
      const st = await api("/api/pipeline/state");
      if (st && st.available) return st;
    } catch (_) {}
    return null;
  }

  let pipeOptionsSeq = 0;
  let pipeRunSeq = 0;
  async function loadPipeDiffOptions() {
    const requestSeq = ++pipeOptionsSeq;
    const selL = $("#pipeDiffLeft");
    const selR = $("#pipeDiffRight");
    if (!selL || !selR) return;
    const prevL = selL.value;
    const prevR = selR.value;
    const cur = await currentPipeReport();
    if (requestSeq !== pipeOptionsSeq) return;
    const opts = [];
    if (cur) {
      const ps = cur.summary || {};
      opts.push({
        value: "__current__",
        label: `当前全链路结果（${ps.stages_active || 0}/4 层 · ${ps.findings_total || 0} 发现）`,
      });
    }
    for (const s of DIFF_UI.snapshots) {
      opts.push({ value: s.id, label: s.label });
    }
    const html = opts.length
      ? opts.map((o) => `<option value="${esc(o.value)}">${esc(o.label)}</option>`).join("")
      : `<option value="">暂无可对比报告（请先运行全链路分析或导入 JSON）</option>`;
    selL.innerHTML = html;
    selR.innerHTML = html;
    if (opts.some((o) => o.value === prevL)) selL.value = prevL;
    else if (opts.length >= 2) selL.selectedIndex = 1;
    if (opts.some((o) => o.value === prevR)) selR.value = prevR;
    else if (opts.length >= 1) selR.selectedIndex = 0;
    const sum = $("#pipeDiffSummary");
    if (sum) {
      sum.textContent = opts.length >= 2
        ? "已就绪：点“开始对比”只读计算各层实体与证据图变更，不重新读取源文件。"
        : "先运行一次全链路分析并点“记录当前快照”（或通过“导入 JSON”载入两份离线报告）即可做版本对比。";
    }
  }

  async function resolvePipeReport(key) {
    if (key === "__current__") {
      const cur = await currentPipeReport();
      if (!cur) throw new Error("当前没有可用的全链路结果");
      return cur;
    }
    const found = DIFF_UI.snapshots.find((s) => s.id === key);
    if (!found) throw new Error("未找到选中的报告快照");
    return found.report;
  }

  function renderPipeDiff(diff) {
    const box = $("#pipeDiffBody");
    const chip = $("#pipeDiffChip");
    if (!box) return;
    if (!diff) {
      box.innerHTML = `<div class="panehint">尚未执行对比。可点上方 <b>记录当前快照</b> 保存基线，改动固件/设备树重新运行全链路后再对比，或直接 <b>导入 JSON</b> 对比两份已导出报告。</div>`;
      return;
    }
    const sum = diff.summary || {};
    const eg = diff.evidence_graph || {};
    const egSum = eg.summary || {};
    const graphChanges = (egSum.nodes_added || 0) + (egSum.nodes_removed || 0) + (egSum.nodes_changed || 0)
      + (egSum.edges_added || 0) + (egSum.edges_removed || 0) + (egSum.edges_changed || 0);
    const total = Number(sum.total || 0) + graphChanges;
    if (chip) {
      chip.className = total ? "chip warn" : "chip ok";
      chip.textContent = total ? `发现 ${sum.total || 0} 项域变更 · ${graphChanges} 项图变更` : "无变更";
    }
    const domainLabels = {
      hardware: "物理硬件引脚",
      hwmap: "设备树 / SVD 外设",
      partitions: "固件分区",
      mmio: "MMIO 寄存器引用",
      cfg: "CFG 锚点函数",
      models: "端侧 AI 模型",
      binaries: "根文件系统二进制",
    };
    const sections = [];
    for (const [domain, sec] of Object.entries(diff.domains || {})) {
      const add = sec.added || [];
      const rem = sec.removed || [];
      const chg = sec.changed || [];
      if (!add.length && !rem.length && !chg.length) continue;
      const rows = [
        ...add.map((x) => `<div class="diff-item"><span class="chip diff-badge-add">新增</span> <code>${esc(x.key || "")}</code></div>`),
        ...rem.map((x) => `<div class="diff-item"><span class="chip diff-badge-del">移除</span> <code>${esc(x.key || "")}</code></div>`),
        ...chg.map((x) => `<div class="diff-item"><span class="chip diff-badge-chg">变更</span> <code>${esc(x.key || "")}</code> <span class="dim">字段：${esc((x.fields || []).join(", "))}</span></div>`),
      ];
      sections.push(`<div class="wb-section">
        <div class="wb-section-head">${esc(domainLabels[domain] || domain)}
          <span class="chip diff-badge-add">+${add.length}</span>
          <span class="chip diff-badge-del">-${rem.length}</span>
          <span class="chip diff-badge-chg">~${chg.length}</span>
        </div>
        <div class="wb-section-body">${rows.join("")}</div>
      </div>`);
    }
    const egNodesAdd = (eg.nodes && eg.nodes.added) || [];
    const egNodesRem = (eg.nodes && eg.nodes.removed) || [];
    const egNodesChg = (eg.nodes && eg.nodes.changed) || [];
    const egEdgesAdd = (eg.edges && eg.edges.added) || [];
    const egEdgesRem = (eg.edges && eg.edges.removed) || [];
    const egEdgesChg = (eg.edges && eg.edges.changed) || [];
    if (graphChanges) {
      sections.push(`<div class="wb-section">
        <div class="wb-section-head">证据图差异（节点 +${egNodesAdd.length}/-${egNodesRem.length}/~${egNodesChg.length} · 边 +${egEdgesAdd.length}/-${egEdgesRem.length}/~${egEdgesChg.length}）</div>
        <div class="wb-section-body">
          ${egNodesAdd.slice(0, 30).map((n) => `<div class="diff-item"><span class="chip diff-badge-add">+节点</span> <code>${esc(n.evidence_id || "")}</code> ${esc(n.label || "")}</div>`).join("")}
          ${egNodesRem.slice(0, 30).map((n) => `<div class="diff-item"><span class="chip diff-badge-del">-节点</span> <code>${esc(n.evidence_id || "")}</code> ${esc(n.label || "")}</div>`).join("")}
          ${egNodesChg.slice(0, 30).map((n) => `<div class="diff-item"><span class="chip diff-badge-chg">~节点</span> <code>${esc(n.evidence_id || "")}</code> <span class="dim">${esc((n.fields || []).join(", "))}</span></div>`).join("")}
          ${egEdgesAdd.slice(0, 30).map((e) => `<div class="diff-item"><span class="chip diff-badge-add">+边</span> <code>${esc(e.source || "")} → ${esc(e.target || "")}</code> <span class="dim">${esc(e.relation || "")}</span></div>`).join("")}
          ${egEdgesRem.slice(0, 30).map((e) => `<div class="diff-item"><span class="chip diff-badge-del">-边</span> <code>${esc(e.source || "")} → ${esc(e.target || "")}</code> <span class="dim">${esc(e.relation || "")}</span></div>`).join("")}
          ${egEdgesChg.slice(0, 30).map((e) => `<div class="diff-item"><span class="chip diff-badge-chg">~边</span> <code>${esc(e.source || "")} → ${esc(e.target || "")}</code></div>`).join("")}
        </div>
      </div>`);
    }
    box.innerHTML = sections.join("") || `<div class="panehint">两份报告在所有已对比域与证据图上完全一致（变更数为 0）。</div>`;
  }

  async function runPipeDiff() {
    const leftKey = ($("#pipeDiffLeft") && $("#pipeDiffLeft").value) || "";
    const rightKey = ($("#pipeDiffRight") && $("#pipeDiffRight").value) || "";
    if (!leftKey || !rightKey) {
      toast("请先选择两份全链路报告", "error");
      return;
    }
    const btn = $("#btnPipeDiffRun");
    if (btn) btn.disabled = true;
    const requestSeq = ++pipeRunSeq;
    try {
      const [left, right] = await Promise.all([resolvePipeReport(leftKey), resolvePipeReport(rightKey)]);
      const diff = await api("/api/pipeline/diff", { method: "POST", body: { left, right, max_items: 256 } });
      if (requestSeq !== pipeRunSeq) return;
      DIFF_UI.result = diff;
      renderPipeDiff(diff);
    } catch (e) {
      if (requestSeq !== pipeRunSeq) return;
      toast(e.message, "error", 6000);
    } finally {
      if (requestSeq === pipeRunSeq && btn) btn.disabled = false;
    }
  }

  async function openPipeDiffModal() {
    openModal("pipeDiffModal");
    await loadPipeDiffOptions();
    // The modal may have been closed or reopened while the current-report
    // request was in flight.  Do not render an old result into a hidden/new
    // dialog after the request sequence has been invalidated.
    if (document.querySelector("#pipeDiffModal")?.classList.contains("hidden")) return;
    renderPipeDiff(DIFF_UI.result);
  }

  /* -------------------- 4. Offline Reverse Skill Planner (/api/agent/skills) -------------------- */
  function renderSkills(data, isPlan) {
    const list = $("#skillsList");
    const hint = $("#skillsHint");
    if (!list) return;
    const rows = isPlan ? (data.matches || []) : (data.skills || []);
    if (hint) {
      if (isPlan) {
        const ctx = data.context || {};
        hint.textContent = `离线规划完成（不自动执行工具）· 当前上下文：静态=${ctx.has_static ? "已开" : "无"} / 硬件=${ctx.has_hardware ? "已开" : "无"} / 固件=${ctx.has_firmware ? "已开" : "无"}`;
      } else {
        hint.textContent = `共 ${rows.length} 套内置离线逆向工作流；点击“填入助手”可将标准步骤带入分析助手输入框。`;
      }
    }
    if (!rows.length) {
      list.innerHTML = `<div class="panehint">没有匹配的离线工作流。</div>`;
      return;
    }
    list.innerHTML = rows.map((sk) => {
      const kws = (sk.matched_keywords || []).length
        ? `<span class="chip ok">命中：${esc(sk.matched_keywords.join(", "))}</span>` : "";
      const tools = (sk.tools || []).map((t) => `<span class="chip gray mono">${esc(t)}</span>`).join(" ");
      const steps = (sk.steps || []).map((s) => `<li>${esc(s)}</li>`).join("");
      const promptText = `请按「${sk.title}」离线工作流分析当前目标：\n${(sk.steps || []).map((s, i) => `${i + 1}. ${s}`).join("\n")}\n优先使用工具：${(sk.tools || []).join(", ")}。每条结论请附 evidence_id 或地址。`;
      return `<div class="skill-card${isPlan && sk.score > 0 ? " matched" : ""}">
        <div class="skill-head">
          <b>${esc(sk.title || sk.id || "")}</b>
          <code class="dim small">${esc(sk.id || "")}</code>
          ${kws}
          <span class="grow"></span>
          <button class="ghost small" type="button" data-skill-fill="${esc(promptText)}">填入助手</button>
        </div>
        <ol class="skill-steps">${steps}</ol>
        <div class="wb-chiplist">${tools}</div>
      </div>`;
    }).join("");
  }

  let skillsRequestSeq = 0;
  async function loadSkills(query) {
    const requestSeq = ++skillsRequestSeq;
    const list = $("#skillsList");
    if (list) list.innerHTML = `<div class="panehint">正在读取离线工作流…</div>`;
    try {
      const q = String(query || "").trim();
      const url = q ? `/api/agent/skills?query=${encodeURIComponent(q)}` : "/api/agent/skills";
      const data = await api(url);
      if (requestSeq !== skillsRequestSeq) return;
      renderSkills(data, !!q);
    } catch (e) {
      if (requestSeq !== skillsRequestSeq) return;
      if (list) list.innerHTML = `<div class="panehint">${esc(e.message)}</div>`;
    }
  }

  function openSkillsModal() {
    openModal("skillsModal");
    loadSkills(($("#skillsQuery") && $("#skillsQuery").value) || "");
  }

  /* -------------------- Wiring -------------------- */
  document.addEventListener("DOMContentLoaded", () => {
    // 1. Native Static Triage
    const btnNativeTriage = $("#btnNativeTriage");
    if (btnNativeTriage) btnNativeTriage.addEventListener("click", openNativeModal);
    const btnNativeBrowse = $("#btnNativeBrowse");
    if (btnNativeBrowse) btnNativeBrowse.addEventListener("click", () => openBrowse("input", "#nativePath"));
    const btnNativeHeader = $("#btnNativeHeader");
    if (btnNativeHeader) btnNativeHeader.addEventListener("click", () => runNativeAction("header"));
    const btnNativeAnalyze = $("#btnNativeAnalyze");
    if (btnNativeAnalyze) btnNativeAnalyze.addEventListener("click", () => runNativeAction("analyze"));
    const btnNativeCompare = $("#btnNativeCompare");
    if (btnNativeCompare) btnNativeCompare.addEventListener("click", () => runNativeAction("compare"));
    const nativeTabs = $("#nativeTabs");
    if (nativeTabs) {
      nativeTabs.addEventListener("click", (e) => {
        const b = e.target.closest("[data-ntab]");
        if (!b) return;
        NATIVE_UI.tab = b.dataset.ntab;
        renderNativeTab();
      });
    }
    const nativeFilter = $("#nativeFilter");
    if (nativeFilter) {
      nativeFilter.addEventListener("input", (e) => {
        NATIVE_UI.filter = e.target.value || "";
        renderNativeTab();
      });
    }
    const nativePath = $("#nativePath");
    if (nativePath) {
      nativePath.addEventListener("input", () => {
        // Editing the target invalidates visible results immediately. A slow
        // response from the previous path is ignored by requestSeq below.
        NATIVE_UI.requestSeq += 1;
        NATIVE_UI.header = null;
        NATIVE_UI.analysis = null;
        NATIVE_UI.comparison = null;
        setNativeBusy(false);
        renderNativeTab();
      });
    }
    const nativeModal = $("#nativeModal");
    if (nativeModal) {
      nativeModal.addEventListener("click", async (e) => {
        if (e.target.id === "nativeModal" || e.target.dataset.close) {
          NATIVE_UI.requestSeq += 1;
          setNativeBusy(false);
          closeModal("nativeModal");
          return;
        }
        const eaBtn = e.target.closest("[data-native-ea]");
        if (eaBtn) {
          const ea = eaBtn.dataset.nativeEa;
          if (!S.meta) {
            toast("尚未在静态分析页加载 Ghidra 目标；请先打开该文件后再跳转", "error");
            return;
          }
          closeModal("nativeModal");
          setWorkspace("static");
          await gotoAddress(ea);
        }
      });
    }

    // 2. Task Center Modal
    const taskChip = $("#taskChip");
    if (taskChip) taskChip.addEventListener("click", openTaskModal);
    const btnTaskRefresh = $("#btnTaskRefresh");
    if (btnTaskRefresh) btnTaskRefresh.addEventListener("click", openTaskModal);
    const taskModal = $("#taskModal");
    if (taskModal) {
      taskModal.addEventListener("click", (e) => {
        if (e.target.id === "taskModal" || e.target.dataset.close) {
          taskRequestSeq += 1;
          closeModal("taskModal");
        }
      });
    }

    // 3. Pipeline Report Diff Modal
    const btnHwPipeDiff = $("#btnHwPipeDiff");
    if (btnHwPipeDiff) btnHwPipeDiff.addEventListener("click", openPipeDiffModal);
    const btnPipeDiffSnap = $("#btnPipeDiffSnap");
    if (btnPipeDiffSnap) {
      btnPipeDiffSnap.addEventListener("click", async () => {
        const cur = await currentPipeReport();
        if (!cur) { toast("请先运行一次全链路分析再记录快照", "error"); return; }
        pushPipeSnapshot("快照", cur);
        await loadPipeDiffOptions();
        toast("已记录当前全链路报告快照", "ok", 2200);
      });
    }
    const btnPipeDiffExportJson = $("#btnPipeDiffExportJson");
    if (btnPipeDiffExportJson) {
      btnPipeDiffExportJson.addEventListener("click", async () => {
        const cur = await currentPipeReport();
        if (!cur) { toast("当前没有可导出的全链路报告", "error"); return; }
        const blob = new Blob([JSON.stringify(cur, null, 2)], { type: "application/json" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = "takeapart_pipeline_report.json";
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1500);
        toast("已导出全链路 JSON 报告", "ok", 2200);
      });
    }
    const btnPipeDiffImportJson = $("#btnPipeDiffImportJson");
    const pipeDiffFileInput = $("#pipeDiffFileInput");
    if (btnPipeDiffImportJson && pipeDiffFileInput) {
      btnPipeDiffImportJson.addEventListener("click", () => {
        pipeDiffFileInput.value = "";
        pipeDiffFileInput.click();
      });
      pipeDiffFileInput.addEventListener("change", async () => {
        const file = pipeDiffFileInput.files && pipeDiffFileInput.files[0];
        if (!file) return;
        if (file.size > 8 * 1024 * 1024) {
          toast("报告 JSON 超过 8 MB 限制", "error");
          return;
        }
        try {
          const parsed = JSON.parse(await file.text());
          if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
            throw new Error("JSON 根节点必须是报告对象");
          }
          pushPipeSnapshot(file.name, parsed);
          await loadPipeDiffOptions();
          toast(`已导入 ${file.name}`, "ok", 2200);
        } catch (e) {
          toast("解析报告 JSON 失败：" + e.message, "error", 5000);
        }
      });
    }
    const btnPipeDiffRun = $("#btnPipeDiffRun");
    if (btnPipeDiffRun) btnPipeDiffRun.addEventListener("click", runPipeDiff);
    const pipeDiffModal = $("#pipeDiffModal");
    if (pipeDiffModal) {
      pipeDiffModal.addEventListener("click", (e) => {
        if (e.target.id === "pipeDiffModal" || e.target.dataset.close) {
          pipeOptionsSeq += 1;
          pipeRunSeq += 1;
          closeModal("pipeDiffModal");
        }
      });
    }

    // 4. Offline Reverse Skills Modal
    const btnAgSkills = $("#btnAgSkills");
    if (btnAgSkills) btnAgSkills.addEventListener("click", openSkillsModal);
    const btnSkillsPlan = $("#btnSkillsPlan");
    if (btnSkillsPlan) btnSkillsPlan.addEventListener("click", () => loadSkills($("#skillsQuery").value));
    const btnSkillsAll = $("#btnSkillsAll");
    if (btnSkillsAll) {
      btnSkillsAll.addEventListener("click", () => {
        if ($("#skillsQuery")) $("#skillsQuery").value = "";
        loadSkills("");
      });
    }
    const skillsQuery = $("#skillsQuery");
    if (skillsQuery) {
      skillsQuery.addEventListener("keydown", (e) => {
        if (e.key === "Enter") loadSkills(skillsQuery.value);
      });
    }
    const skillsModal = $("#skillsModal");
    if (skillsModal) {
      skillsModal.addEventListener("click", (e) => {
        if (e.target.id === "skillsModal" || e.target.dataset.close) {
          skillsRequestSeq += 1;
          closeModal("skillsModal");
          return;
        }
        const fillBtn = e.target.closest("[data-skill-fill]");
        if (fillBtn) {
          skillsRequestSeq += 1;
          closeModal("skillsModal");
          setWorkspace("agent");
          const inp = $("#agInput");
          if (inp) {
            inp.value = fillBtn.dataset.skillFill;
            inp.focus();
          }
          toast("已将离线逆向工作流填入助手输入框", "ok", 2200);
        }
      });
    }

    // 5. Controlled Read-Only MCP Tool Caller Modal (/api/mcp/call)
    let mcpCallSeq = 0;
    let mcpServersCache = [];

    function renderMcpCallTools() {
      const srvSel = $("#mcpCallServer");
      const toolSel = $("#mcpCallTool");
      const desc = $("#mcpCallDesc");
      const runBtn = $("#btnMcpCallRun");
      const chip = $("#mcpCallChip");
      if (!srvSel || !toolSel) return;
      const srv = mcpServersCache.find((s) => s.name === srvSel.value);
      const tools = (srv && Array.isArray(srv.tools)) ? srv.tools : [];
      toolSel.innerHTML = tools.length
        ? tools.map((t) => {
            const tag = t.trusted_read_only ? "[只读]" : "[需审批]";
            return `<option value="${esc(t.name)}">${esc(tag + " " + t.name)}</option>`;
          }).join("")
        : `<option value="">（无可用工具）</option>`;
      updateMcpCallToolInfo();
      if (chip) {
        if (!srv) { chip.className = "chip gray"; chip.textContent = "未就绪"; }
        else { chip.className = "chip ok"; chip.textContent = `${srv.name} · ${tools.length} 工具`; }
      }
      if (!tools.length && desc) desc.textContent = "请先在 MCP / REA 卡片中启动服务，再刷新列表。";
      if (!tools.length && runBtn) runBtn.disabled = true;
    }

    function updateMcpCallToolInfo() {
      const srvSel = $("#mcpCallServer");
      const toolSel = $("#mcpCallTool");
      const desc = $("#mcpCallDesc");
      const runBtn = $("#btnMcpCallRun");
      if (!srvSel || !toolSel) return;
      const srv = mcpServersCache.find((s) => s.name === srvSel.value);
      const tool = ((srv && srv.tools) || []).find((t) => t.name === toolSel.value);
      if (!tool) {
        if (desc) desc.textContent = "请选择已启动的 MCP 服务与工具。";
        if (runBtn) runBtn.disabled = true;
        return;
      }
      const ro = !!tool.trusted_read_only;
      if (runBtn) runBtn.disabled = !ro;
      if (desc) {
        const schema = tool.input_schema && tool.input_schema.properties
          ? " · 参数: " + Object.keys(tool.input_schema.properties).join(", ")
          : "";
        desc.textContent = (ro ? "受信任只读工具：" : "非只读白名单工具（需经分析助手审批，禁止直调）：")
          + (tool.description || tool.name) + schema;
      }
    }

    async function refreshMcpCallModal() {
      const reqSeq = ++mcpCallSeq;
      const srvSel = $("#mcpCallServer");
      const statusEl = $("#mcpCallStatus");
      if (statusEl) statusEl.textContent = "读取 MCP 服务与工具列表…";
      try {
        const st = await api("/api/mcp/status");
        if (reqSeq !== mcpCallSeq || ($("#mcpCallModal") && $("#mcpCallModal").classList.contains("hidden"))) return;
        mcpServersCache = (st.servers || []).filter((s) => s.status === "ready");
        if (srvSel) {
          srvSel.innerHTML = mcpServersCache.length
            ? mcpServersCache.map((s) => `<option value="${esc(s.name)}">${esc(s.name)}（${(s.tools || []).length} 工具）</option>`).join("")
            : `<option value="">（当前没有已启动的 MCP 服务）</option>`;
        }
        renderMcpCallTools();
        if (statusEl) {
          statusEl.textContent = mcpServersCache.length
            ? `已就绪 ${mcpServersCache.length} 个服务`
            : "暂无已启动的 MCP 服务，请先在右侧启动服务";
        }
      } catch (e) {
        if (reqSeq !== mcpCallSeq) return;
        if (statusEl) statusEl.textContent = "读取失败：" + e.message;
      }
    }

    async function runMcpCall() {
      const srvSel = $("#mcpCallServer");
      const toolSel = $("#mcpCallTool");
      const argsEl = $("#mcpCallArgs");
      const outEl = $("#mcpCallOut");
      const statusEl = $("#mcpCallStatus");
      const runBtn = $("#btnMcpCallRun");
      const server = srvSel ? srvSel.value : "";
      const tool = toolSel ? toolSel.value : "";
      if (!server || !tool) { toast("请先选择已就绪的 MCP 服务和工具", "error"); return; }
      let parsedArgs = {};
      const rawArgs = (argsEl ? argsEl.value : "").trim();
      if (rawArgs) {
        try {
          parsedArgs = JSON.parse(rawArgs);
          if (!parsedArgs || typeof parsedArgs !== "object" || Array.isArray(parsedArgs)) {
            throw new Error("参数必须是 JSON 对象，例如 {}");
          }
        } catch (e) {
          toast("JSON 参数格式错误：" + e.message, "error", 4500);
          return;
        }
      }
      const reqSeq = ++mcpCallSeq;
      if (runBtn) runBtn.disabled = true;
      if (statusEl) statusEl.textContent = `正在调用 ${server}.${tool}…`;
      if (outEl) outEl.textContent = "";
      try {
        const res = await api("/api/mcp/call", {
          method: "POST",
          body: { server, tool, arguments: parsedArgs },
        });
        if (reqSeq !== mcpCallSeq || ($("#mcpCallModal") && $("#mcpCallModal").classList.contains("hidden"))) return;
        if (outEl) outEl.textContent = typeof res === "string" ? res : JSON.stringify(res, null, 2);
        if (statusEl) statusEl.textContent = `调用成功：${server}.${tool}`;
      } catch (e) {
        if (reqSeq !== mcpCallSeq) return;
        if (outEl) outEl.textContent = e.message;
        if (statusEl) statusEl.textContent = "调用失败";
        toast(e.message, "error", 5000);
      } finally {
        if (reqSeq === mcpCallSeq) updateMcpCallToolInfo();
      }
    }

    const btnMcpCallOpen = $("#btnMcpCallOpen");
    if (btnMcpCallOpen) {
      btnMcpCallOpen.addEventListener("click", () => {
        if ($("#mcpCallOut")) $("#mcpCallOut").textContent = "";
        openModal("mcpCallModal");
        refreshMcpCallModal();
      });
    }
    const btnMcpCallRefresh = $("#btnMcpCallRefresh");
    if (btnMcpCallRefresh) btnMcpCallRefresh.addEventListener("click", refreshMcpCallModal);
    const mcpCallServer = $("#mcpCallServer");
    if (mcpCallServer) mcpCallServer.addEventListener("change", renderMcpCallTools);
    const mcpCallTool = $("#mcpCallTool");
    if (mcpCallTool) mcpCallTool.addEventListener("change", updateMcpCallToolInfo);
    const btnMcpCallRun = $("#btnMcpCallRun");
    if (btnMcpCallRun) btnMcpCallRun.addEventListener("click", runMcpCall);
    const mcpCallModal = $("#mcpCallModal");
    if (mcpCallModal) {
      mcpCallModal.addEventListener("click", (e) => {
        if (e.target.id === "mcpCallModal" || e.target.dataset.close) {
          mcpCallSeq += 1;
          closeModal("mcpCallModal");
        }
      });
    }

    // Close any newly added modal cleanly with Escape.
    document.addEventListener("keydown", (e) => {
      // app.js closes the topmost modal first. Do not let this secondary
      // listener close a second stacked dialog from the same key event.
      if (e.key !== "Escape" || e.defaultPrevented) return;
      for (const id of ["nativeModal", "taskModal", "pipeDiffModal", "skillsModal", "mcpCallModal"]) {
        const m = $("#" + id);
        if (m && !m.classList.contains("hidden")) {
          e.preventDefault();
          if (id === "taskModal") taskRequestSeq += 1;
          if (id === "skillsModal") skillsRequestSeq += 1;
          if (id === "pipeDiffModal") { pipeOptionsSeq += 1; pipeRunSeq += 1; }
          if (id === "mcpCallModal") mcpCallSeq += 1;
          closeModal(id);
          return;
        }
      }
    });
  });
})();
