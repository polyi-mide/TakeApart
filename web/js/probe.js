"use strict";
(() => {
  const el = name => document.getElementById("probe" + name);
  const button = $("#btnProbe"), panel = el("Panel");
  const labels = {openocd: "OpenOCD", pyocd: "pyOCD", jlink: "J-Link"};
  let info, busy = false, connected = false, watch = null, reading = false;
  let previous = "", lastTarget = "", lastBoard = "";
  const show = (id, visible) => el(id).classList.toggle("hidden", !visible);
  function message(text, error = false) {
    el("Message").textContent = text;
    el("Message").classList.toggle("error", error);
  }
  function configure(force) {
    const kind = el("Kind").value;
    const open = kind === "openocd";
    show("AdapterRow", open);
    el("TargetLabel").textContent = open ? "target/… .cfg" : kind === "pyocd" ? "目标 ID" : "设备名";
    el("Target").placeholder = open ? "stm32f4x" : kind === "pyocd" ? "stm32f407vg" : "STM32F407VG";
    if (force || el("Target").value === lastTarget) {
      lastTarget = info.targets[el("Chip").value]?.[kind] || "";
      el("Target").value = lastTarget;
    }
    const tool = info.tools[kind];
    el("Kind").title = tool || "";
    el("Connect").disabled = busy || !tool || !info.gdb;
    const hint = !info.gdb ? "请在左下方模拟器面板安装 gdb-multiarch，再重新检测。" :
      !tool ? "未找到 " + labels[kind] + "。请安装 " +
        ({openocd:"OpenOCD", pyocd:"pyOCD（pip install pyocd）", jlink:"SEGGER J-Link 软件包"})[kind] +
        "，加入 PATH 后重启 TakeApart。" :
      "连接 SWDIO、SWCLK、GND 和目标电压参考，确认板卡供电。复位会中断运行，不写入固件。" +
        (open ? " 目标只填配置文件名，不含 target/ 和 .cfg。" :
         kind === "pyocd" ? " 请用 pyocd list --targets 核对目标 ID，部分芯片需安装器件包。" : " 请核对 SEGGER 设备名。");
    el("Hint").textContent = hint;
  }
  async function detect() {
    el("Refresh").disabled = el("Connect").disabled = true;
    message("正在检测本机服务和板上芯片…");
    try {
      info = await api("/api/debug/probe");
      const old = el("Kind").value;
      el("Kind").replaceChildren(...Object.keys(labels).map(k =>
        new Option(labels[k] + (info.tools[k] ? " · 已检测" : " · 未找到"), k)));
      el("Kind").value = info.tools[old] ? old : Object.keys(info.tools)[0] || old || "openocd";
      const board = JSON.stringify(info.targets);
      const chip = el("Chip").value;
      el("Chip").replaceChildren(...info.targets.map((t,i) => new Option(t.label, i)));
      if (board === lastBoard && chip) el("Chip").value = chip;
      show("ChipRow", !!info.targets.length);
      configure(board !== lastBoard || old !== el("Kind").value);
      lastBoard = board;
      message("");
    } catch (e) { message(e.message, true); }
    finally { el("Refresh").disabled = false; }
  }
  let confirmedSideEffectAddr = "";
  function stopWatch() {
    clearInterval(watch);
    watch = null;
    previous = "";
    confirmedSideEffectAddr = "";
    el("Read").textContent = "开始观察";
    el("Addr").disabled = false;
    el("Value").textContent = "";
  }
  async function sample() {
    if (reading || !watch || document.hidden || !$("#wsDebug").classList.contains("active")) return;
    const id = watch;
    reading = true;
    try {
      const addrStr = el("Addr").value.trim();
      const addrNum = Number(addrStr);
      const qs = confirmedSideEffectAddr === addrStr ? "&confirm_side_effect=true" : "";
      let res;
      try {
        res = await api("/api/debug/probe/register?addr=" + addrNum + qs);
      } catch (e) {
        if (watch === id && e && e.status === 409 && e.payload && e.payload.requires_confirmation) {
          const regs = (e.payload.read_sensitive_registers || [])
            .map((x) => `${x.name} (${x.addr_hex}, ${x.read_action || "副作用"})`)
            .join(", ");
          if (confirm(`⚠️ 周期轮询读敏感硬件寄存器（${regs}）会持续触发副作用（如清空 RX FIFO / 标志位）。确定继续观察？`)) {
            confirmedSideEffectAddr = addrStr;
            res = await api("/api/debug/probe/register?addr=" + addrNum + "&confirm_side_effect=true");
          } else {
            stopWatch();
            el("Value").textContent = "已取消观察读敏感寄存器";
            return;
          }
        } else {
          throw e;
        }
      }
      const { value } = res || {};
      if (watch !== id) return;
      el("Value").classList.toggle("changed", !!previous && !!value && previous !== value);
      el("Value").textContent = value || "运行中，等待暂停";
      if (value) previous = value;
    } catch (e) {
      if (watch === id) { stopWatch(); el("Value").textContent = e.message; }
    } finally { reading = false; }
  }
  el("Read").onclick = () => {
    if (watch) return stopWatch();
    const addr = el("Addr").value.trim();
    if (!/^0x[0-9a-f]{1,8}$/i.test(addr) || Number(addr) % 4) {
      el("Value").textContent = "请填 4 字节对齐的十六进制地址，如 0x40020010";
      return;
    }
    el("Read").textContent = "停止观察";
    el("Addr").disabled = true;
    watch = setInterval(sample, 1000);
    sample();
  };
  window.renderProbe = st => {
    const active = !!(st.active && st.probe_entry);
    if (active === connected && !st.probe_error) return;
    connected = active;
    show("Setup", !active);
    show("Symbols", !active);
    show("Hint", !active);
    show("Watch", active);
    button.textContent = active ? "硬件探针 · 已连接" : "硬件探针 · SWD";
    if (active) {
      message(st.probe_error || (st.remote + " · " + st.probe_entry), !!st.probe_error);
      if (st.probe_error) { stopWatch(); button.textContent = "硬件探针 · 已掉线"; }
    } else {
      stopWatch();
      if (st.probe_fault) {
        message(st.probe_fault + "，会话已清理，可重新连接", true);
      } else {
        message("已断开探针");
        if (!panel.classList.contains("hidden")) detect();
      }
    }
  };
  $("#btnHwProbe").onclick = () => {
    setWorkspace("debug");
    if (panel.classList.contains("hidden")) button.click();
    else if (!connected && !busy) detect();
  };
  button.onclick = () => {
    const visible = !panel.classList.toggle("hidden");
    button.setAttribute("aria-expanded", String(visible));
    if (!visible) stopWatch();
    else if (!connected && !busy) detect();
  };
  el("Kind").onchange = el("Chip").onchange = () => { configure(true); message(""); };
  el("Refresh").onclick = detect;
  el("Current").onclick = () => { el("Elf").value = S.meta?.path || $("#filePath").value.trim(); };
  el("Disconnect").onclick = () => dbgAction(() => api("/api/debug/stop", {method:"POST"}), "探针已断开");
  el("Cancel").onclick = async () => {
    try {
      const result = await api("/api/debug/probe/cancel", {method:"POST"});
      if (busy) message(result.cancelled ? "正在取消连接…" : "连接状态已变化，请稍候");
    } catch (e) { message(e.message, true); }
  };
  el("Connect").onclick = async () => {
    if (busy) return;
    if (S.debug?.active) { message("请先结束当前调试会话", true); return; }
    const body = {kind:el("Kind").value, adapter:el("Adapter").value, target:el("Target").value.trim(),
      port:Number(el("Port").value), speed:Number(el("Speed").value), path:el("Elf").value.trim()};
    if (body.kind === "openocd") body.target = body.target.replace(/^target\//i, "").replace(/\.cfg$/i, "");
    if (!body.target) { message("请填写目标，例如 " + el("Target").placeholder, true); el("Target").focus(); return; }
    if (!el("Port").value || !el("Speed").value) { message("请填写端口和 SWD 速度", true); return; }
    if (!el("Port").reportValidity() || !el("Speed").reportValidity()) return;
    busy = true;
    show("Cancel", true);
    const fields = panel.querySelectorAll("#probeSetup input, #probeSetup select, #probeSymbols input, #probeSymbols button, #probeRefresh");
    fields.forEach(field => field.disabled = true);
    message("正在启动探针服务、连接 GDB 并复位…");
    try {
      const snap = await api("/api/debug/probe", {method:"POST", body});
      S.dbgCur = 0;
      S.dbgPseudoSig = S.dbgDisasmSig = "";
      renderDebug(snap, true);
    } catch (e) { message(e.message, true); }
    finally {
      busy = false;
      show("Cancel", false);
      fields.forEach(field => field.disabled = false);
      configure(false);
    }
  };
})();
