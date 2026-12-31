/* TakeApart Theme Engine (Light / Dark neutral studio themes, CSP-safe, zero-flash). */
(function () {
  const KEY = "ta_theme";

  function normalize(value) {
    return value === "dark" ? "dark" : "light";
  }

  function loadTheme() {
    try {
      const saved = localStorage.getItem(KEY);
      if (saved === "light" || saved === "dark") return saved;
    } catch (_) {}
    return "light";
  }

  function syncDesktopTheme(theme) {
    // Browser mode has no pywebview bridge. In native mode this keeps the
    // persisted WebView theme and native window background in lockstep.
    try {
      const bridge = window.pywebview && window.pywebview.api;
      if (bridge && typeof bridge.set_theme === "function") {
        Promise.resolve(bridge.set_theme(theme)).catch(() => {});
      }
    } catch (_) {}
  }

  function applyTheme(theme, persist) {
    const next = normalize(theme);
    document.documentElement.dataset.theme = next;
    document.documentElement.style.colorScheme = next;
    if (persist) {
      try { localStorage.setItem(KEY, next); } catch (_) {}
      syncDesktopTheme(next);
    }
    syncControls(next);
    return next;
  }

  function syncControls(theme) {
    const btn = document.getElementById("btnTheme");
    if (btn) {
      btn.dataset.themeCurrent = theme;
      btn.setAttribute("aria-pressed", theme === "dark" ? "true" : "false");
      btn.title = theme === "dark" ? "当前：深色主题（点击切换到浅色）" : "当前：浅色主题（点击切换到深色）";
      btn.querySelectorAll("[data-theme-opt]").forEach((el) => {
        el.classList.toggle("active", el.dataset.themeOpt === theme);
      });
    }
    const sel = document.getElementById("setTheme");
    if (sel && sel.value !== theme) sel.value = theme;
  }

  // Apply immediately in <head> before first paint to prevent theme flash.
  applyTheme(loadTheme(), false);

  window.taSetTheme = (t) => applyTheme(t, true);
  window.taToggleTheme = () => applyTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark", true);

  document.addEventListener("DOMContentLoaded", () => {
    const current = document.documentElement.dataset.theme || "light";
    syncControls(current);
    syncDesktopTheme(current);

    const btn = document.getElementById("btnTheme");
    if (btn) {
      btn.addEventListener("click", (ev) => {
        const opt = ev.target.closest("[data-theme-opt]");
        if (opt && opt.dataset.themeOpt) {
          applyTheme(opt.dataset.themeOpt, true);
        } else {
          window.taToggleTheme();
        }
      });
    }

    const sel = document.getElementById("setTheme");
    if (sel) {
      sel.addEventListener("change", () => applyTheme(sel.value, true));
    }

    // Welcome quick-launch cards route cleanly into the existing workspace buttons.
    document.querySelectorAll("[data-launch-ws]").forEach((card) => {
      card.addEventListener("click", () => {
        const ws = card.dataset.launchWs;
        const target = document.querySelector(`#wsbar button[data-ws="${ws}"]`);
        if (target) target.click();
        if (ws === "static") {
          const inp = document.getElementById("filePath");
          if (inp) inp.focus();
        }
      });
    });

    // Keep hardware CAD stage backdrop dark only when an SVG viewport is visible.
    const stage = document.getElementById("hwStage");
    const viewport = document.getElementById("hwViewport");
    if (stage && viewport && typeof MutationObserver !== "undefined") {
      const syncStage = () => stage.classList.toggle("cad-active", !viewport.classList.contains("hidden"));
      syncStage();
      new MutationObserver(syncStage).observe(viewport, { attributes: true, attributeFilter: ["class"] });
    }
  });

  // pywebview injects its bridge after the document script in some runtimes.
  window.addEventListener("pywebviewready", () => {
    syncDesktopTheme(document.documentElement.dataset.theme || "light");
  });

  // Sync theme live across main window and popped-out Model / Agent child windows.
  window.addEventListener("storage", (ev) => {
    if (ev.key === KEY && ev.newValue) applyTheme(ev.newValue, false);
  });
})();
