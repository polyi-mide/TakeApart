// README 截图来自 tests/webui_*.mjs 的无头浏览器实测。截图里不该出现本机绝对路径
// （用户名、个人目录名），所以拍之前先把页面里的路径换成相对写法，拍完原样恢复。
// 用法：await maskPaths(evaluate, [[绝对目录, "TakeApart"], ...]) → 截图 → await restorePaths(evaluate)

function maskInPage(pairs) {
  if (window.__takeapartMaskRestore) window.__takeapartMaskRestore();
  const variants = pairs.flatMap(([from, to]) => [
    [from, to],
    [from.replace(/\\/g, "/"), to],
    [from.replace(/\\/g, "\\\\"), to],
  ]).filter(([from]) => from);
  const hit = (s) => variants.some(([a]) => s.includes(a));
  const apply = (s) => variants.reduce((acc, [a, b]) => acc.split(a).join(b), s);
  const saved = [];
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  for (let n = walker.nextNode(); n; n = walker.nextNode()) {
    if (!hit(n.nodeValue)) continue;
    saved.push([n, n.nodeValue]);
    n.nodeValue = apply(n.nodeValue);
  }
  document.querySelectorAll("input, textarea").forEach((el) => {
    if (typeof el.value !== "string" || !hit(el.value)) return;
    saved.push([el, el.value]);
    el.value = apply(el.value);
  });
  window.__takeapartMaskRestore = () => {
    saved.forEach(([el, v]) => { if (el.nodeType === 3) el.nodeValue = v; else el.value = v; });
    window.__takeapartMaskRestore = null;
  };
}

export function maskPaths(evaluate, pairs) {
  return evaluate(`(${maskInPage.toString()})(${JSON.stringify(pairs)})`);
}

export function restorePaths(evaluate) {
  return evaluate("window.__takeapartMaskRestore && window.__takeapartMaskRestore()");
}
