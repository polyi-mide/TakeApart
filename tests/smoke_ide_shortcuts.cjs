/* Frontend contract smoke for the IDE-style workbench navigation. */
const fs = require("fs");
const path = require("path");

const root = path.resolve(__dirname, "..");
const app = fs.readFileSync(path.join(root, "web/js/app.js"), "utf8");
const css = fs.readFileSync(path.join(root, "web/css/style.css"), "utf8");

for (const name of ["static", "debug", "firmware", "hardware", "model", "agent"]) {
  if (!app.includes(`\"${name}\"`)) throw new Error(`workspace missing: ${name}`);
}
for (const needle of [
  "takeapart.workspace",
  "Control+${index + 1}",
  "e.key === \"Tab\"",
  "WORKSPACE_ORDER[next]",
  "#btnSaveDb",
  "aria-current",
]) {
  if (!app.includes(needle)) throw new Error(`IDE interaction contract missing: ${needle}`);
}
if (!/if \(\$\$\("\.modal"\)\.some\(\(m\) => !m\.classList\.contains\("hidden"\)\)\) return;/.test(app)) {
  throw new Error("global IDE shortcuts must pause while a modal is open");
}
if (!fs.readFileSync(path.join(root, "web/js/features.js"), "utf8").includes("model-floating")) {
  throw new Error("floating overlay escape contract missing");
}
if (!css.includes("button:focus-visible")) throw new Error("keyboard focus ring missing");
console.log("IDE SHORTCUT SMOKE: PASS");
