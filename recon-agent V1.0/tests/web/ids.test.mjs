// Web 控制台 ID 一致性：JS 引用的每个 #id 都必须有定义；index.html 的 id 不重复、无死 ID。
// 运行：node --test tests/web/*.test.mjs。
// 背景：外壳与面板分离为多个模块后，HTML 改名而 JS 未同步是最常见的「整块功能静默失效」来源。
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const STATIC = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "server", "web_static");
const html = readFileSync(join(STATIC, "index.html"), "utf8");
const sources = Object.fromEntries(readdirSync(STATIC).filter((f) => f.endsWith(".js"))
  .map((f) => [f, readFileSync(join(STATIC, f), "utf8")]));

// 仅作布局 / 无障碍锚点（aria-controls、aria-labelledby 引用）、JS 不直接查询的 id
const STRUCTURAL = new Set(["app", "sidebar", "main", "panels", "topbar", "topbar-right", "panel-group", "toasts",
  "sidebar-backdrop", "gate-title", "gate-note"]);
const HEX_COLOR = /^#(?:[0-9a-f]{3,4}|[0-9a-f]{6}|[0-9a-f]{8})$/i;
/** 去掉整行注释（模板字符串里的 URL 不受影响：只处理以 // 或 * 开头的行）。 */
const stripComments = (src) => src.split("\n").filter((line) => !/^\s*(\/\/|\*|\/\*)/.test(line)).join("\n");

const htmlIds = [...html.matchAll(/\bid="([\w-]+)"/g)].map((m) => m[1]);
const defined = new Set(htmlIds);
const refs = [];
for (const [file, raw] of Object.entries(sources)) {
  const src = stripComments(raw);
  for (const m of src.matchAll(/\bid="([\w-]+)"/g)) defined.add(m[1]);          // JS 模板里动态创建的节点
  for (const m of src.matchAll(/["'`]\s*#([A-Za-z][\w-]*)/g)) {                 // $("#id") / "#id .child"
    if (!HEX_COLOR.test(`#${m[1]}`)) refs.push({ file, id: m[1] });
  }
  for (const m of src.matchAll(/[\s"'`]#([A-Za-z][\w-]*)(?=[\s."'`[\]:])/g)) {   // 组合选择器中的 #id
    if (!HEX_COLOR.test(`#${m[1]}`)) refs.push({ file, id: m[1] });
  }
  for (const m of src.matchAll(/getElementById\(\s*["']([\w-]+)["']/g)) refs.push({ file, id: m[1] });
}

test("index.html 的 id 不重复", () => {
  const dup = htmlIds.filter((id, i) => htmlIds.indexOf(id) !== i);
  assert.deepEqual([...new Set(dup)], []);
});

test("JS 引用的每个 #id 都在 index.html 或 JS 模板中有定义", () => {
  const missing = refs.filter((r) => !defined.has(r.id)).map((r) => `${r.file}: #${r.id}`);
  assert.deepEqual([...new Set(missing)], []);
});

test("index.html 没有无人引用的死 id（改名后遗留的节点）", () => {
  const referenced = new Set(refs.map((r) => r.id));
  const dead = htmlIds.filter((id) => !referenced.has(id) && !STRUCTURAL.has(id));
  assert.deepEqual(dead, []);
});
