// Web 控制台静态一致性：模块可导入、面板注册与 HTML 一一对应、语法无误。
// 运行：node --test tests/web/*.test.mjs（与 core.test.mjs 同一基线）。
// app.js / boot-theme.js 顶层访问 window / document，不能在 Node 里导入，只做语法检查。
import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { icon, raw } from "../../server/web_static/components.js";

const STATIC = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "server", "web_static");
const jsFiles = readdirSync(STATIC).filter((f) => f.endsWith(".js"));
const BROWSER_ONLY = new Set(["app.js", "boot-theme.js"]);
const GROUPS = ["workbench", "scan", "data", "system"];

test("全部前端脚本语法检查通过（node --check）", () => {
  for (const file of jsFiles) execFileSync(process.execPath, ["--check", join(STATIC, file)]);
});

test("除 app.js / boot-theme.js 外的模块都能在 Node 中导入（漏导出 / 错导出会在链接期暴露）", async () => {
  for (const file of jsFiles.filter((f) => !BROWSER_ONLY.has(f))) {
    const mod = await import(`../../server/web_static/${file}`);
    assert.ok(mod, `${file} 应可导入`);
  }
});

test("面板注册：各 panel-*.js 导出的 PANELS 互不重名、字段齐全、分组合法、bind 各自独立", async () => {
  const panels = {};
  const bindFns = new Set();
  for (const file of jsFiles.filter((f) => f.startsWith("panel-"))) {
    const mod = await import(`../../server/web_static/${file}`);
    assert.ok(mod.PANELS, `${file} 应导出 PANELS`);
    for (const [id, p] of Object.entries(mod.PANELS)) {
      assert.ok(!panels[id], `面板 ${id} 在 ${file} 与别处重复注册`);
      assert.ok(p.title && GROUPS.includes(p.group), `面板 ${id} 的 title / group 不合法`);
      assert.equal(typeof p.bind, "function", `面板 ${id} 缺 bind()`);
      assert.ok(p.load === undefined || p.load === null || typeof p.load === "function", `面板 ${id} 的 load 必须是函数或留空`);
      // 外壳对每个面板各调用一次 bind()：两个面板共用同一函数会把 submit 监听注册两遍（一次点击发两次请求）
      assert.ok(!bindFns.has(p.bind), `面板 ${id} 与其他面板共用了同一个 bind 函数`);
      bindFns.add(p.bind);
      panels[id] = p;
    }
  }
  assert.equal(Object.keys(panels).length, 19, "面板总数（新增面板时同步更新此数）");
});

test("面板与 index.html 的 section 一一对应，且图标名均已定义", async () => {
  const html = readFileSync(join(STATIC, "index.html"), "utf8");
  const sections = new Set([...html.matchAll(/<section class="panel[^"]*" data-panel="([\w-]+)"/g)].map((m) => m[1]));
  const registered = new Set();
  const fallback = icon("__not_an_icon__");
  for (const file of jsFiles.filter((f) => f.startsWith("panel-"))) {
    const { PANELS } = await import(`../../server/web_static/${file}`);
    for (const [id, p] of Object.entries(PANELS)) {
      registered.add(id);
      assert.notEqual(icon(p.icon), fallback, `面板 ${id} 的图标 ${p.icon} 未在 components.js 的 ICONS 中定义`);
    }
  }
  assert.deepEqual([...sections].sort(), [...registered].sort());
  assert.equal(sections.size, registered.size, "同一面板不得出现多个 section");
});

test("raw() 标记的 HTML 可直接插入模板字符串 / 拼接（否则页面出现 [object Object]）", () => {
  // 回归：表格列渲染、任务行等处用 ${raw(badge(...))} 插值，Raw 曾没有 toString
  assert.equal(`${raw("<b>ok</b>")}`, "<b>ok</b>");
  assert.equal("x" + raw("<i>y</i>"), "x<i>y</i>");
  assert.equal(String(raw("z")), "z");
});
