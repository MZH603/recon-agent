// Web 控制台前端纯函数单测（server/web_static/core.js：安全渲染 / CSV / JSON 树 / 日志去重 / 路由 / 参数解析）。
// 运行：node --test tests/web/*.test.mjs（Node >= 22.19，ES 模块语法自动识别，与 cli/tui 的 engines 基线一致）。
import test from "node:test";
import assert from "node:assert/strict";
import {
  buildHash, csvParse, csvTable, elapsedSec, esc, fieldKind, fmtDuration, fuzzyScore, jsonTree,
  latestStage, logs, mdHeadings, mdRender, parseArg, parseHash, parseTime, safeUrl,
} from "../../server/web_static/core.js";

test("esc 转义五类字符且容忍 null/undefined", () => {
  assert.equal(esc('<a href="x" title=\'y\'>&</a>'), "&lt;a href=&quot;x&quot; title=&#39;y&#39;&gt;&amp;&lt;/a&gt;");
  assert.equal(esc(null), "");
  assert.equal(esc(undefined), "");
});

test("时长与任务耗时口径", () => {
  assert.equal(fmtDuration(0), "0s");
  assert.equal(fmtDuration(59), "59s");
  assert.equal(fmtDuration(125), "2m 05s");
  assert.equal(fmtDuration(7380), "2h 03m");
  assert.equal(fmtDuration(90000), "1d 1h");
  assert.equal(elapsedSec("2026-12-05 10:00:00", "2026-12-05 10:02:30"), 150);
  assert.equal(elapsedSec("", "2026-12-05 10:02:30"), null, "缺起点不臆造耗时");
  const now = parseTime("2026-12-05 10:05:00").getTime();
  assert.equal(elapsedSec("2026-12-05 10:00:00", "", now), 300, "进行中任务按 now 计");
});

test("路由：#/panel?k=v 解析与构造", () => {
  const { panel, params } = parseHash("#/reports?view=recon_a.md");
  assert.equal(panel, "reports");
  assert.equal(params.get("view"), "recon_a.md");
  assert.equal(parseHash("").panel, "overview");
  assert.equal(parseHash("#/").panel, "overview");
  assert.equal(parseHash("#/tasks/?scan=scan-1-ab").panel, "tasks");
  assert.equal(buildHash("reports", { view: "recon a.md" }), "#/reports?view=recon+a.md");
  assert.equal(buildHash("scan"), "#/scan");
});

test("日志 seq 去重：重连重放的旧条目丢弃，服务重启后重置基线", () => {
  logs.clear();
  logs.resetSequence();
  assert.equal(logs.push({ seq: 3, text: "c" }), true);
  assert.equal(logs.push({ seq: 2, text: "b-replayed" }), false, "重连重放尾部不得重复入库");
  assert.equal(logs.push({ seq: 4, text: "d" }), true);
  assert.equal(logs.push({ text: "no-seq" }), true, "旧版服务端无 seq 的条目照常入库");
  assert.deepEqual(logs.all().map((e) => e.text), ["c", "d", "no-seq"]);
  logs.resetSequence();
  assert.equal(logs.push({ seq: 1, text: "after-restart" }), true, "服务重启后 seq 从头计数，不得被当作重复");
  logs.clear();
});

test("任务当前阶段取该任务最近一条 section 日志（并发任务互不串扰）", () => {
  const entries = [
    { scan_id: "s1", level: "section", text: "Stage L1 · 被动段" },
    { scan_id: "s2", level: "section", text: "Stage L3" },
    { scan_id: "s1", level: "ok", text: "done" },
    { scan_id: "s1", level: "section", text: "Stage L2 · 深度指纹" },
  ];
  assert.equal(latestStage(entries, "s1"), "Stage L2 · 深度指纹");
  assert.equal(latestStage(entries, "s2"), "Stage L3");
  assert.equal(latestStage(entries, "s3"), "");
});

test("模糊打分：前缀 > 子串，跳字可命中，不匹配为 -1", () => {
  assert.ok(fuzzyScore("rep", "reports") > fuzzyScore("rep", "open reports"));
  assert.ok(fuzzyScore("rpt", "reports") > 0);
  assert.equal(fuzzyScore("zzz", "reports"), -1);
  assert.equal(fuzzyScore("", "anything"), 0);
});

test("链接白名单：放行 http(s)/mailto/相对地址，拒绝脚本协议与控制字符", () => {
  assert.equal(safeUrl("https://example.com/a?b=1&c=2"), "https://example.com/a?b=1&c=2");
  assert.equal(safeUrl("HTTPS://example.com"), "HTTPS://example.com");
  assert.equal(safeUrl("mailto:a@b.c"), "mailto:a@b.c");
  assert.equal(safeUrl("/reports/x"), "/reports/x");
  assert.equal(safeUrl("#h-1"), "#h-1");
  for (const bad of ["javascript:alert(1)", "JaVaScRiPt:alert(1)", " javascript:alert(1)",
    "data:text/html,<script>", "vbscript:msgbox", "//evil.example", "java\tscript:alert(1)",
    "java\nscript:alert(1)", "https ://x", ""]) {
    assert.equal(safeUrl(bad), "", `应拒绝: ${JSON.stringify(bad)}`);
  }
});

test("md：标题锚点与目录一一对应，原始 HTML 一律转义", () => {
  const md = "# 报告\n<script>alert(1)</script>\n## 小节 <img src=x onerror=alert(1)>\n正文";
  const html = mdRender(md);
  const toc = mdHeadings(md);
  assert.deepEqual(toc.map((h) => h.id), ["h-0", "h-1"]);
  for (const h of toc) assert.ok(html.includes(`id="${h.id}"`), `锚点 ${h.id} 必须存在`);
  assert.doesNotMatch(html, /<script>|<img /);
  assert.match(html, /&lt;script&gt;alert\(1\)&lt;\/script&gt;/);
  assert.match(html, /&lt;img src=x onerror=alert\(1\)&gt;/);
});

test("md：行内代码/加粗/链接；危险链接退化为文本；通配符不误判斜体", () => {
  const html = mdRender("目标 `*.example.com` 与 **加粗** 见 [官网](https://example.com) " +
    "[坏链](javascript:alert(1)) 与 *.site.com 和 2*3*4");
  assert.match(html, /<code>\*\.example\.com<\/code>/);
  assert.match(html, /<b>加粗<\/b>/);
  assert.match(html, /<a href="https:\/\/example\.com" target="_blank" rel="noopener noreferrer">官网<\/a>/);
  assert.equal((html.match(/<a /g) || []).length, 1, "仅白名单链接生成 <a>");
  assert.doesNotMatch(html, /href="javascript/i);
  assert.doesNotMatch(html, /<i>/, "不支持斜体");
});

test("md：递归加粗后继续匹配（不得因共享正则 lastIndex 而重复或死循环）", () => {
  assert.equal(mdRender("**a `b` c** **d**"), "<p><b>a <code>b</code> c</b> <b>d</b></p>");
});

test("md：嵌套列表标签配平", () => {
  const html = mdRender("- a\n  - a1\n  - a2\n- b\n\n1. one\n2. two\n   1. two-a\n3. three");
  for (const tag of ["ul", "ol", "li"]) {
    const open = (html.match(new RegExp(`<${tag}[\\s>]`, "g")) || []).length;
    const close = (html.match(new RegExp(`</${tag}>`, "g")) || []).length;
    assert.equal(open, close, `<${tag}> 标签配平`);
  }
  assert.match(html, /<ul><li>a<ul><li>a1<\/li><li>a2<\/li><\/ul><\/li><li>b<\/li><\/ul>/);
  assert.match(html, /<ol><li>one<\/li><li>two<ol><li>two-a<\/li><\/ol><\/li><li>three<\/li><\/ol>/);
});

test("md：表格对齐、转义竖线与空表体", () => {
  const html = mdRender("| 名称 | 值 |\n|:---|---:|\n| a\\|b | 1 |\n\n| # | 子域 |\n|---|---|");
  assert.match(html, /<th style="text-align:left">名称<\/th><th style="text-align:right">值<\/th>/);
  assert.match(html, /<td style="text-align:left">a\|b<\/td><td style="text-align:right">1<\/td>/);
  assert.match(html, /<tbody><\/tbody>/, "仅有表头的空表不崩");
});

test("md：围栏代码原样转义（含 mermaid 与未闭合围栏）", () => {
  const html = mdRender("```mermaid\ngraph TD\n  T[\"x\"] --> <script>\n```\n后文");
  assert.match(html, /<pre><code class="lang-mermaid">graph TD\n  T\[&quot;x&quot;\] --&gt; &lt;script&gt;\n<\/code><\/pre>/);
  assert.match(html, /<p>后文<\/p>/);
  assert.match(mdRender("```\n未闭合"), /<pre><code>未闭合\n<\/code><\/pre>/);
});

test("md：引用合并、分隔线、段落保留原始换行", () => {
  const html = mdRender("> 第一行\n> 第二行\n\n---\n\n段落一\n段落二");
  assert.match(html, /<blockquote>第一行<br>第二行<\/blockquote><hr><p>段落一\n段落二<\/p>/);
});

test("md：真实报告结构样例（标题/列表/空表/引用/mermaid）整体配平", () => {
  const md = [
    "# Recon 报告 — example.com", "",
    "> 生成时间: 2026-11-29 16:52:14 · 采集策略: 级联扫描 L1→L1", "",
    "## 0. 授权与范围声明", "",
    "- 授权目标: `example.com`（级别 L1）",
    "- 范围边界: 仅上表范围内资产；C 段/关联域只记录不扫描（HARD）", "",
    "## 2. 子域名清单（共 0 个）", "",
    "| # | 子域名 | 状态 |", "|---|---|---|", "",
    "- 状态口径: ✅=端口扫描有开放端口；**可解析 ≠ 服务存活**。", "",
    "## 5. 关联资产拓线图", "",
    "```mermaid", "graph TD", "  T[\"example.com\"]", "```", "",
    "范围外候选（仅记录不扫描）:", "- 无",
  ].join("\n");
  const html = mdRender(md);
  for (const tag of ["h2", "ul", "li", "table", "thead", "tbody", "tr", "th", "blockquote", "pre", "p"]) {
    const open = (html.match(new RegExp(`<${tag}[\\s>]`, "g")) || []).length;
    const close = (html.match(new RegExp(`</${tag}>`, "g")) || []).length;
    assert.equal(open, close, `<${tag}> 标签配平`);
  }
  assert.equal((html.match(/<table>/g) || []).length, 1, "分隔行不得被误判成 hr 或断表");
  assert.doesNotMatch(html, /<hr>/);
  assert.match(html, /<b>可解析 ≠ 服务存活<\/b>/);
});

test("csv：RFC 4180 解析（引号/内嵌逗号与换行/双引号转义/CRLF），表头不被二次转义", () => {
  const text = 'type,asset,detail\r\nsubdomain,"a,b","say ""hi"""\nport,"x\ny",\n';
  assert.deepEqual(csvParse(text), [["type", "asset", "detail"], ["subdomain", "a,b", 'say "hi"'], ["port", "x\ny", ""]]);
  const html = csvTable("a&b,\"c<d\"\n1,e&f");
  assert.match(html, /<th>a&amp;b<\/th>/, "表头只转义一次");
  assert.doesNotMatch(html, /&amp;amp;/);
  assert.match(html, /<td>e&amp;f<\/td>/);
  assert.equal(csvTable(""), "");
});

test("json 树：筛选保留祖先路径，叶子转义且截断", () => {
  const data = {
    target: "example.com", subdomains: ["a.example.com"],
    nested: { port_map: { "a.example.com": [80, 443] } }, evil: "<img src=x onerror=alert(1)>",
  };
  const all = jsonTree(data);
  assert.doesNotMatch(all, /<img /);
  assert.match(all, /&lt;img src=x onerror=alert\(1\)&gt;/);
  const filtered = jsonTree(data, "", { filter: "PORT_MAP" });
  assert.match(filtered, /port_map/, "键名命中（不区分大小写）");
  assert.match(filtered, /<b>1<\/b>: <span class="leaf-v">443<\/span>/, "键名命中时整棵子树保留");
  assert.doesNotMatch(filtered, /subdomains/, "未命中的兄弟分支裁掉");
  assert.match(filtered, /nested/, "祖先保留");
  const byValue = jsonTree(data, "", { filter: "example.com" });
  assert.match(byValue, /a\.example\.com/, "值命中保留自身与祖先");
  assert.doesNotMatch(byValue, /evil/, "未命中分支不出现");
  assert.equal(jsonTree(data, "", { filter: "zzz-no-match" }), '<div class="json-tree"></div>');
  assert.match(jsonTree({ k: "x".repeat(500) }),
    /<b>k<\/b>: <span class="leaf-v long">&quot;x{399}…<\/span>/, "超长叶子截断并标记");
  assert.match(jsonTree({ k: "x".repeat(10) }),
    /<b>k<\/b>: <span class="leaf-v">&quot;x{10}&quot;<\/span>/, "短叶子不截断");
});

test("调用台参数：控件类型推断与取值解析", () => {
  assert.equal(fieldKind({ type: "boolean" }), "checkbox");
  assert.equal(fieldKind({ type: "string", enum: ["a", "b"] }), "select");
  assert.equal(fieldKind({ type: "integer" }), "number");
  assert.equal(fieldKind({ type: "array", items: { type: "integer" } }), "textarea");
  assert.equal(fieldKind({}), "text");
  assert.equal(parseArg("12", { type: "integer" }), 12);
  assert.equal(parseArg("abc", { type: "integer" }), undefined, "非法数值不提交");
  assert.equal(parseArg("1.5", { type: "number" }), 1.5);
  assert.equal(parseArg(false, { type: "boolean" }), false);
  assert.equal(parseArg("  ", { type: "string" }), undefined, "空串不提交");
  assert.deepEqual(parseArg('{"a":1}', { type: "object" }), { a: 1 });
  assert.equal(parseArg("[1,2]", { type: "object" }), undefined, "object 不接受数组");
  assert.equal(parseArg("{bad", { type: "object" }), undefined);
  assert.deepEqual(parseArg("80, 443\n8080", { type: "array", items: { type: "integer" } }), [80, 443, 8080]);
  assert.deepEqual(parseArg('["a","b"]', { type: "array" }), ["a", "b"]);
  assert.equal(parseArg('["a","b"', { type: "array" }), undefined, "以 [ 开头但非法 JSON 不臆造取值");
});
