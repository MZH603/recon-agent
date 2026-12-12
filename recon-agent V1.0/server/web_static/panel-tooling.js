/* 面板：工具目录 / 模型接入 / 情报源 / 匿名出口。
   工具目录：就绪状态如实展示（缺可执行 / 缺 Key 不粉饰），详情抽屉看入参 Schema，一键跳调用台。
   模型接入：预设快速填充 + 保存（Key 只写不读）+ 单次连通测试（屏蔽 fallback）+ 重载配置。
   匿名出口：对标 ARTEX 顶栏「出口 / 代理健康检查」——状态 + 出口列表 + 逐个探测。 */
import { $, $$, api, catalog, debounce, esc, fmtNum, guard, jsonTree, post } from "./core.js";
import { goto } from "./actions.js";
import {
  badge, bindActions, bindJsonCopy, chipRow, copyText, dataTable, formValues, kvGrid, levelBadge, openDrawer,
  raw, setLoading, toast,
} from "./components.js";

/* ================= 工具目录 ================= */
// 状态码 → [badge 样式, 中文标签]；与 tools/adapters/offline_status.py 的取值一一对应
const TOOL_STATUS = {
  registered: ["ok", "已注册"],
  "executable-found": ["ok", "可执行就绪"],
  "bandit-found": ["ok", "bandit 就绪"],
  "configured-http": ["ok", "HTTP 已配置"],
  "manual-hint": ["acc", "手动指引"],
  "template-executable": ["", "命令模板"],
  "requires-native-executable": ["warn", "需原生可执行"],
  "requires-bandit": ["warn", "缺少 bandit"],
  "requires-api-key": ["warn", "缺少 API Key"],
  "missing-executable": ["bad", "缺少可执行文件"],
  "missing-script": ["bad", "缺少脚本"],
  disabled: ["", "已停用"],
};
const NOT_READY = new Set(["missing-executable", "missing-script", "requires-native-executable",
  "requires-bandit", "requires-api-key"]);
const statusOf = (t) => TOOL_STATUS[t.status] || ["", t.status || "未知"];
const isReady = (t) => !!t.enabled && !NOT_READY.has(t.status);
// 调用台只列 enabled 工具；mcp: 连接器条目在建立连接前不可单独调用
const runnable = (t) => !!t.enabled && !String(t.name).startsWith("mcp:");

const TOOL_COLUMNS = [
  { key: "min_level", label: "级别", width: "64px", render: (t) => raw(levelBadge(t.min_level)) },
  { key: "name", label: "工具", render: (t) => `<span class="cell-main">${esc(t.name)}</span>` },
  { key: "status", label: "就绪状态", render: (t) => { const [cls, label] = statusOf(t); return raw(badge(label, cls, t.status)); } },
  { key: "description", label: "说明", render: (t) => `<span class="cell-dim">${esc(t.description || "")}</span>` },
  { key: "orchestratable", label: "可编排", render: (t) => raw(badge(t.orchestratable ? "是" : "—", t.orchestratable ? "acc" : "muted")) },
  { key: "_run", label: "调用", sortable: false,
    render: (t) => (runnable(t) ? '<button class="btn sm" data-act="run">调用</button>' : '<span class="faint">—</span>') },
];

const tl = { tools: [], q: "", level: 0, orchOnly: false, notReady: false, table: null };

function visibleTools() {
  const q = tl.q;
  return tl.tools.filter((t) => (!q || t.name.toLowerCase().includes(q) || String(t.description || "").toLowerCase().includes(q))
    && (!tl.level || t.min_level === tl.level)
    && (!tl.orchOnly || t.orchestratable)
    && (!tl.notReady || !isReady(t)));
}

function renderExternals(externals) {
  const entries = Object.entries(externals || {});
  const missing = entries.filter(([, found]) => !found).map(([name]) => name);
  $("#tools-externals").innerHTML = entries.map(([name, found]) =>
    badge(found ? `${name} ✓` : `${name} 未安装`, found ? "ok" : "muted", found ? "PATH 中可用" : "未在 PATH 中找到")).join(" ");
  $("#tools-externals-note").textContent = missing.length
    ? `未在 PATH 中找到：${missing.join("、")}。对应适配器会如实返回失败或降级结果，不会伪造数据；接入方法见 docs/tool-extensions.md。`
    : "外部工具均已在 PATH 中就绪。";
}

function renderTools() {
  if (!tl.table) return;
  const list = visibleTools();
  tl.table.update({ rows: list });
  const ready = tl.tools.filter(isReady).length;
  $("#tools-meta").textContent = `${tl.tools.length} 项 · 就绪 ${ready} · 未就绪 ${tl.tools.length - ready}` +
    ` · 可编排 ${tl.tools.filter((t) => t.orchestratable).length}`;
}

function openToolDetail(t) {
  const [cls, label] = statusOf(t);
  const d = openDrawer({ title: "工具详情", size: "md" });
  d.setTitle(t.name);
  d.body.innerHTML = `
    <div class="row">${raw(levelBadge(t.min_level))}${raw(badge(label, cls, t.status))}${raw(badge(t.orchestratable ? "可编排" : "不可编排", t.orchestratable ? "acc" : "muted"))}</div>
    <p class="modal-text">${esc(t.description || "（无说明）")}</p>
    <div>
      <div class="drawer-section-title">入参 Schema <span class="faint">调用台表单据此生成</span></div>
      <div class="report-view">${t.input_schema && Object.keys(t.input_schema).length
        ? jsonTree(t.input_schema, "parameters", { openDepth: 3 }) : '<span class="muted">该工具无参数</span>'}</div>
    </div>
    <div class="row">${runnable(t) ? `<button class="btn primary" data-act="run">在调用台中运行</button>` : ""}
      <button class="btn" data-act="copy">复制工具名</button></div>`;
  bindJsonCopy(d.body);
  bindActions(d.body, {
    run() { d.close(); goto("console", { tool: t.name }); },
    copy() { copyText(t.name, "工具名已复制"); },
  });
}

async function fetchTools(force) {
  const d = await guard(catalog.get({ force }));
  if (!d) return;
  tl.tools = d.tools || [];
  renderExternals(d.externals);
  renderTools();
}

function bindTools() {
  tl.table = dataTable({
    columns: TOOL_COLUMNS, pageSize: 50, sortKey: "name", sortDir: "asc",
    onRowClick: (t, e) => { if (!e.target.closest("[data-act]")) openToolDetail(t); },
    emptyText: "没有符合筛选条件的工具",
  });
  $("#tools-table").replaceChildren(tl.table.el);
  bindActions(tl.table.el, {
    run(el) { const t = tl.table.rowOf(el.closest("tr")); if (t) goto("console", { tool: t.name }); },
  });
  chipRow($("#tools-level"), {
    items: [{ value: "", label: "全部级别" }, { value: "1", label: "L1" }, { value: "2", label: "L2" }, { value: "3", label: "L3" }],
    value: "",
    onChange: (v) => { tl.level = Number(v); renderTools(); },
  });
  $("#tools-q").addEventListener("input", debounce((e) => { tl.q = e.target.value.trim().toLowerCase(); renderTools(); }, 120));
  $("#tools-orch-only").addEventListener("change", (e) => { tl.orchOnly = e.target.checked; renderTools(); });
  $("#tools-not-ready").addEventListener("change", (e) => { tl.notReady = e.target.checked; renderTools(); });
  $("#tools-refresh").onclick = () => fetchTools(true);
}

/* ================= 模型接入 ================= */
// 预设只填「模型名 + API 根地址」；Key 永远由操作者自己填。取值口径见 README「模型接入」
const MODEL_PRESETS = [
  { id: "openai", label: "OpenAI", name: "openai/gpt-4o-mini", api_base: "",
    hint: "OpenAI 官方端点：根地址留空走默认；Key 填下方输入框或设置 OPENAI_API_KEY。常用模型：gpt-4o、gpt-4o-mini、gpt-4.1、gpt-4.1-mini、o3、o4-mini。" },
  { id: "deepseek", label: "DeepSeek", name: "openai/deepseek-chat", api_base: "https://api.deepseek.com/v1",
    hint: "OpenAI 兼容协议：openai/ 前缀只指定请求协议，发给服务端的仍是 deepseek-chat；Key 填下方输入框。常用模型：deepseek-chat、deepseek-reasoner。" },
  { id: "qwen", label: "通义千问", name: "openai/qwen-plus", api_base: "https://dashscope.aliyuncs.com/compatible-mode/v1",
    hint: "阿里云百炼 OpenAI 兼容端点；Key 填下方输入框或设置 DASHSCOPE_API_KEY。常用模型：qwen-max、qwen-plus、qwen-turbo、qwen-long、qwen3-235b-a22b。" },
  { id: "kimi", label: "Kimi (Moonshot)", name: "openai/moonshot-v1-8k", api_base: "https://api.moonshot.cn/v1",
    hint: "月之暗面 OpenAI 兼容端点；Key 填下方输入框或设置 MOONSHOT_API_KEY。常用模型：moonshot-v1-8k、moonshot-v1-32k、moonshot-v1-128k。" },
  { id: "grok", label: "xAI Grok", name: "openai/grok-2", api_base: "https://api.x.ai/v1",
    hint: "xAI OpenAI 兼容端点；Key 填下方输入框或设置 XAI_API_KEY。常用模型：grok-2、grok-2-mini、grok-beta。" },
  { id: "groq", label: "Groq", name: "openai/llama-3.3-70b-versatile", api_base: "https://api.groq.com/openai/v1",
    hint: "Groq 超低延迟推理端点；Key 填下方输入框或设置 GROQ_API_KEY。常用模型：llama-3.3-70b-versatile、llama-3.1-8b-instant、gemma2-9b-it、qwen-2.5-32b。" },
  { id: "gemini", label: "Google Gemini", name: "openai/gemini-2.0-flash", api_base: "https://generativelanguage.googleapis.com/v1beta/openai",
    hint: "Google Gemini OpenAI 兼容端点；Key 填下方输入框（Google AI Studio 密钥）。常用模型：gemini-2.0-flash、gemini-2.5-flash、gemini-2.5-pro。" },
  { id: "glm", label: "智谱 GLM", name: "openai/glm-4-flash", api_base: "https://open.bigmodel.cn/api/paas/v4",
    hint: "智谱 AI OpenAI 兼容端点；Key 填下方输入框或设置 ZHIPUAI_API_KEY。常用模型：glm-4-plus、glm-4-air、glm-4-flash、glm-4-long。" },
  { id: "ollama", label: "Ollama 本地", name: "ollama/qwen2.5:7b", api_base: "http://localhost:11434/v1",
    hint: "本地零网络推理，无需 Key；模型名改成你已 pull 的模型。常用：qwen2.5:7b、llama3.1:8b、deepseek-r1:7b、gemma2:9b。" },
];
const ENV_LABEL = { RECON_MODEL: "RECON_MODEL", RECON_API_BASE: "RECON_API_BASE", RECON_API_KEY: "RECON_API_KEY" };

function modelResult(kind, html) {
  const box = $("#model-result");
  box.className = `callout mt-12 ${kind}`;
  box.innerHTML = html;
}

async function loadModel() {
  const d = await guard(api("/api/model"), { quiet: true });
  if (!d || !d.ok) return;
  const m = d.model;
  const overrides = Object.keys(m.env_overrides || {}).filter((k) => m.env_overrides[k]);
  $("#model-badge").innerHTML = badge(m.provider || "—", "acc") +
    (overrides.length ? badge(`环境变量覆盖生效中：${overrides.join(" / ")}`, "warn", "非空的环境变量优先于下方 YAML 配置") : "");
  $("#model-info").innerHTML = kvGrid([
    ["当前模型", m.name || "—"],
    ["API 根地址", m.api_base || "（默认）"],
    ["API Key", raw(badge(m.api_key_configured ? "已配置（只写不读）" : "未配置", m.api_key_configured ? "ok" : "warn"))],
    ["Key 环境变量", m.api_key_env || "（未设置）"],
    ["Fallback", (m.fallback || []).join(", ") || "无"],
    ["超时 / 重试", `${m.timeout}s / ${m.max_retries} 次`],
    ["temperature", `${m.temperature}（HARD：恒为 0，不可编辑）`],
    ["自定义端点", `${m.custom_endpoints_count ?? 0} 个`],
  ]);
}

function bindModel() {
  const form = $("#model-form");
  const nameInput = form.elements.namedItem("name");
  const baseInput = form.elements.namedItem("api_base");
  const keyInput = form.elements.namedItem("api_key");

  $("#model-presets").insertAdjacentHTML("beforeend", MODEL_PRESETS.map((p) =>
    `<button class="chip" data-preset="${p.id}" title="${esc(p.hint)}">${esc(p.label)}</button>`).join(""));
  $("#model-presets").addEventListener("click", (e) => {
    const btn = e.target.closest("[data-preset]");
    const preset = btn ? MODEL_PRESETS.find((p) => p.id === btn.dataset.preset) : null;
    if (!preset) return;
    nameInput.value = preset.name;
    baseInput.value = preset.api_base;
    modelResult("", `<strong>${esc(preset.label)}：</strong>${esc(preset.hint)}`);
    keyInput.focus();
  });

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const v = formValues(form);
    if (!v.name) { toast("请填写模型名", "warn"); nameInput.focus(); return; }
    // 空字段不提交：后端把「空 api_base」理解为清除该项，误清会改坏现有连接
    const body = { name: v.name };
    for (const k of ["api_base", "api_key_env", "api_key", "timeout", "fallback"]) if (v[k]) body[k] = v[k];
    const restore = setLoading(form.querySelector('button[type="submit"]'), "保存中…");
    const r = await guard(post("/api/model/save", body));
    restore();
    if (!r) return;
    modelResult(r.ok ? "ok" : "danger", `<strong>${r.ok ? "已保存" : "未保存"}：</strong>${esc(r.message || r.error || "")}` +
      (r.ok ? " 保存会整体重写 config.yaml，原文注释会丢失；需要保留注释请改用「配置管理」的原文编辑器。" : ""));
    if (r.ok) { keyInput.value = ""; await loadModel(); }
  });

  $("#model-test").onclick = async () => {
    const v = formValues(form);
    const body = {};
    for (const k of ["name", "api_base", "api_key", "api_key_env", "timeout"]) if (v[k]) body[k] = v[k];
    const restore = setLoading($("#model-test"), "测试中（最长 60s）…");
    let r = null;
    try { r = await post("/api/model/test", body); }
    catch (err) { restore(); if (err.code !== 401) modelResult("danger", `<strong>测试失败：</strong>${esc(err.message)}`); return; }
    restore();
    if (r.ok) {
      const u = r.usage || {};
      modelResult("ok", `<strong>✓ 连通</strong> · 实际应答 <b>${esc(r.responded_as || "")}</b> · ${esc(String(r.latency_ms))}ms` +
        (u.cost != null ? ` · 预估费用 $${esc(String(u.cost))}${u.cost_known ? "" : "（单价未知，未计入）"}` : ""));
    } else {
      modelResult("danger", `<strong>✗ 不可达：</strong>${esc(r.error || "未知错误")}`);
    }
  };

  $("#model-reload").onclick = async () => {
    const r = await guard(post("/api/config/reload"));
    if (!r) return;
    if (r.ok) { toast("配置已重载，对后续扫描 / 会话生效", "ok"); await loadModel(); }
    else toast(r.error || "重载失败", "err");
  };
}

/* ================= 情报源 ================= */
const INTEL_COLUMNS = [
  { key: "channel", label: "渠道", render: (c) => `<span class="cell-main">${esc(c.channel)}</span>` },
  { key: "configured", label: "状态", defaultDir: "desc",
    render: (c) => raw(badge(c.configured ? "已配置" : "未配置", c.configured ? "ok" : "muted", c.configured ? "Key 已在 config.yaml 中设置" : "报告的数据源声明中如实标注为未启用")) },
  { key: "primary_field", label: "配置字段", render: (c) => `<span class="mono">${esc(c.primary_field)}</span>` },
];
const itl = { channels: [], only: "", table: null };

/** 刷新表格与筛选计数（计数就地更新：点击 chip 会触发 chipRow 自身重绘，必须在此回填）。 */
function renderIntel() {
  if (!itl.table) return;
  const list = itl.channels.filter((c) => !itl.only || String(c.configured) === itl.only);
  itl.table.update({ rows: list });
  const yes = itl.channels.filter((c) => c.configured).length;
  const counts = [itl.channels.length, yes, itl.channels.length - yes];
  $$("#intel-summary .chip").forEach((chip, i) => {
    const n = chip.querySelector(".chip-n");
    if (n) n.textContent = fmtNum(counts[i]);
  });
}

async function loadIntel() {
  const d = await guard(api("/api/intel"));
  if (!d || !d.ok) return;
  itl.channels = d.channels || [];
  $("#intel-webhook").className = `callout mt-12 ${d.webhook_url ? "ok" : "warn"}`;
  $("#intel-webhook").innerHTML = d.webhook_url
    ? "<strong>Webhook 通知已配置</strong>（NOTIFY_WEBHOOK_URL）：扫描完成与监控 diff 会推送到该地址。"
    : "<strong>Webhook 通知未配置</strong>：在 config.yaml 设置 <span class=\"mono\">NOTIFY_WEBHOOK_URL</span> 后，扫描完成与监控 diff 会推送。";
  renderIntel();
}

function bindIntel() {
  itl.table = dataTable({ columns: INTEL_COLUMNS, pageSize: 50, sortKey: "configured", sortDir: "desc", emptyText: "没有符合条件的渠道" });
  $("#intel-list").replaceChildren(itl.table.el);
  chipRow($("#intel-summary"), {
    items: [{ value: "", label: "全部", count: 0 }, { value: "true", label: "已配置", count: 0 }, { value: "false", label: "未配置", count: 0 }],
    value: "",
    onChange: (v) => { itl.only = v; renderIntel(); },
  });
  $("#intel-refresh").onclick = loadIntel;
}

/* ================= 匿名出口 ================= */
const MODE_LABEL = { single: "single · 固定单出口", pool: "pool · 多出口轮换", tor: "tor · 本机 Tor SOCKS5" };
const ROTATION_LABEL = { sticky: "sticky · 同目标固定出口", round_robin: "round_robin · 轮询", random: "random · 随机" };
const anon = { endpoints: [] };

function renderProbe(results) {
  const box = $("#anon-probe-result");
  if (!results.length) { box.innerHTML = '<div class="muted">暂无探测结果</div>'; return; }
  box.innerHTML = `<div class="table-wrap"><table class="grid"><thead><tr><th>出口</th><th>健康</th><th>延迟</th></tr></thead><tbody>` +
    results.map((r) => `<tr><td class="cell-main">${esc(r.tag || "—")}</td>` +
      `<td>${raw(badge(r.healthy ? "可用" : "不可用", r.healthy ? "ok" : "bad"))}</td>` +
      `<td class="num">${r.latency_ms != null ? `${esc(String(r.latency_ms))} ms` : "—"}</td></tr>`).join("") +
    "</tbody></table></div>";
}

async function loadAnonymity() {
  const d = await guard(api("/api/anonymity"));
  if (!d || !d.ok) return;
  anon.endpoints = d.endpoints || [];
  $("#anon-info").innerHTML = kvGrid([
    ["状态", raw(badge(d.enabled ? "已启用" : "未启用", d.enabled ? "ok" : "warn"))],
    ["模式", MODE_LABEL[d.mode] || d.mode || "—"],
    ["轮换策略", ROTATION_LABEL[d.rotation] || d.rotation || "—"],
    ["Kill switch", d.kill_switch ? "开 · 无健康出口时拒绝出站（fail closed）" : "关"],
    ["出口数量", String(anon.endpoints.length)],
  ]);
  $("#anon-note").className = `callout mt-12 ${d.enabled ? "ok" : "warn"}`;
  $("#anon-note").innerHTML = d.enabled
    ? "<strong>流量经代理出口发出。</strong>启用匿名但无健康出口时按 kill switch 拒绝出站，不会回退直连。"
    : "<strong>匿名层未启用：</strong>所有请求从本机网络出口直接发出，目标侧可见真实来源 IP。启用方法见 config.yaml 的 anonymity 段。";
  $("#anon-endpoints").innerHTML = anon.endpoints.length
    ? `<div class="table-wrap"><table class="grid"><thead><tr><th>出口</th><th>地区</th><th>地址（凭据已脱敏）</th></tr></thead><tbody>` +
      anon.endpoints.map((ep) => `<tr><td class="cell-main">${esc(ep.tag || "—")}</td><td>${esc(ep.region || "—")}</td>` +
        `<td class="mono wrap-any">${esc(ep.url_masked)}</td></tr>`).join("") + "</tbody></table></div>"
    : '<div class="muted">未配置出口</div>';
  $("#anon-probe").disabled = !d.enabled || !anon.endpoints.length;
}

function bindAnonymity() {
  $("#anon-refresh").onclick = loadAnonymity;
  $("#anon-probe").onclick = async () => {
    const restore = setLoading($("#anon-probe"), "探测中…");
    let r = null;
    try { r = await post("/api/anonymity/probe"); }
    catch (err) { restore(); if (err.code !== 401) toast(err.message, "err"); return; }
    restore();
    if (!r.ok) { toast(r.error || "探测失败", "err"); return; }
    renderProbe(r.results || []);
  };
}

export const PANELS = {
  tools: { title: "工具目录", group: "system", icon: "tools", wide: true, load: () => fetchTools(false), bind: bindTools },
  model: { title: "模型接入", group: "system", icon: "model", load: loadModel, bind: bindModel },
  intel: { title: "情报源", group: "system", icon: "intel", load: loadIntel, bind: bindIntel },
  anonymity: { title: "匿名出口", group: "system", icon: "anonymity", load: loadAnonymity, bind: bindAnonymity },
};
