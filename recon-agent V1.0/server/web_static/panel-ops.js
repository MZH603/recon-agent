/* 面板：审计日志 / 环境自检 / 痕迹清理 / 配置管理 / MCP 接入。
   审计：哈希链可视化（记录详情含链指针）+ 事件筛选 + 全文导出 + 链校验。
   清理：dry-run 预览 → 确认 → 破坏性范围逐字二次确认（HARD：audit.log 与 reports/ 永不清理）。
   配置：YAML 原文编辑（Ctrl+S 保存、脏状态保护）+ 脱敏生效配置树。 */
import { $, api, apiBlob, debounce, esc, guard, jsonTree, post } from "./core.js";
import {
  badge, bindActions, bindJsonCopy, chipRow, confirmBox, copyText, dataTable, downloadBlob, downloadText, kvGrid,
  openDrawer, raw, setLoading, toast, typeConfirm,
} from "./components.js";

/* ================= 审计日志 ================= */
// 每条记录：{ts, event, payload, prev}；hash 由服务端计算后写入文件（接口不下发）
const OTHER = "__other";
const payloadText = (r) => (r.payload !== undefined ? JSON.stringify(r.payload) : (r.raw || ""));
const AUDIT_COLUMNS = [
  { key: "ts", label: "时间", defaultDir: "desc", render: (r) => `<span class="mono nowrap">${esc(r.ts || "")}</span>` },
  { key: "event", label: "事件", render: (r) => raw(badge(r.event || "raw", "acc")) },
  { key: "payload", label: "载荷", sortable: false,
    render: (r) => { const t = payloadText(r); return `<span class="cell-dim wrap-any">${esc(t.length > 220 ? t.slice(0, 220) + "…" : t)}</span>`; } },
];
const au = { records: [], q: "", event: "", others: new Set(), table: null };

function visibleAudit() {
  const q = au.q;
  return au.records.filter((r) => (!au.event || (au.event === OTHER ? au.others.has(r.event || "raw") : (r.event || "raw") === au.event))
    && (!q || `${r.ts || ""} ${r.event || ""} ${payloadText(r)}`.toLowerCase().includes(q)));
}

/** 事件 chips：按出现次数取前 7 类，其余归入「其他」。 */
function eventItems() {
  const counts = new Map();
  au.records.forEach((r) => counts.set(r.event || "raw", (counts.get(r.event || "raw") || 0) + 1));
  const sorted = [...counts].sort((a, b) => b[1] - a[1]);
  const top = sorted.slice(0, 7);
  const rest = sorted.slice(top.length);
  au.others = new Set(rest.map(([name]) => name));
  return [{ value: "", label: "全部", count: au.records.length },
    ...top.map(([value, n]) => ({ value, label: value, count: n })),
    ...(au.others.size ? [{ value: OTHER, label: "其他", count: rest.reduce((sum, [, n]) => sum + n, 0) }] : [])];
}

function renderAudit() {
  if (au.table) au.table.update({ rows: visibleAudit() });
}

async function loadAudit() {
  const n = $("#audit-n").value;
  const d = await guard(api(`/api/audit/tail?n=${encodeURIComponent(n)}`));
  if (!d || !d.ok) return;
  au.records = d.records || [];
  $("#audit-path").textContent = `文件：${d.path || ""} · 读取最近 ${au.records.length} 条`;
  const items = eventItems();
  if (au.event !== OTHER && au.event && !items.some((it) => it.value === au.event)) au.event = "";
  chipRow($("#audit-events"), { items, value: au.event, onChange: (v) => { au.event = v; renderAudit(); } });
  renderAudit();
}

function openAuditRecord(r) {
  const d = openDrawer({ title: "审计记录", size: "md" });
  d.body.innerHTML = kvGrid([["时间", r.ts || "—"], ["事件", r.event || "raw"], ["链指针 prev", r.prev || "—"]]) +
    (r.payload !== undefined
      ? `<div><div class="drawer-section-title">载荷</div><div class="report-view">${jsonTree(r.payload, "payload", { openDepth: 2 })}</div></div>`
      : `<pre class="console-feed auto">${esc(r.raw || "")}</pre>`) +
    '<div class="row"><button class="btn" data-act="copy">复制记录 JSON</button></div>';
  bindJsonCopy(d.body);
  bindActions(d.body, { copy() { copyText(JSON.stringify(r, null, 2), "记录已复制"); } });
}

async function verifyAudit() {
  const restore = setLoading($("#audit-verify"), "校验中…");
  const d = await guard(post("/api/audit/verify"));
  restore();
  if (!d) return;
  const box = $("#audit-verify-result");
  box.hidden = false;
  box.className = `callout ${d.valid ? "ok" : "danger"}`;
  box.innerHTML = d.valid
    ? `<strong>✓ 哈希链完整</strong>（${d.count} 条）：每条记录的哈希由本条内容与前一条哈希构成，未见断链或篡改。`
    : `<strong>✗ 哈希链校验未通过</strong>：${esc(d.message || "存在断链或被修改的记录")}`;
}

function bindAudit() {
  au.table = dataTable({
    columns: AUDIT_COLUMNS, pageSize: 50, sortKey: "ts", sortDir: "desc",
    onRowClick: openAuditRecord, emptyText: "没有符合条件的审计记录",
  });
  $("#audit-list").replaceChildren(au.table.el);
  $("#audit-q").addEventListener("input", debounce((e) => { au.q = e.target.value.trim().toLowerCase(); renderAudit(); }, 150));
  $("#audit-refresh").onclick = loadAudit;
  $("#audit-n").addEventListener("change", loadAudit);
  $("#audit-verify").onclick = verifyAudit;
  $("#audit-export").onclick = async () => {
    try { downloadBlob(await apiBlob("/api/audit/export"), "audit_export.log"); }
    catch (err) { toast(err.message || "导出失败", "err"); }
  };
}

/* ================= 环境自检 ================= */
async function runDoctor() {
  const restore = setLoading($("#doctor-run"), "体检中（约 30s）…");
  const d = await guard(post("/api/doctor"), { quiet: true });
  restore();
  const out = $("#doctor-out");
  out.hidden = false;
  $("#doctor-copy").hidden = false;
  $("#doctor-dl").hidden = false;
  out.textContent = !d ? "自检未能运行：无法连接本地服务。" : d.ok ? (d.output || "（无输出）") : `自检失败：${d.error || ""}`;
}

function bindDoctor() {
  $("#doctor-run").onclick = runDoctor;
  $("#doctor-copy").onclick = () => copyText($("#doctor-out").textContent, "自检结果已复制");
  $("#doctor-dl").onclick = () => downloadText($("#doctor-out").textContent, "recon-doctor.txt");
}

/* ================= 痕迹清理 ================= */
const DESTRUCTIVE = new Set(["artifacts", "all"]);
const SCOPE_NOTE = {
  session: "只清理本次会话产生的临时痕迹。",
  system: "清理签名文件并刷新 DNS 缓存。",
  artifacts: "⚠ 破坏性：删除证据库与工作区，报告引用的证据将失效！",
  all: "⚠ 破坏性：session + artifacts + system，报告引用的证据将失效！",
};

function showCleanup(text) {
  const out = $("#cleanup-preview");
  out.hidden = false;
  out.textContent = text;
}

async function previewCleanup(e) {
  e.preventDefault();
  const form = e.target;
  const qs = new URLSearchParams({ scope: form.elements.scope.value });
  if (form.elements.target.value.trim()) qs.set("target", form.elements.target.value.trim());
  const restore = setLoading(form.querySelector('button[type="submit"]'), "预览中…");
  const d = await guard(api(`/api/cleanup/preview?${qs}`));
  restore();
  if (!d || !d.ok) { showCleanup(d ? d.error : "预览失败"); return; }
  showCleanup(`【dry-run · 不会删除任何文件】范围 ${d.scope} · 共 ${d.total} 项` +
    (d.total > d.paths.length ? `（仅列出前 ${d.paths.length} 项）` : "") + "\n" + d.paths.join("\n"));
}

async function runCleanup() {
  const form = $("#cleanup-form");
  const scope = form.elements.scope.value;
  const target = form.elements.target.value.trim() || null;
  const destructive = DESTRUCTIVE.has(scope);
  const first = await confirmBox({
    title: "执行清理", danger: true, okText: destructive ? "继续" : "执行清理",
    text: `范围：${scope}${target ? `（目标过滤 ${target}）` : ""}\n${SCOPE_NOTE[scope] || ""}\naudit.log 与 reports/ 永不清理。`,
  });
  if (!first) return;
  let second = false;
  if (destructive) {
    second = await typeConfirm({
      title: "二次确认", phrase: "删除证据", okText: "确认清理",
      text: "artifacts / all 清理不可恢复，报告引用的证据将永久失效。请输入「删除证据」做最后确认。",
    });
    if (!second) return;
  }
  const restore = setLoading($("#cleanup-run"), "清理中…");
  const r = await guard(post("/api/cleanup/run", { scope, target, confirm_second: second }));
  restore();
  if (!r) return;
  if (r.ok) {
    showCleanup(`清理完成（${scope}）：删除 ${r.result.removed} 项，失败 ${r.result.failed} 项。本次操作已写入审计日志。`);
    toast(`清理完成：删除 ${r.result.removed} 项，失败 ${r.result.failed} 项`, "ok");
  } else {
    showCleanup(`清理失败：${r.error || "未知错误"}`);
  }
}

function bindCleanup() {
  $("#cleanup-form").addEventListener("submit", previewCleanup);
  $("#cleanup-run").onclick = runCleanup;
  $("#cleanup-dns").onclick = async () => {
    const r = await guard(post("/api/cleanup/dns-flush"));
    if (r) toast(r.ok ? (r.flushed ? "本机 DNS 缓存已刷新" : "当前系统不支持自动刷新 DNS 缓存") : (r.error || "刷新失败"), r.ok ? "ok" : "err");
  };
}

/* ================= 配置管理 ================= */
const cfg = { raw: "", masked: null, q: "" };
const editor = () => $("#config-raw");
const isDirty = () => editor().value !== cfg.raw;

function markDirty() {
  const dirty = isDirty();
  editor().classList.toggle("dirty", dirty);
  $("#config-discard").hidden = !dirty;
}

function configResult(kind, text) {
  const el = $("#config-result");
  el.className = kind === "ok" ? "text-ok" : "err-text";
  el.textContent = text;
}

function renderMasked() {
  $("#config-masked").innerHTML = jsonTree(cfg.masked, "", { filter: cfg.q, openDepth: 1 });
}

/** 读取文件与生效配置；编辑器有未保存修改时不覆盖，避免冲掉操作者的输入。 */
async function loadConfig() {
  const d = await guard(api("/api/config"));
  if (!d || !d.ok) return;
  cfg.masked = d.masked;
  $("#config-path").textContent = `文件：${d.path}`;
  if (!isDirty()) { cfg.raw = d.raw; editor().value = d.raw; markDirty(); }
  renderMasked();
}

async function saveConfig() {
  const ta = editor();
  if (!ta.value.trim()) { configResult("err", "配置内容为空，未保存"); return; }
  const restore = setLoading($("#config-save"), "校验并保存…");
  const r = await guard(post("/api/config/save", { content: ta.value }));
  restore();
  if (!r) return;
  configResult(r.ok ? "ok" : "err", r.ok ? `${r.message}` : r.error || "保存失败");
  if (r.ok) { cfg.raw = ta.value; markDirty(); loadConfig(); }
}

function bindConfig() {
  const ta = editor();
  ta.addEventListener("input", markDirty);
  ta.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "s") { e.preventDefault(); saveConfig(); return; }
    if (e.key !== "Tab") return;
    e.preventDefault();   // Tab 插入两个空格，而不是把焦点移出编辑器
    const { selectionStart: s, selectionEnd: en } = ta;
    ta.setRangeText("  ", s, en, "end");
    markDirty();
  });
  $("#config-save").onclick = saveConfig;
  $("#config-discard").onclick = () => { ta.value = cfg.raw; markDirty(); configResult("ok", "已放弃未保存的修改"); };
  $("#config-reload").onclick = async () => {
    if (isDirty()) toast("编辑器有未保存的修改：重载只应用已保存到文件的配置", "warn", { timeout: 7000 });
    const restore = setLoading($("#config-reload"), "重载中…");
    const r = await guard(post("/api/config/reload"));
    restore();
    if (!r) return;
    if (r.ok) { configResult("ok", "已重载 ✓ 对后续扫描生效"); toast("配置已重载", "ok"); loadConfig(); }
    else toast(r.error || "重载失败", "err");
  };
  $("#config-masked-refresh").onclick = loadConfig;
  $("#config-q").addEventListener("input", debounce((e) => { cfg.q = e.target.value.trim(); renderMasked(); }, 150));
  bindJsonCopy($("#config-masked"));
  // 有未保存修改时离开页面先提醒
  window.addEventListener("beforeunload", (e) => {
    if (!isDirty()) return;
    e.preventDefault();
    e.returnValue = "";
  });
}

/* ================= MCP 接入 ================= */
const MCP_COLUMNS = [
  { key: "name", label: "工具", render: (t) => `<span class="cell-main">${esc(t.name)}</span>` },
  { key: "description", label: "说明", render: (t) => `<span class="cell-dim">${esc(t.description || "")}</span>` },
  { key: "_n", label: "参数", sortable: false,
    render: (t) => `<span class="num">${Object.keys((t.inputSchema || {}).properties || {}).length}</span>` },
];
let mcpTable = null;
const mcp = { schemas: [], q: "" };

function openMcpTool(t) {
  const d = openDrawer({ title: "MCP 工具 Schema", size: "md" });
  d.setTitle(t.name);
  d.body.innerHTML = `<p class="modal-text">${esc(t.description || "（无说明）")}</p>` +
    `<div class="drawer-section-title">inputSchema</div><div class="report-view">${jsonTree(t.inputSchema || {}, "inputSchema", { openDepth: 3 })}</div>`;
  bindJsonCopy(d.body);
}

function renderMcp() {
  if (mcpTable) mcpTable.update({ rows: mcp.schemas.filter((t) => !mcp.q || t.name.toLowerCase().includes(mcp.q) || String(t.description || "").toLowerCase().includes(mcp.q)) });
}

async function loadMcp() {
  const d = await guard(api("/api/mcp"));
  if (!d || !d.ok) return;
  const info = d.server_info || {};
  mcp.schemas = d.tool_schemas || [];
  $("#mcp-info").innerHTML = kvGrid([
    ["服务名称", info.name || "—"],
    ["版本", info.version || "—"],
    ["协议版本", (d.protocol_versions || []).join(" / ") || "—"],
    ["暴露工具", `${mcp.schemas.length} 个`],
  ]);
  $("#mcp-hint").textContent = d.launch_hint || "";
  $("#mcp-policy").textContent = d.safety_policy || "";
  $("#mcp-meta").textContent = `${mcp.schemas.length} 个`;
  renderMcp();
}

function bindMcp() {
  mcpTable = dataTable({ columns: MCP_COLUMNS, pageSize: 50, sortKey: "name", sortDir: "asc", onRowClick: openMcpTool, emptyText: "没有符合条件的工具" });
  $("#mcp-tools").replaceChildren(mcpTable.el);
  $("#mcp-q").addEventListener("input", debounce((e) => { mcp.q = e.target.value.trim().toLowerCase(); renderMcp(); }, 120));
  $("#mcp-copy-hint").onclick = () => copyText($("#mcp-hint").textContent, "启动命令已复制");
}

export const PANELS = {
  audit: { title: "审计日志", group: "system", icon: "audit", wide: true, load: loadAudit, bind: bindAudit },
  doctor: { title: "环境自检", group: "system", icon: "doctor", load: null, bind: bindDoctor },
  cleanup: { title: "痕迹清理", group: "system", icon: "cleanup", load: null, bind: bindCleanup },
  config: { title: "配置管理", group: "system", icon: "config", wide: true, load: loadConfig, bind: bindConfig },
  mcp: { title: "MCP 接入", group: "system", icon: "mcp", wide: true, load: loadMcp, bind: bindMcp },
};
