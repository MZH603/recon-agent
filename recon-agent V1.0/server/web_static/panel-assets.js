/* 面板：资产库 / 监控任务。
   资产：五类资产分页 / 排序 / 关键词与严重度筛选 / 一键复制 / CSV·JSON 导出（聚合一次拉全，筛选在前端即时完成）。
   监控：创建 / 启停 / 删除；monitor_status 事件到达时自动刷新。 */
import {
  $, $$, api, apiBlob, debounce, esc, fmtNum, guard, on, post, whenActive,
} from "./core.js";
import {
  badge, confirmBox, dataTable, downloadCsv, downloadText, raw, setLoading, toast,
} from "./components.js";

/* ================= 资产库 ================= */
const TABS = [
  { id: "subdomains", label: "子域" }, { id: "ports", label: "端口面" }, { id: "tech", label: "指纹" },
  { id: "risk_paths", label: "风险路径" }, { id: "api_endpoints", label: "API 端点" },
];
const SEVERITY_CLASS = { High: "bad", Medium: "warn", Low: "acc" };
// 与服务端 _aggregate_assets 的筛选口径一致：整行序列化后做大小写不敏感的子串匹配
const matches = (row, q) => !q || JSON.stringify(row).toLowerCase().includes(q);
const copyable = (value, title) => `<button class="linkish cell-main wrap-any" data-copy="${esc(value)}" title="点击复制">${esc(value)}</button>`;

const COLUMNS = {
  subdomains: [
    { key: "asset", label: "资产", render: (r) => copyable(r.asset) },
    { key: "first", label: "首见" }, { key: "last", label: "末见", defaultDir: "desc" },
    { key: "count", label: "出现次数", render: (r) => `<span class="num">${fmtNum(r.count)}</span>` },
  ],
  ports: [
    { key: "asset", label: "资产", render: (r) => copyable(r.asset) },
    { key: "host", label: "主机", render: (r) => `<span class="cell-dim">${esc(r.host ?? "")}</span>` },
    { key: "port", label: "端口", render: (r) => `<span class="num">${esc(String(r.port ?? ""))}</span>` },
    { key: "first", label: "首见" }, { key: "last", label: "末见", defaultDir: "desc" },
  ],
  tech: [
    { key: "asset", label: "主机", render: (r) => copyable(r.asset) },
    { key: "tech", label: "技术栈", render: (r) => String(r.tech || "").split(";").filter(Boolean).map((t) => badge(t, "acc")).join(" ") },
    { key: "first", label: "首见" }, { key: "last", label: "末见", defaultDir: "desc" },
    { key: "count", label: "次数", render: (r) => `<span class="num">${fmtNum(r.count)}</span>` },
  ],
  risk_paths: [
    { key: "asset", label: "资产 / 路径", render: (r) => `<div>${copyable(r.asset)}</div>${r.target && r.target !== r.asset ? `<div class="cell-dim">${esc(r.target)}</div>` : ""}` },
    { key: "status", label: "状态", render: (r) => esc(String(r.status ?? "—")) },
    { key: "severity", label: "严重度", defaultDir: "desc", render: (r) => badge(r.severity || "—", SEVERITY_CLASS[r.severity] || "") },
    { key: "first", label: "首见" }, { key: "last", label: "末见" },
    { key: "count", label: "次数", render: (r) => `<span class="num">${fmtNum(r.count)}</span>` },
  ],
  api_endpoints: [
    { key: "asset", label: "路径", render: (r) => copyable(r.asset) },
    { key: "first", label: "首见" }, { key: "last", label: "末见", defaultDir: "desc" },
    { key: "count", label: "次数", render: (r) => `<span class="num">${fmtNum(r.count)}</span>` },
  ],
};

const ast = { data: null, tab: "subdomains", q: "", severity: "", table: null };

function currentRows() {
  const all = (ast.data && ast.data[ast.tab]) || [];
  return all.filter((r) => matches(r, ast.q) && (!ast.severity || r.severity === ast.severity));
}

function renderAssets() {
  if (!ast.table) return;
  ast.table.update({ rows: currentRows(), columns: COLUMNS[ast.tab] });
  const total = TABS.reduce((n, t) => n + (((ast.data || {})[t.id] || []).length), 0);
  $("#assets-meta").textContent = ast.data ? `聚合 ${ast.data.sources} 份报告 · 共 ${fmtNum(total)} 条资产` : "";
  // 标签计数 = 关键词命中数（各标签页统一口径），就地更新
  $$("#assets-tabs .tab").forEach((tab) => {
    const n = tab.querySelector(".chip-n");
    const rows = (ast.data || {})[tab.dataset.t] || [];
    if (n) n.textContent = fmtNum(ast.q ? rows.filter((r) => matches(r, ast.q)).length : rows.length);
    tab.classList.toggle("active", tab.dataset.t === ast.tab);
    tab.setAttribute("aria-selected", String(tab.dataset.t === ast.tab));
  });
  $("#assets-severity").hidden = ast.tab !== "risk_paths";
}

async function loadAssets() {
  const d = await guard(api("/api/assets"));
  if (!d || !d.ok) return;
  ast.data = d;
  renderAssets();
}

function bindAssets() {
  ast.table = dataTable({ columns: COLUMNS.subdomains, pageSize: 20, sortKey: "last", sortDir: "desc", emptyText: "暂无该类资产（完成扫描后自动聚合）" });
  $("#assets-table").replaceChildren(ast.table.el);
  $("#assets-tabs").innerHTML = TABS.map((t) =>
    `<button class="tab" role="tab" data-t="${t.id}">${t.label} <span class="chip-n">0</span></button>`).join("");
  $("#assets-tabs").addEventListener("click", (e) => {
    const tab = e.target.closest(".tab");
    if (!tab) return;
    ast.tab = tab.dataset.t;
    ast.severity = "";
    $("#assets-severity").value = "";
    renderAssets();
  });
  $("#assets-q").addEventListener("input", debounce((e) => { ast.q = e.target.value.toLowerCase(); renderAssets(); }, 150));
  $("#assets-q").addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); ast.q = e.target.value.toLowerCase(); renderAssets(); } });
  $("#assets-severity").addEventListener("change", (e) => { ast.severity = e.target.value; renderAssets(); });
  $("#assets-refresh").onclick = loadAssets;
  $("#assets-export").onclick = async () => {
    try { downloadCsv(await (await apiBlob("/api/assets/export.csv")).text(), `recon-assets-${Date.now()}.csv`); }
    catch (err) { toast(err.message || "导出失败", "err"); }
  };
  $("#assets-export-json").onclick = () => {
    const rows = currentRows();
    if (!rows.length) return toast("当前筛选下没有资产", "warn");
    downloadText(JSON.stringify(rows, null, 2), `recon-assets-${ast.tab}-${Date.now()}.json`, "application/json");
  };
  on("scan_status", whenActive(["assets"], loadAssets));   // 新报告落盘后资产自动更新
}

/* ================= 监控任务 ================= */
const MONITOR_COLUMNS = [
  { key: "target", label: "目标", render: (m) => `<div class="cell-main wrap-any">${esc(m.target)}</div>` },
  { key: "interval_h", label: "间隔", render: (m) => `<span class="num">${esc(String(m.interval_h))}h</span>` },
  { key: "enabled", label: "状态", render: (m) => raw(badge(m.enabled ? "启用" : "停用", m.enabled ? "ok" : "")) },
  { key: "last_run", label: "上次运行", defaultDir: "desc",
    render: (m) => (m.last_run ? `<span class="mono nowrap">${esc(m.last_run)}</span><div class="cell-dim">${esc(m.last_status || "")}</div>` : '<span class="faint">尚未运行</span>') },
  { key: "last_diff", label: "最近 diff", sortable: false,
    render: (m) => (m.last_diff ? `<a href="#/reports?view=${encodeURIComponent(m.last_diff)}" title="查看增量对比">${esc(m.last_diff)}</a>` : '<span class="faint">—</span>') },
  { key: "runs", label: "轮次", render: (m) => `<span class="num">${fmtNum(m.runs || 0)}</span>` },
];
let monitorTable = null;
let monitors = [];

function renderMonitors() {
  if (monitorTable) monitorTable.update({ rows: monitors });
}

async function loadMonitors() {
  const [d, intel] = await Promise.all([guard(api("/api/monitors"), { quiet: true }), guard(api("/api/intel"), { quiet: true })]);
  if (d && d.ok) { monitors = d.monitors || []; renderMonitors(); }
  if (intel && intel.ok) {
    $("#monitors-notify").innerHTML = `<div class="row mb-8">Webhook 通知 ${raw(badge(intel.webhook_url ? "已配置" : "未配置", intel.webhook_url ? "ok" : ""))}</div>` +
      `<div class="callout">每轮完成后自动对比最近两份同目标报告并生成 diff；配置了 <span class="mono">NOTIFY_WEBHOOK_URL</span> 时推送结果。监控定义保存在 <span class="mono">reports/monitors.json</span>，服务重启后自动恢复调度。</div>`;
  }
}

async function toggleMonitor(m) {
  const r = await post(`/api/monitors/${encodeURIComponent(m.monitor_id)}/toggle`, { enabled: !m.enabled });
  toast(r.ok ? `${m.target} 已${!m.enabled ? "启用" : "停用"}` : (r.error || "操作失败"), r.ok ? "ok" : "err");
  await loadMonitors();
}

async function deleteMonitor(m) {
  if (!(await confirmBox({ title: "删除监控", danger: true, okText: "删除",
    text: `删除 ${m.target} 的监控任务？定时扫描随即停止，已产出的报告保留。` }))) return;
  const r = await post(`/api/monitors/${encodeURIComponent(m.monitor_id)}/delete`);
  toast(r.message || r.error || "操作失败", r.ok ? "ok" : "err");
  await loadMonitors();
}

function bindMonitors() {
  monitorTable = dataTable({
    columns: MONITOR_COLUMNS, pageSize: 20, sortKey: "enabled",
    rowAttrs: (m) => ` data-mid="${esc(m.monitor_id)}"`,
    emptyText: "暂无监控（创建后按间隔自动执行 L1 并 diff）",
  });
  // 操作列：跟随行渲染（行内按钮用 data-act 委托）
  const actionsCol = { key: "_ops", label: "操作", sortable: false, render: (m) =>
    `<button class="btn sm" data-act="toggle">${m.enabled ? "停用" : "启用"}</button> <button class="btn sm danger" data-act="delete">删除</button>` };
  monitorTable.update({ columns: [...MONITOR_COLUMNS, actionsCol] });
  $("#monitor-list").replaceChildren(monitorTable.el);
  monitorTable.el.addEventListener("click", (e) => {
    const btn = e.target.closest("[data-act]");
    if (!btn) return;
    const m = monitors.find((x) => x.monitor_id === btn.closest("tr").dataset.mid);
    if (!m) return;
    if (btn.dataset.act === "toggle") toggleMonitor(m);
    else deleteMonitor(m);
  });
  $("#monitor-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const form = e.target;
    const status = form.querySelector('[role="status"]');
    const target = form.elements.target.value.trim();
    if (!target) { toast("请填写目标域名", "warn"); form.elements.target.focus(); return; }
    const interval = Number(form.elements.interval_h.value);
    if (!Number.isInteger(interval) || interval < 6) {
      status.textContent = "间隔必须是不小于 6 的整数（HARD 下限 6 小时）";
      toast("间隔必须是不小于 6 的整数小时", "warn");
      return;
    }
    status.textContent = "";
    const restore = setLoading(form.querySelector('button[type="submit"]'), "创建中…");
    try {
      const r = await post("/api/monitors/add", { target, interval_h: interval });
      restore();
      toast(r.message || r.error || "创建失败", r.ok ? "ok" : "err");
      if (r.ok) { form.elements.target.value = ""; await loadMonitors(); }
    } catch (err) {
      restore();
      if (err.code !== 401) toast(err.message, "err");
    }
  });
  $("#monitors-refresh").onclick = loadMonitors;
  on("monitor_status", whenActive(["monitors"], loadMonitors));
}

export const PANELS = {
  assets: { title: "资产库", group: "data", icon: "assets", wide: true, load: loadAssets, bind: bindAssets },
  monitors: { title: "监控任务", group: "scan", icon: "monitors", load: loadMonitors, bind: bindMonitors },
};
