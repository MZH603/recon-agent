/* 面板：总览（仪表盘）。对标 ARTEX 仪表盘的「总览 / 活动流」：
   指标卡 + 资产趋势 + 扫描级别分布 + 实时活动 + 进行中的任务 / 会话 + HARD 参数只读展示。
   数据源 /api/state 与全局日志缓冲；任务 / 会话状态事件到达时自动刷新，运行时长本地每秒走字。 */
import {
  $, $$, api, debounce, elapsedSec, esc, fmtDuration, fmtNum, getActivePanel, guard, latestStage, logs, on, whenActive,
} from "./core.js";
import { barChart, donutChart } from "./charts.js";
import { goto, openActivityStream, openTaskDetail } from "./actions.js";
import {
  badge, createLogFeed, emptyState, icon, kindBadge, levelPips, raw, skeleton, statusBadge,
} from "./components.js";

const TREND_SERIES = [
  { key: "subdomains", label: "子域", color: "var(--s1)" },
  { key: "ports", label: "端口", color: "var(--s2)" },
  { key: "tech_cards", label: "指纹", color: "var(--s3)" },
  { key: "risk_paths", label: "风险路径", color: "var(--s4)" },
];
const LEVEL_PARTS = [
  { level: 1, label: "L1", color: "var(--accent)" },
  { level: 2, label: "L2", color: "var(--warn)" },
  { level: 3, label: "L3", color: "var(--danger)" },
];
const QUICK = [
  ["scan", "scan", "级联扫描", "L1 → L3 · 三级门控"],
  ["pipeline", "pipeline", "快速 L1", "无 LLM · 确定性流水线"],
  ["orchestrate", "orchestrate", "编排扫描", "自选工具 · 预设模板"],
  ["session", "session", "LLM 会话", "LangGraph 受控采集"],
  ["console", "console", "工具调用台", "单工具调用 · 调用历史"],
  ["reports", "reports", "报告中心", "搜索 · AI 解读 · 增量对比"],
  ["assets", "assets", "资产库", "五类资产 · 导出"],
  ["doctor", "doctor", "环境自检", "工具 / 网络 / Key / 审计链"],
];
// 生效参数：[接口字段, 中文名, 是否为硬上限]
const SETTING_ROWS = [
  ["model_name", "模型"], ["model_provider", "模型提供商"],
  ["max_cost_per_task", "单任务费用上限 (USD)"],
  ["multi_agent_enabled", "多 agent 并发"], ["agent_pool_default", "agent 池默认并发"], ["agent_pool_hard", "agent 池绝对上限", true],
  ["multi_agent_max_inflight", "全局在途调用上限", true],
  ["max_concurrency", "并发数"], ["max_concurrency_hard", "并发绝对上限", true],
  ["request_delay_range", "L1/L2 请求间隔（秒）"],
  ["l3_concurrency", "L3 并发"], ["l3_concurrency_hard", "L3 并发绝对上限", true],
  ["lab_mode", "实验模式"],
];

const ov = { startedAt: 0, scans: [], trend: [], hidden: new Set(), loading: false };

/* ================= 指标卡 ================= */
const statCard = ({ label, value, sub = "", href = "", cls = "" }) =>
  `<${href ? "a" : "div"} class="stat-card"${href ? ` href="${href}"` : ""}>` +
  `<span class="stat-label">${esc(label)}</span><span class="stat-value ${cls}">${value}</span>` +
  (sub ? `<span class="stat-sub">${sub}</span>` : "") + (href ? "</a>" : "</div>");

function renderStats(d) {
  const running = d.active_scans.length;
  const chain = d.audit_chain || {};
  const anon = !!d.anonymity_enabled;
  $("#ov-stats").innerHTML = [
    statCard({ label: "版本", value: esc(d.version || "—"), sub: "本地控制台 · 仅 127.0.0.1" }),
    statCard({ label: "运行时长", value: '<span id="ov-uptime">—</span>', sub: "服务进程" }),
    statCard({ label: "审计链", href: "#/audit", cls: chain.ok ? "ok" : "err", value: chain.ok ? "完整" : "校验未通过",
      sub: `${fmtNum(chain.count)} 条记录` }),
    statCard({ label: "报告", href: "#/reports", value: esc(fmtNum(d.reports_count)), sub: "Markdown / JSON / CSV" }),
    statCard({ label: "进行中任务", href: "#/tasks", cls: running ? "warn" : "", value: esc(fmtNum(running)),
      sub: `活动会话 ${d.sessions.length} 个` }),
    statCard({ label: "匿名出口", href: "#/anonymity", cls: anon ? "ok" : "", value: anon ? "已启用" : "未启用",
      sub: anon ? "流量经代理出站" : "本机 IP 直连" }),
  ].join("");
}

/* ================= 图表 ================= */
/** 报告名 <target>_<YYYYmmdd>_<HHMMSS><mmm> → 「MM-DD HH:MM」。 */
function trendLabel(name) {
  const m = String(name).match(/(\d{4})(\d{2})(\d{2})_(\d{2})(\d{2})(\d{2})\d{3}$/);
  return m ? `${m[2]}-${m[3]} ${m[4]}:${m[5]}` : String(name).slice(-10);
}

function renderTrend() {
  const box = $("#ov-chart");
  if (!ov.trend.length) {
    box.classList.remove("scroll");
    box.innerHTML = emptyState("暂无报告数据（完成一次扫描后生成资产趋势）", "reports");
    return;
  }
  const rows = ov.trend.map((t) => ({ label: trendLabel(t.name), title: `${t.name} · L${t.level ?? "—"}`, values: t }));
  const shown = TREND_SERIES.filter((s) => !ov.hidden.has(s.key));
  box.classList.add("scroll");
  box.innerHTML = (shown.length
    ? barChart({ rows, series: shown })
    : '<div class="chart-empty muted">已隐藏全部系列，点击图例恢复</div>') +
    `<div class="chart-legend">${TREND_SERIES.map((s) => `<button class="legend-item${ov.hidden.has(s.key) ? " off" : ""}"` +
      ` data-series="${s.key}" aria-pressed="${!ov.hidden.has(s.key)}"><span class="legend-swatch" style="background:${s.color}"></span>${esc(s.label)}</button>`).join("")}` +
    '<span class="faint">纵轴按最近 10 份报告归一</span></div>';
}

function renderLevels(stats) {
  const dist = stats.level_distribution || {};
  const parts = LEVEL_PARTS.map((p) => ({ ...p, value: Number(dist[p.level]) || 0 }));
  const total = parts.reduce((n, p) => n + p.value, 0);
  $("#ov-levels").innerHTML = total
    ? `<div class="donut-row">${donutChart(parts, { center: fmtNum(total), sub: "份报告" })}` +
      `<div class="chart-legend">${parts.map((p) => `<span class="legend-item static"><span class="legend-swatch" style="background:${p.color}"></span>` +
        `${esc(p.label)} ${esc(fmtNum(p.value))}</span>`).join("")}</div></div>`
    : emptyState("暂无扫描级别数据", "scan");
}

// 悬停提示：内容按纯文本写入（报告名来自目标站点，不可当 HTML 渲染）
let tipEl = null;
function moveTip(e) {
  const target = e.target.closest("[data-tip]");
  if (!target) { hideTip(); return; }
  if (!tipEl) { tipEl = document.createElement("div"); tipEl.className = "chart-tip"; document.body.appendChild(tipEl); }
  tipEl.textContent = target.dataset.tip;
  tipEl.hidden = false;
  const w = tipEl.offsetWidth, h = tipEl.offsetHeight, pad = 12;
  const x = e.clientX + pad + w > window.innerWidth - 8 ? e.clientX - w - pad : e.clientX + pad;
  const y = e.clientY + pad + h > window.innerHeight - 8 ? e.clientY - h - pad : e.clientY + pad;
  tipEl.style.left = `${Math.max(8, x)}px`;
  tipEl.style.top = `${Math.max(8, y)}px`;
}
function hideTip() { if (tipEl) tipEl.hidden = true; }

/* ================= 任务 / 会话列表 ================= */
function renderScans() {
  const box = $("#ov-scans");
  if (!ov.scans.length) {
    box.innerHTML = emptyState("暂无进行中的任务", "tasks", '<a class="btn sm primary" href="#/scan">新建扫描</a>');
    return;
  }
  box.innerHTML = `<div class="timeline">${ov.scans.map((s) => `<a class="tl-item" href="#/tasks" data-scan="${esc(s.scan_id)}" title="查看任务详情">` +
    `${kindBadge(s.kind)}<span class="cell-main">${esc(s.target)}</span>${raw(levelPips(s.level, s.gate_level))}` +
    `<span class="tl-text muted">${esc(latestStage(logs.all(), s.scan_id))}</span>` +
    `<span class="spacer"></span><span class="mono muted" data-start="${esc(s.started)}">${esc(fmtDuration(elapsedSec(s.started) ?? 0))}</span>` +
    `${statusBadge(s.status)}</a>`).join("")}</div>`;
}

function renderSessions(sessions) {
  const box = $("#ov-sessions");
  if (!sessions.length) {
    box.innerHTML = emptyState("暂无会话", "session", '<a class="btn sm primary" href="#/session">开始 LLM 会话</a>');
    return;
  }
  box.innerHTML = `<div class="timeline">${sessions.map((s) => `<a class="tl-item" href="#/session" data-session="${esc(s.session_id)}" title="打开会话">` +
    `<span class="cell-main">${esc(s.target)}</span><span class="tl-text muted">${esc(s.started || "")}</span>` +
    `<span class="spacer"></span>${raw(badge(s.status_label || s.status || "—", s.status === "running" ? "warn" : s.status === "error" ? "bad" : ""))}</a>`).join("")}</div>`;
}

const fmtSetting = (v) => (Array.isArray(v) ? v.join(" ~ ") : typeof v === "boolean" ? (v ? "开" : "关") : String(v ?? "—"));

function renderSettings(summary) {
  $("#ov-settings").innerHTML = SETTING_ROWS.map(([key, label, hard]) => {
    const value = summary[key];
    const text = key === "lab_mode" && value ? badge("开 · 仅限自有实验目标", "warn") : esc(fmtSetting(value));
    const tag = hard ? badge("HARD", "warn", "绝对上限：超出自动修正，控制台不可修改") : "";
    return `<div class="kv"><b>${esc(label)}${tag}</b><span>${text}</span></div>`;
  }).join("");
}

/* ================= 加载 ================= */
async function loadOverview() {
  if (ov.loading) return;
  ov.loading = true;
  const d = await guard(api("/api/state"), { quiet: true });
  ov.loading = false;
  if (!d || !d.ok || getActivePanel() !== "overview") return;
  ov.startedAt = Date.now() - (Number(d.uptime_s) || 0) * 1000;
  ov.scans = d.active_scans || [];
  ov.trend = (d.stats && d.stats.trend) || [];
  renderStats(d);
  renderTrend();
  renderLevels(d.stats || {});
  renderScans();
  renderSessions(d.sessions || []);
  renderSettings(d.settings_summary || {});
  $("#ov-anon").innerHTML = `<div class="callout ${d.anonymity_enabled ? "ok" : ""}">${d.anonymity_enabled
    ? "<strong>匿名层已启用</strong>：流量经代理出口发出。"
    : "匿名层未启用：请求从本机出口直接发出。"}<a href="#/anonymity">查看出口 →</a></div>`;
  tick();
}

/** 运行时长与进行中任务的已运行时间：本地每秒走字，不依赖服务端轮询。 */
function tick() {
  const up = $("#ov-uptime");
  if (up && ov.startedAt) up.textContent = fmtDuration((Date.now() - ov.startedAt) / 1000);
  $$("#ov-scans [data-start]").forEach((el) => {
    const sec = elapsedSec(el.dataset.start);
    if (sec != null) el.textContent = fmtDuration(sec);
  });
}

const refresh = whenActive(["overview"], loadOverview, 200);

function bindOverview() {
  $("#ov-stats").innerHTML = Array.from({ length: 6 }, () => `<div class="stat-card">${skeleton(2)}</div>`).join("");
  $("#ov-quick").innerHTML = QUICK.map(([panel, ico, label, sub]) =>
    `<a class="quick" href="#/${panel}">${icon(ico, 16)}<span>${esc(label)}</span><small>${esc(sub)}</small></a>`).join("");
  $("#ov-activity").title = "全部任务与服务的实时日志";
  createLogFeed($("#ov-activity"), {
    limit: 60,
    onSource: (src) => (src.scanId ? openTaskDetail(src.scanId) : goto("session", { s: src.sessionId })),
  });
  $("#ov-open-log").onclick = () => openActivityStream();

  $("#ov-chart").addEventListener("pointermove", moveTip);
  $("#ov-chart").addEventListener("pointerleave", hideTip);
  $("#ov-chart").addEventListener("click", (e) => {
    const btn = e.target.closest("[data-series]");
    if (!btn) return;
    const key = btn.dataset.series;
    if (ov.hidden.has(key)) ov.hidden.delete(key); else ov.hidden.add(key);
    renderTrend();
  });
  // 列表行直接调用动作（重复点击同一行时 hash 不变，不会触发 hashchange）
  $("#ov-scans").addEventListener("click", (e) => {
    const row = e.target.closest("[data-scan]");
    if (row) { e.preventDefault(); openTaskDetail(row.dataset.scan); }
  });
  $("#ov-sessions").addEventListener("click", (e) => {
    const row = e.target.closest("[data-session]");
    if (row) { e.preventDefault(); goto("session", { s: row.dataset.session }); }
  });

  on("scan_status", refresh);
  on("session_status", refresh);
  on("monitor_status", refresh);
  // 阶段文案来自 section 级日志：有新日志时只重绘任务列表
  on("log", debounce(() => { if (getActivePanel() === "overview" && ov.scans.length) renderScans(); }, 400));
  setInterval(tick, 1000);
}

export const PANELS = {
  overview: { title: "总览", group: "workbench", icon: "overview", load: loadOverview, bind: bindOverview },
};
