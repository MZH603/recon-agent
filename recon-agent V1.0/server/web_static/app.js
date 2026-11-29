/* recon-agent Web 控制台 — 原生 JS 单页应用（无构建/无 CDN）
   鉴权：token 存 sessionStorage；WS 接收日志流/门控提示/扫描与会话事件。 */
(() => {
"use strict";

const TOKEN_KEY = "recon_web_token";
const WEB_TOKEN_HEADER = "X-Recon-Token";
let token = sessionStorage.getItem(TOKEN_KEY) || "";
let ws = null, wsRetry = null, wsAlive = false;
let currentSession = null;
let sessionPoll = null;
const gateQueue = [];
let gateActive = null;
const consoleLines = [];

/* ---------- 基础工具 ---------- */
const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));
const esc = (s) => String(s ?? "").replace(/[&<>"']/g,
  (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

function toast(msg, isErr = false) {
  const t = $("#toast");
  t.textContent = msg;
  t.classList.toggle("err", isErr);
  t.classList.remove("hidden");
  clearTimeout(t._timer);
  t._timer = setTimeout(() => t.classList.add("hidden"), 4200);
}

function confirmBox(title, text, danger = true) {
  return new Promise((resolve) => {
    $("#confirm-title").textContent = title;
    $("#confirm-text").textContent = text;
    const modal = $("#confirm-modal");
    modal.classList.remove("hidden");
    const done = (v) => { modal.classList.add("hidden"); resolve(v); cleanup(); };
    const yes = () => done(true), no = () => done(false);
    const cleanup = () => {
      $("#confirm-yes").removeEventListener("click", yes);
      $("#confirm-no").removeEventListener("click", no);
    };
    $("#confirm-yes").onclick = yes;
    $("#confirm-no").onclick = no;
  });
}

async function api(path, opts = {}) {
  const headers = Object.assign({}, opts.headers || {});
  headers[WEB_TOKEN_HEADER] = token;
  if (opts.body && !headers["Content-Type"]) headers["Content-Type"] = "application/json";
  const resp = await fetch(path, { ...opts, headers });
  if (resp.status === 401) { showTokenGate("令牌无效或已变更"); throw new Error("401"); }
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok && !data.error) data.error = `HTTP ${resp.status}`;
  return data;
}

const post = (path, body) => api(path, { method: "POST", body: JSON.stringify(body || {}) });

/* ---------- 令牌门 ---------- */
function showTokenGate(reason = "") {
  let gate = $("#token-gate");
  if (!gate) {
    gate = document.createElement("div");
    gate.id = "token-gate";
    gate.innerHTML = `
      <h1><span class="brand-mark"></span> RECON-AGENT 控制台</h1>
      <p>本地服务已就绪（127.0.0.1）。请输入访问令牌（终端启动日志中打印）。</p>
      <input id="token-input" placeholder="token_urlsafe 令牌" autocomplete="off">
      <p id="token-err" style="color:var(--danger)">${esc(reason)}</p>`;
    document.body.appendChild(gate);
    $("#token-input").addEventListener("keydown", (e) => {
      if (e.key === "Enter") submitToken();
    });
  } else {
    $("#token-err").textContent = reason;
  }
  gate.classList.remove("hidden");
  $("#token-input").focus();
}

async function submitToken() {
  const value = $("#token-input").value.trim();
  if (!value) return;
  sessionStorage.setItem(TOKEN_KEY, value);
  token = value;
  const state = await api("/api/state").catch(() => null);
  if (state && state.ok) {
    $("#token-gate").remove();
    connectWS();
    route(); // 重新加载当前面板
    toast("已连接");
  } else {
    $("#token-err").textContent = "令牌校验失败";
  }
}

/* ---------- WebSocket ---------- */
function connectWS() {
  if (ws) { try { ws.close(); } catch (e) {} }
  const proto = location.protocol === "https:" ? "wss" : "ws";
  ws = new WebSocket(`${proto}://${location.host}/ws?token=${encodeURIComponent(token)}`);
  ws.onopen = () => { wsAlive = true; setWsUI(true); };
  ws.onclose = () => { wsAlive = false; setWsUI(false); scheduleReconnect(); };
  ws.onerror = () => { try { ws.close(); } catch (e) {} };
  ws.onmessage = (e) => {
    let m; try { m = JSON.parse(e.data); } catch (err) { return; }
    handleWS(m);
  };
}

function scheduleReconnect() {
  clearTimeout(wsRetry);
  wsRetry = setTimeout(() => { if (token) connectWS(); }, 3000);
}

function setWsUI(on) {
  $("#ws-dot").className = `dot ${on ? "dot-on" : "dot-off"}`;
  $("#ws-label").textContent = on ? "实时连接" : "连接断开（重试中）";
}

function wsSend(obj) { if (ws && wsAlive) ws.send(JSON.stringify(obj)); }

function handleWS(m) {
  switch (m.type) {
    case "log": appendConsole(m); break;
    case "gate_prompt": enqueueGate(m); break;
    case "scan_status": onScanStatus(m.scan); break;
    case "session_status": onSessionStatus(m.session); break;
    case "session_event": onSessionEvent(m); break;
    case "session_closed": onSessionClosed(m); break;
    case "pong": break;
  }
}

/* ---------- 实时控制台 ---------- */
function appendConsole(entry) {
  const feed = $("#console-feed");
  if (!feed) return;
  const div = document.createElement("div");
  div.innerHTML = `<span class="ts">${esc(entry.ts)}</span>` +
    `<span class="lv-${esc(entry.level)}">${esc(entry.text)}</span>`;
  feed.appendChild(div);
  consoleLines.push(entry);
  while (consoleLines.length > 400) { consoleLines.shift(); feed.removeChild(feed.firstChild); }
  const nearBottom = feed.scrollHeight - feed.scrollTop - feed.clientHeight < 60;
  if (nearBottom) feed.scrollTop = feed.scrollHeight;
}

/* ---------- 门控确认弹窗（HARD：逐字输入） ---------- */
function enqueueGate(msg) {
  gateQueue.push(msg);
  nextGate();
}

function nextGate() {
  if (gateActive || !gateQueue.length) return;
  gateActive = gateQueue.shift();
  $("#gate-prompt").textContent = gateActive.prompt || "(提示内容缺失)";
  $("#gate-answer").value = "";
  $("#gate-modal").classList.remove("hidden");
  $("#gate-answer").focus();
}

function answerGate(value) {
  if (!gateActive) return;
  wsSend({ type: "gate_answer", request_id: gateActive.request_id, value });
  gateActive = null;
  $("#gate-modal").classList.add("hidden");
  setGateBadge("");
  nextGate();
}

function setGateBadge(text) {
  const b = $("#gate-badge");
  if (text) { b.textContent = text; b.className = "badge warn"; b.classList.remove("hidden"); }
  else b.classList.add("hidden");
}

/* ---------- 路由 ---------- */
const PANEL_TITLES = {
  overview: "总览", scan: "级联扫描", pipeline: "快速 L1", session: "LLM 会话",
  reports: "报告中心", tools: "工具目录", audit: "审计日志", doctor: "环境自检",
  cleanup: "痕迹清理", config: "配置管理", mcp: "MCP 接入",
  orchestrate: "编排扫描", console: "工具调用台", assets: "资产库",
  monitors: "监控任务", model: "模型接入", intel: "情报源",
};

function route() {
  const name = (location.hash || "#/overview").replace(/^#\//, "") || "overview";
  const panel = $(`.panel[data-panel="${name}"]`);
  if (!panel) { location.hash = "#/overview"; return; }
  $$(".panel").forEach((p) => p.classList.remove("active"));
  panel.classList.add("active");
  $$("#nav a").forEach((a) => a.classList.toggle("active", a.dataset.nav === name));
  $("#panel-title").textContent = PANEL_TITLES[name] || name;
  const loaders = {
    overview: loadOverview, scan: loadScans, pipeline: loadScans,
    session: loadSessionPanel, reports: loadReports, tools: loadTools,
    audit: loadAudit, cleanup: null, config: loadConfig, mcp: loadMcp,
    orchestrate: loadOrchestrate, console: loadConsole, assets: loadAssets,
    monitors: loadMonitors, model: loadModel, intel: loadIntel,
  };
  if (loaders[name]) loaders[name]();
}

/* ---------- 总览 ---------- */
async function loadOverview() {
  const d = await api("/api/state");
  if (!d.ok) return;
  $("#ov-version").textContent = `v${d.version}`;
  const min = Math.floor(d.uptime_s / 60);
  $("#ov-uptime").textContent = min > 0 ? `${min}m ${d.uptime_s % 60}s` : `${d.uptime_s}s`;
  const audit = d.audit_chain;
  $("#ov-audit").textContent = audit.ok ? "完整 ✓" : "已损坏 ✗";
  $("#ov-audit").style.color = audit.ok ? "var(--ok)" : "var(--danger)";
  $("#ov-audit-sub").textContent = `${audit.count} 条记录 · ${audit.message}`;
  $("#ov-reports").textContent = d.reports_count;
  $("#ov-settings").innerHTML = Object.entries(d.settings_summary).map(([k, v]) =>
    `<div class="kv"><b>${esc(k)}</b><span>${esc(String(v))}</span></div>`).join("");
  renderScanRows($("#ov-scans"), d.active_scans.length ? d.active_scans : [], true);
  renderSessionList($("#ov-sessions"), d.sessions);
  if (d.stats) $("#ov-chart").innerHTML = trendChart(d.stats.trend || []);
}

/* ---------- 扫描 ---------- */
function statusBadge(status) {
  const map = { running: ["warn", "运行中"], done: ["ok", "已完成"],
    failed: ["bad", "失败"], cancelled: ["bad", "已取消"], error: ["bad", "异常"] };
  const [cls, label] = map[status] || ["", status];
  return `<span class="badge ${cls}">${esc(label)}</span>`;
}

function renderScanRows(container, scans, compact = false) {
  if (!scans.length) { container.innerHTML = `<div class="empty">暂无</div>`; return; }
  const rows = scans.map((s) => {
    const actions = s.status === "running" && s.kind === "cascade"
      ? `<button class="btn" data-abort="${s.scan_id}">优雅中止</button>
         <button class="btn danger" data-cancel="${s.scan_id}">强制取消</button>` : "";
    const reports = (s.reports || []).map((r) =>
      `<a href="#/reports" data-report="${esc(r)}" style="color:var(--accent)">${esc(r)}</a>`).join(" ");
    return `<tr>
      <td><span class="badge acc">${esc(s.kind === "pipeline" ? "L1流水线" : "级联")}</span></td>
      <td>${esc(s.target)}</td>
      <td>L${esc(s.level)}</td>
      <td>${statusBadge(s.status)}${s.gate_level ? ` <span class="muted">L${esc(s.gate_level)}</span>` : ""}</td>
      <td class="muted">${esc(s.started)}${s.finished ? " → " + esc(s.finished) : ""}</td>
      ${compact ? "" : `<td>${reports}</td><td>${actions}</td>`}
    </tr>`;
  }).join("");
  container.innerHTML = `<table class="grid"><thead><tr>
      <th>类型</th><th>目标</th><th>级别</th><th>状态</th><th>时间</th>
      ${compact ? "" : "<th>报告</th><th>操作</th>"}</tr></thead><tbody>${rows}</tbody></table>`;
  $$("button[data-abort]", container).forEach((b) => b.onclick = async () => {
    const r = await post(`/api/scan/${b.dataset.abort}/abort`);
    toast(r.ok ? r.message : r.error, !r.ok); loadScans();
  });
  $$("button[data-cancel]", container).forEach((b) => b.onclick = async () => {
    if (!(await confirmBox("强制取消", "取消将不产出报告（状态文件保留可续跑）。确认？"))) return;
    const r = await post(`/api/scan/${b.dataset.cancel}/cancel`);
    toast(r.ok ? r.message : r.error, !r.ok); loadScans();
  });
}

async function loadScans() {
  const d = await api("/api/scans");
  if (!d.ok) return;
  renderScanRows($("#scan-list"), d.scans.filter((s) => s.kind === "cascade"));
  renderScanRows($("#orchestrate-list"), d.scans.filter((s) => s.kind === "custom"));
  renderScanRows($("#pipeline-list"), d.scans.filter((s) => s.kind === "pipeline"));
}

function onScanStatus(scan) {
  loadScans().catch(() => {});
  if (scan.status !== "running") toast(`扫描 ${scan.target} ${scan.status === "done" ? "完成" : "结束（" + scan.status + "）"}`);
}

async function startScan(formEl, mode) {
  const f = new FormData(formEl);
  const body = {
    target: f.get("target").trim(), mode,
    authorized: f.get("authorized") === "on",
    note: f.get("note") || "",
  };
  if (mode === "cascade") {
    body.level = parseInt(f.get("level"), 10);
    body.agents = f.get("agents") ? parseInt(f.get("agents"), 10) : null;
    body.auto_confirm = f.get("auto_confirm") === "on";
    body.serial = f.get("serial") === "on";
  } else {
    body.output_format = f.get("output_format");
    if (f.get("diff_path")) body.diff_path = f.get("diff_path");
  }
  const r = await post("/api/scan/start", body);
  if (!r.ok) { toast(r.error, true); return; }
  toast(`已启动：${r.scan.target}`);
  location.hash = mode === "pipeline" ? "#/pipeline" : "#/scan";
  loadScans();
}

/* ---------- 会话 ---------- */
async function startSession(formEl) {
  const f = new FormData(formEl);
  const r = await post("/api/session/start", {
    target: f.get("target").trim(),
    model: f.get("model") || null,
    resume_id: f.get("resume_id") || null,
  });
  if (!r.ok) { toast(r.error, true); return; }
  currentSession = r.session.session_id;
  $("#session-work").hidden = false;
  $("#chat-feed").innerHTML = "";
  renderSession(r.session);
  toast(`会话已建立：${r.session.target}`);
  clearInterval(sessionPoll);
  sessionPoll = setInterval(pollSession, 5000);
}

async function pollSession() {
  if (!currentSession) return;
  const d = await api(`/api/session/${currentSession}/state`).catch(() => null);
  if (d && d.ok) renderSession(d.session);
}

function renderSession(s) {
  if (!s || s.session_id !== currentSession) return;
  $("#session-target").textContent = s.target;
  const badge = $("#session-status");
  badge.textContent = s.status_label || s.status;
  badge.className = "badge " +
    (s.status === "running" ? "warn" : s.status === "idle" ? "acc" : "ok");
  const st = s.state || {};
  const usage = [];
  if (st.session_used_tokens != null) usage.push(`tokens ${st.session_used_tokens}`);
  if (st.session_used_cost != null) usage.push(`cost $${st.session_used_cost}`);
  if (st.decisions != null) usage.push(`decisions ${st.decisions}/actions ${st.actions}`);
  $("#session-usage").textContent = usage.join(" · ");
  renderMessages(st);
  renderPending(st);
}

function renderMessages(st) {
  const feed = $("#chat-feed");
  const messages = Array.isArray(st.messages) ? st.messages : [];
  const sig = JSON.stringify(messages).slice(0, 2000) + (st.answer || "");
  if (feed._sig === sig) return;
  feed._sig = sig;
  feed.innerHTML = "";
  for (const m of messages) {
    const div = document.createElement("div");
    if (typeof m === "string") { div.className = "chat-msg assistant"; div.textContent = m; }
    else {
      const role = m.role || "assistant";
      div.className = `chat-msg ${role === "user" ? "user" : "assistant"}`;
      div.textContent = typeof m.content === "string" ? m.content : JSON.stringify(m.content ?? m);
    }
    feed.appendChild(div);
  }
  if (st.answer) {
    const div = document.createElement("div");
    div.className = "chat-msg assistant";
    div.textContent = st.answer;
    feed.appendChild(div);
  }
  feed.scrollTop = feed.scrollHeight;
}

function renderPending(st) {
  const box = $("#chat-pending");
  const pending = st && st.pending;
  if (!pending) { box.innerHTML = ""; return; }
  box.innerHTML = `<div class="chat-pending-card">
    <div class="q">⏸ 等待输入（${esc(pending.kind || "")}）：${esc(pending.question || "")}</div>
    ${pending.options ? `<div class="muted">可选：${esc(String(pending.options))}</div>` : ""}
  </div>`;
}

function onSessionEvent(m) {
  if (m.session_id !== currentSession) return;
  const feed = $("#chat-feed");
  const div = document.createElement("div");
  const ev = m.event || {};
  const kind = ev.kind || "";
  const text = kind === "tool_start" ? `▸ 工具 ${ev.name || ""} ${ev.arguments ? JSON.stringify(ev.arguments).slice(0, 160) : ""}`
    : kind === "tool_end" ? `✓ 工具 ${ev.name || ""} 完成`
    : kind === "tool_cancelled" ? `✗ 工具 ${ev.name || ""} 已取消`
    : kind === "pause" ? `⏸ 暂停：${ev.reason || ev.kind}`
    : kind === "plan" ? `📋 计划更新`
    : kind === "completed" ? `✔ 任务完成`
    : `· ${kind}`;
  div.className = "chat-msg sys";
  div.textContent = text;
  feed.appendChild(div);
  feed.scrollTop = feed.scrollHeight;
}

function onSessionStatus(s) {
  if (s && s.session_id === currentSession) renderSession(s);
}

function onSessionClosed(m) {
  if (m.session_id !== currentSession) return;
  currentSession = null;
  $("#session-work").hidden = true;
  clearInterval(sessionPoll);
  toast(m.message || "会话已关闭");
}

async function loadSessionPanel() { /* 会话面板由表单/状态驱动 */ }

/* ---------- 报告中心 ---------- */
async function loadReports() {
  const d = await api("/api/reports");
  if (!d.ok) return;
  const reports = d.reports || [];
  const rows = reports.map((r) => {
    const buttons = Object.entries(r.formats || {}).map(([fmt, name]) =>
      `<button class="btn" data-view="${esc(name)}" data-kind="${esc(fmt)}">${esc(fmt)}</button>`).join(" ");
    return `<tr><td>${esc(r.name)}</td><td class="muted">${esc(r.mtime)}</td><td>${buttons}</td></tr>`;
  }).join("");
  $("#report-list").innerHTML = reports.length
    ? `<table class="grid"><thead><tr><th>名称</th><th>时间</th><th>查看</th></tr></thead><tbody>${rows}</tbody></table>`
    : `<div class="empty">暂无报告（完成一次扫描后生成）</div>`;
  $$("button[data-view]").forEach((b) => b.onclick = () => viewReport(b.dataset.view));
  const jsons = reports.filter((r) => r.formats.json);
  const options = jsons.map((r) => `<option value="${esc(r.formats.json)}">${esc(r.name)}</option>`).join("");
  $("#diff-old").innerHTML = options;
  $("#diff-new").innerHTML = options;
}

async function viewReport(name) {
  const d = await api(`/api/report/${encodeURIComponent(name)}`);
  if (!d.ok) { toast(d.error, true); return; }
  $("#report-view-card").hidden = false;
  $("#report-view-title").textContent = name;
  const view = $("#report-view");
  if (d.kind === "json") view.innerHTML = jsonTree(d.data);
  else if (d.kind === "csv") view.innerHTML = csvTable(d.text);
  else view.innerHTML = mdRender(d.text);
  $("#report-view-card").scrollIntoView({ behavior: "smooth" });
}

async function runDiff() {
  const oldName = $("#diff-old").value, newName = $("#diff-new").value;
  if (!oldName || !newName) { toast("请选择两个报告 JSON", true); return; }
  const r = await post("/api/reports/diff", { old: oldName, new: newName });
  if (!r.ok) { toast(r.error, true); return; }
  $("#report-view-card").hidden = false;
  $("#report-view-title").textContent = `增量对比：${oldName} → ${newName}`;
  $("#report-view").innerHTML = mdRender(r.markdown);
}

/* ---------- 工具目录 ---------- */
async function loadTools() {
  const d = await api("/api/tools");
  if (!d.ok) return;
  const rows = d.tools.map((t) => `<tr>
    <td><span class="badge ${t.min_level >= 3 ? "bad" : t.min_level === 2 ? "warn" : "acc"}">L${esc(t.min_level)}</span></td>
    <td>${esc(t.name)}</td>
    <td><span class="badge ${t.enabled ? "ok" : ""}">${esc(t.status)}</span></td>
    <td class="muted">${esc(t.description)}</td></tr>`).join("");
  $("#tools-list").innerHTML =
    `<table class="grid"><thead><tr><th>级别</th><th>工具</th><th>状态</th><th>说明</th></tr></thead><tbody>${rows}</tbody></table>`;
}

/* ---------- 审计 ---------- */
async function loadAudit() {
  const d = await api("/api/audit/tail?n=120");
  if (!d.ok) return;
  const rows = (d.records || []).reverse().map((r) => {
    const payload = r.payload ? JSON.stringify(r.payload) : (r.raw || "");
    return `<tr><td class="muted">${esc(r.ts || "")}</td><td><span class="badge acc">${esc(r.event || "?")}</span></td>
      <td class="muted" style="max-width:520px;word-break:break-all">${esc(payload.slice(0, 220))}</td></tr>`;
  }).join("");
  $("#audit-list").innerHTML =
    `<table class="grid"><thead><tr><th>时间</th><th>事件</th><th>载荷</th></tr></thead><tbody>${rows}</tbody></table>`;
}

async function verifyAudit() {
  const d = await post("/api/audit/verify");
  const el = $("#audit-verify-result");
  el.textContent = d.valid ? `✓ 哈希链完整（${d.count} 条）` : `✗ ${d.message}`;
  el.style.color = d.valid ? "var(--ok)" : "var(--danger)";
}

/* ---------- 自检 ---------- */
async function runDoctor() {
  const btn = $("#doctor-run");
  btn.disabled = true; btn.textContent = "体检中（网络探测约 30s）…";
  try {
    const d = await post("/api/doctor");
    const out = $("#doctor-out");
    out.hidden = false;
    out.textContent = d.output || d.error || "（无输出）";
  } finally { btn.disabled = false; btn.textContent = "运行体检"; }
}

/* ---------- 清理 ---------- */
let cleanupScope = "session";
async function previewCleanup(formEl) {
  const f = new FormData(formEl);
  cleanupScope = f.get("scope");
  const q = new URLSearchParams({ scope: cleanupScope });
  if (f.get("target")) q.set("target", f.get("target"));
  const d = await api(`/api/cleanup/preview?${q}`);
  const out = $("#cleanup-preview");
  out.hidden = false;
  out.textContent = d.ok
    ? `范围 ${d.scope} · 共 ${d.total} 项：\n` + (d.paths || []).join("\n")
    : d.error;
}

async function runCleanup() {
  const scope = $("#cleanup-form").scope.value;
  const target = $("#cleanup-form").target.value || null;
  const destructive = scope === "artifacts" || scope === "all";
  let okGo = await confirmBox("执行清理",
    `范围：${scope}${target ? `（目标过滤 ${target}）` : ""}` +
    (destructive ? "\n⚠ 破坏性范围：将删除证据库与工作区记录，报告引用的证据将失效！" : ""),
    destructive);
  if (!okGo) return;
  let confirmSecond = false;
  if (destructive) {
    confirmSecond = await confirmBox("二次确认",
      "artifacts/all 清理不可恢复（audit.log 与 reports/ 始终保留）。最后确认？");
    if (!confirmSecond) return;
  }
  const r = await post("/api/cleanup/run", { scope, target, confirm_second: confirmSecond });
  toast(r.ok ? `清理完成：删除 ${r.result.removed} 项，失败 ${r.result.failed} 项` : r.error, !r.ok);
}

/* ---------- 配置 ---------- */
async function loadConfig() {
  const d = await api("/api/config");
  if (!d.ok) return;
  $("#config-path").textContent = `文件：${d.path}`;
  $("#config-raw").value = d.raw;
  $("#config-masked").innerHTML = jsonTree(d.masked);
}

async function saveConfig() {
  const content = $("#config-raw").value;
  const r = await post("/api/config/save", { content });
  $("#config-result").textContent = r.ok ? r.message : r.error;
  $("#config-result").style.color = r.ok ? "var(--ok)" : "var(--danger)";
}

async function reloadConfig() {
  const r = await post("/api/config/reload");
  if (r.ok) { toast("配置已重载"); $("#config-result").textContent = "已重载 ✓"; loadConfig(); }
  else toast(r.error, true);
}

/* ---------- MCP ---------- */
async function loadMcp() {
  const d = await api("/api/mcp");
  if (!d.ok) return;
  const info = d.server_info || {};
  $("#mcp-info").innerHTML = Object.entries({
    名称: info.name, 版本: info.version, 协议: (d.protocol_versions || []).join(" / "),
  }).map(([k, v]) => `<div class="kv"><b>${esc(k)}</b><span>${esc(String(v))}</span></div>`).join("");
  const hint = $("#mcp-hint");
  hint.hidden = false;
  hint.textContent = d.launch_hint || "";
  const policy = $("#mcp-policy");
  policy.hidden = false;
  policy.textContent = d.safety_policy || "";
  const rows = (d.tool_schemas || []).map((t) => `<tr>
    <td>${esc(t.name)}</td><td class="muted" style="max-width:420px">${esc(t.description || "")}</td></tr>`).join("");
  $("#mcp-tools").innerHTML =
    `<table class="grid"><thead><tr><th>工具</th><th>说明</th></tr></thead><tbody>${rows}</tbody></table>`;
}

/* ---------- 渲染助手：md / json / csv ---------- */
function mdRender(md) {
  const lines = esc(md ?? "").split("\n");
  let html = "", inCode = false, inTable = false, listType = null;
  const closeTable = () => { if (inTable) { html += "</tbody></table>"; inTable = false; } };
  const closeList = () => { if (listType) { html += `</${listType}>`; listType = null; } };
  for (const raw of lines) {
    const line = raw.replace(/\s+$/, "");
    if (line.startsWith("```")) { closeTable(); closeList();
      html += inCode ? "</code></pre>" : "<pre><code>"; inCode = !inCode; continue; }
    if (inCode) { html += line + "\n"; continue; }
    if (/^\|.*\|$/.test(line)) {
      const cells = line.slice(1, -1).split("|").map((c) => c.trim());
      if (/^[-: |]+$/.test(line)) continue;
      if (!inTable) { html += '<table><thead><tr>' + cells.map((c) => `<th>${inline(c)}</th>`).join("") + "</tr></thead><tbody>"; inTable = true; }
      else html += "<tr>" + cells.map((c) => `<td>${inline(c)}</td>`).join("") + "</tr>";
      continue;
    }
    closeTable();
    if (/^#{1,4} /.test(line)) { closeList();
      const level = line.match(/^#+/)[0].length;
      html += `<h${Math.min(level + 1, 6)}>${inline(line.replace(/^#+ /, ""))}</h${Math.min(level + 1, 6)}>`; }
    else if (/^[-*] /.test(line)) { if (listType !== "ul") { closeList(); html += "<ul>"; listType = "ul"; }
      html += `<li>${inline(line.slice(2))}</li>`; }
    else if (/^\d+\. /.test(line)) { if (listType !== "ol") { closeList(); html += "<ol>"; listType = "ol"; }
      html += `<li>${inline(line.replace(/^\d+\. /, ""))}</li>`; }
    else if (/^&gt; /.test(line)) html += `<blockquote>${inline(line.slice(4))}</blockquote>`;
    else if (!line.trim()) closeList();
    else html += `<p>${inline(line)}</p>`;
  }
  closeTable(); closeList();
  if (inCode) html += "</code></pre>";
  return html;
  function inline(s) {
    return s.replace(/`([^`]+)`/g, "<code>$1</code>")
      .replace(/\*\*([^*]+)\*\*/g, "<b>$1</b>")
      .replace(/\[([^\]]+)\]\(([^)]+)\)/g, '<a href="$2" style="color:var(--accent)">$1</a>');
  }
}

function jsonTree(data, key = "") {
  if (data === null) return `<div class="leaf"><b>${esc(key)}:</b> null</div>`;
  if (Array.isArray(data)) {
    if (!data.length) return `<div class="leaf"><b>${esc(key)}:</b> []</div>`;
    return `<details class="json-node" ${data.length <= 3 ? "open" : ""}>
      <summary>${esc(key)} [${data.length}]</summary>
      ${data.map((v, i) => jsonTree(v, String(i))).join("")}</details>`;
  }
  if (typeof data === "object") {
    const entries = Object.entries(data);
    if (!entries.length) return `<div class="leaf"><b>${esc(key)}:</b> {}</div>`;
    return `<details class="json-node" ${entries.length <= 6 ? "open" : ""}>
      <summary>${esc(key)} {${entries.length}}</summary>
      ${entries.map(([k, v]) => jsonTree(v, k)).join("")}</details>`;
  }
  const value = typeof data === "string" ? `"${data}"` : String(data);
  const shown = value.length > 400 ? value.slice(0, 400) + "…" : value;
  return `<div class="leaf"><b>${esc(key)}:</b> ${esc(shown)}</div>`;
}

function csvTable(text) {
  const rows = esc(text ?? "").trim().split("\n").map((line) =>
    line.split(",").map((c) => c.replace(/^"|"$/g, "")));
  if (!rows.length) return "";
  const head = rows[0].map((c) => `<th>${esc(c)}</th>`).join("");
  const body = rows.slice(1).map((r) => "<tr>" + r.map((c) => `<td>${c}</td>`).join("") + "</tr>").join("");
  return `<table><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table>`;
}

/* ---------- 事件绑定与启动 ---------- */
function bind() {
  window.addEventListener("hashchange", route);
  $("#scan-form").addEventListener("submit", (e) => { e.preventDefault(); startScan(e.target, "cascade"); });
  $("#pipeline-form").addEventListener("submit", (e) => { e.preventDefault(); startScan(e.target, "pipeline"); });
  $("#session-form").addEventListener("submit", (e) => { e.preventDefault(); startSession(e.target); });
  $("#chat-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const input = e.target.text;
    const text = input.value.trim();
    if (!text || !currentSession) return;
    input.value = "";
    const r = await post(`/api/session/${currentSession}/say`, { text });
    if (!r.ok) { toast(r.error, true); return; }
    renderSession(r.session);
  });
  $("#session-report-md").onclick = async () => {
    if (!currentSession) return;
    const r = await post(`/api/session/${currentSession}/report`, { format: "markdown" });
    toast(r.ok ? `报告已生成：${r.selected}` : r.error, !r.ok);
  };
  $("#session-stop").onclick = () => currentSession && post(`/api/session/${currentSession}/stop`, {}).then((r) => toast(r.ok ? "已保存停止" : r.error, !r.ok));
  $("#session-abort").onclick = () => currentSession && post(`/api/session/${currentSession}/stop`, { abort: true }).then((r) => toast(r.ok ? "已中止（不可撤销）" : r.error, !r.ok));
  $("#session-new").onclick = () => currentSession && post(`/api/session/${currentSession}/command`, { text: "/new" }).then((r) => toast(r.ok ? "已开启新任务" : r.error, !r.ok));
  $("#session-close").onclick = () => currentSession && post(`/api/session/${currentSession}/close`).then((r) => toast(r.message || r.error, !r.ok));
  $("#tools-refresh").onclick = loadTools;
  $("#audit-refresh").onclick = loadAudit;
  $("#audit-verify").onclick = verifyAudit;
  $("#doctor-run").onclick = runDoctor;
  $("#cleanup-form").addEventListener("submit", (e) => { e.preventDefault(); previewCleanup(e.target); });
  $("#cleanup-run").onclick = runCleanup;
  $("#cleanup-dns").onclick = () => post("/api/cleanup/dns-flush").then((r) => toast(r.ok ? "DNS 缓存已刷新" : r.error, !r.ok));
  $("#config-save").onclick = saveConfig;
  $("#config-reload").onclick = reloadConfig;
  $("#config-masked-refresh").onclick = loadConfig;
  $("#diff-run").onclick = runDiff;
  $("#console-clear").onclick = () => { $("#console-feed").innerHTML = ""; consoleLines.length = 0; };
  $("#gate-submit").onclick = () => answerGate($("#gate-answer").value);
  $("#gate-abort").onclick = () => answerGate("abort");
  $("#gate-answer").addEventListener("keydown", (e) => { if (e.key === "Enter") answerGate($("#gate-answer").value); });
}

function boot() {
  // URL 中携带 token（启动日志打印的地址）→ 存储后从地址栏清除
  const urlToken = new URLSearchParams(location.search).get("token");
  if (urlToken) {
    token = urlToken;
    sessionStorage.setItem(TOKEN_KEY, urlToken);
    history.replaceState(null, "", location.pathname);
  }
  bind();
  bindV12();
  route();
  if (!token) { showTokenGate("未检测到令牌"); return; }
  api("/api/state").then((d) => {
    if (d && d.ok) { connectWS(); } else { showTokenGate("令牌校验失败"); }
  }).catch(() => showTokenGate("无法连接本地服务"));
}


/* ================= v1.2 扩展：编排/调用台/资产库/监控/模型/情报源 ================= */

let toolCache = [];
let assetsData = null, assetsTab = "subdomains";
const ORCH_PRESET_LABELS = { asset_recon: "资产测绘", deep_probe: "深度探测", l3_passive_active: "低扰动主动" };

/* ---------- SVG 趋势图（纯原生，无依赖） ---------- */
function trendChart(trend) {
  if (!trend.length) return '<div class="empty">暂无报告数据（完成一次扫描后生成趋势）</div>';
  const series = [["subdomains", "子域"], ["ports", "端口"], ["tech_cards", "指纹"], ["risk_paths", "风险路径"]];
  const maxV = Math.max(1, ...trend.flatMap((t) => series.map(([k]) => t[k] || 0)));
  const groups = trend.map((t) => {
    const bars = series.map(([k, label]) => {
      const h = Math.round(((t[k] || 0) / maxV) * 100);
      return `<div class="bar ${k === "subdomains" ? "hl" : ""}" style="height:${Math.max(2, h)}%" title="${label}: ${t[k] || 0}"></div>`;
    }).join("");
    return `<div class="bar-group"><div class="bars">${bars}</div>` +
      `<div class="bar-label" title="${esc(t.name)}">L${t.level} ${esc(t.name.slice(-10))}</div></div>`;
  }).join("");
  const legend = series.map(([k, label]) => `<span>${label}</span>`).join("");
  return `<div class="chart">${groups}</div><div class="legend">${legend} · 纵轴按最大值归一化</div>`;
}

/* ---------- 编排扫描 ---------- */
async function loadOrchestrate() {
  const [scanD, toolsD] = await Promise.all([api("/api/scans"), api("/api/tools")]);
  if (scanD.ok) renderScanRows($("#orchestrate-list"), scanD.scans.filter((s) => s.kind === "custom"));
  if (!toolsD.ok) return;
  toolCache = toolsD.tools;
  renderOrchestrateGrid();
}

function renderOrchestrateGrid(selected = {}) {
  const groups = {};
  for (const t of toolCache) {
    if (!t.orchestratable) continue;
    (groups[t.min_level] = groups[t.min_level] || []).push(t);
  }
  const html = [1, 2, 3].map((lv) => (groups[lv] || []).map((t) => `
    <label class="tool-check ${t.enabled ? "" : "disabled"}">
      <input type="checkbox" name="orch" value="${esc(t.name)}" data-lv="${lv}"
        ${selected[t.name] ? "checked" : ""} ${t.enabled ? "" : "disabled"}>
      <span class="badge ${lv === 3 ? "bad" : lv === 2 ? "warn" : "acc"}">L${lv}</span>
      ${esc(t.name)}
    </label>`).join("")).join("");
  $("#orchestrate-tools").innerHTML = html
    ? `<div class="tool-grid">${html}</div>` : '<div class="empty">无可编排工具</div>';
}

async function startOrchestration(formEl) {
  const f = new FormData(formEl);
  const tools = $$("input[name=orch]:checked").map((c) => c.value);
  if (!tools.length) { toast("请至少勾选一个工具", true); return; }
  const r = await post("/api/scan/start", {
    target: f.get("target").trim(), mode: "custom", tools,
    authorized: f.get("authorized") === "on",
    auto_confirm: f.get("auto_confirm") === "on",
    agents: f.get("agents") ? parseInt(f.get("agents"), 10) : null,
    note: f.get("note") || "",
  });
  if (!r.ok) { toast(r.error, true); return; }
  toast(`编排任务已启动（${tools.length} 项工具）`);
  location.hash = "#/orchestrate";
  loadOrchestrate();
}

/* ---------- 工具调用台 ---------- */
async function loadConsole() {
  const d = await api("/api/console/state");
  if (!d.ok) return;
  renderConsoleState(d.console);
  if (!toolCache.length) {
    const toolsD = await api("/api/tools");
    if (toolsD.ok) { toolCache = toolsD.tools; renderConsoleToolSelect(); }
  } else renderConsoleToolSelect();
}

function renderConsoleState(c) {
  if (!c) return;
  const meta = $("#console-meta");
  meta.innerHTML = c.target
    ? `<span class="badge acc">目标 ${esc(c.target)}</span>
       <span class="badge ${c.level >= 2 ? "warn" : "ok"}">级别 L${c.level}</span>
       <span class="muted">注册工具 ${c.registry_size} · 参数表单按 schema 动态生成</span>`
    : '<span class="muted">未绑定目标</span>';
}

function renderConsoleToolSelect() {
  const sel = $("#console-tool");
  sel.innerHTML = toolCache.filter((t) => t.enabled).map((t) =>
    `<option value="${esc(t.name)}">${esc(t.name)}（L${t.min_level}）</option>`).join("");
  sel.onchange = () => renderConsoleTool();
  renderConsoleTool();
}

function renderConsoleTool() {
  const name = $("#console-tool").value;
  const t = toolCache.find((x) => x.name === name) || {};
  $("#console-tool-desc").textContent = t.description || "";
  $("#console-args").innerHTML = schemaForm(t.input_schema || {});
}

function schemaForm(schema) {
  const props = schema.properties || {};
  const required = schema.required || [];
  return Object.entries(props).map(([key, spec]) => {
    const type = spec.type || "string";
    const req = required.includes(key);
    const label = `${esc(key)}${req ? " *" : ""}${spec.description ? ` <span class="muted">(${esc(String(spec.description)).slice(0, 60)})</span>` : ""}`;
    if (type === "boolean") {
      return `<div class="arg-row"><label class="check"><input type="checkbox" data-arg="${esc(key)}" data-type="boolean" ${spec.default ? "checked" : ""}> ${label}</label></div>`;
    }
    if (spec.enum) {
      return `<div class="arg-row"><label>${label}</label><select data-arg="${esc(key)}" data-type="string">
        ${spec.enum.map((v) => `<option value="${esc(String(v))}">${esc(String(v))}</option>`).join("")}</select></div>`;
    }
    const inputType = type === "integer" || type === "number" ? "number" : "text";
    return `<div class="arg-row"><label>${label}</label>
      <input inputmode="${inputType === "number" ? "numeric" : "text"}" type="${inputType === "number" ? "number" : "text"}"
        data-arg="${esc(key)}" data-type="${esc(type)}" value="${esc(spec.default != null ? String(spec.default) : "")}"
        placeholder="${esc(type === "array" ? "逗号分隔多项" : "")}"></div>`;
  }).join("");
}

function collectArgs() {
  const args = {};
  $$("#console-args [data-arg]").forEach((el) => {
    const key = el.dataset.arg, type = el.dataset.type;
    if (type === "boolean") { args[key] = el.checked; return; }
    const raw = (el.value || "").trim();
    if (!raw) return;
    if (type === "integer") args[key] = parseInt(raw, 10);
    else if (type === "number") args[key] = parseFloat(raw);
    else if (type === "array") args[key] = raw.split(",").map((s) => s.trim()).filter(Boolean);
    else args[key] = raw;
  });
  return args;
}

async function runConsoleTool() {
  const name = $("#console-tool").value;
  const args = collectArgs();
  const r = await post("/api/tools/call", { name, arguments: args });
  $("#console-result-card").hidden = false;
  $("#console-result-title").textContent = `调用结果 · ${name}`;
  if (!r.ok && !r.result) { $("#console-result").innerHTML = `<div class="empty">${esc(r.error)}</div>`; return; }
  const res = r.result || {};
  const evidence = (res.evidence || []).map((e) => `<div class="leaf">▸ ${esc(e)}</div>`).join("");
  $("#console-result").innerHTML =
    `<div class="kv-grid" style="margin-bottom:10px">
      <div class="kv"><b>状态</b><span>${res.success ? "成功" : "失败"}</span></div>
      <div class="kv"><b>置信度</b><span>${esc(String(res.confidence ?? "—"))}</span></div>
      ${res.error ? `<div class="kv"><b>错误</b><span style="color:var(--danger)">${esc(res.error)}</span></div>` : ""}
    </div>${jsonTree(res.data || {})}${evidence ? `<h2 style="margin-top:12px">证据</h2>${evidence}` : ""}`;
  $("#console-result-card").scrollIntoView({ behavior: "smooth" });
}

async function consoleUnlock(level) {
  const r = await post("/api/console/unlock", { level });
  if (r.ok) toast(r.message);
  else toast(r.error || "解锁未完成（浏览器门控弹窗逐字输入）", true);
  renderConsoleState(r.console);
}

/* ---------- 资产库 ---------- */
async function loadAssets() {
  const q = $("#assets-q").value.trim();
  const d = await api(`/api/assets?q=${encodeURIComponent(q)}`);
  if (!d.ok) return;
  assetsData = d;
  $("#assets-meta").textContent = `聚合来源 ${d.sources} 份报告`;
  renderAssetsTable();
}

function renderAssetsTable() {
  const rows = (assetsData || {})[assetsTab] || [];
  const cols = { subdomains: ["资产", "首见", "末见", "出现次数"],
    ports: ["资产", "首见", "末见"],
    tech: ["主机", "技术栈", "首见", "末见", "次数"],
    risk_paths: ["资产", "状态", "严重度", "首见", "末见", "次数"],
    api_endpoints: ["路径", "首见", "末见", "次数"] };
  const header = cols[assetsTab].map((h) => `<th>${h}</th>`).join("");
  const body = rows.slice(0, 300).map((r) => {
    if (assetsTab === "tech") return `<tr><td>${esc(r.asset)}</td><td class="muted">${esc(r.tech)}</td><td class="muted">${esc(r.first)}</td><td class="muted">${esc(r.last)}</td><td>${r.count}</td></tr>`;
    if (assetsTab === "risk_paths") return `<tr><td>${esc(r.asset)}</td><td>${esc(String(r.status ?? ""))}</td><td><span class="badge ${r.severity === "High" ? "bad" : r.severity === "Medium" ? "warn" : ""}">${esc(r.severity)}</span></td><td class="muted">${esc(r.first)}</td><td class="muted">${esc(r.last)}</td><td>${r.count}</td></tr>`;
    if (assetsTab === "ports") return `<tr><td>${esc(r.asset)}</td><td class="muted">${esc(r.first)}</td><td class="muted">${esc(r.last)}</td></tr>`;
    const common = `<tr><td>${esc(r.asset)}</td><td class="muted">${esc(r.first)}</td><td class="muted">${esc(r.last)}</td><td>${r.count}</td></tr>`;
    return assetsTab === "subdomains" ? common : `<tr><td>${esc(r.asset)}</td><td class="muted">${esc(r.first)}</td><td class="muted">${esc(r.last)}</td><td>${r.count}</td></tr>`;
  }).join("");
  $("#assets-table").innerHTML = rows.length
    ? `<table class="grid"><thead><tr>${header}</tr></thead><tbody>${body}</tbody></table>
       <div class="muted">显示前 ${Math.min(rows.length, 300)} / ${rows.length} 条</div>`
    : '<div class="empty">暂无该类资产（完成扫描后聚合）</div>';
}

async function exportAssetsCsv() {
  const resp = await fetch("/api/assets/export.csv", { headers: { "X-Recon-Token": token } });
  if (!resp.ok) { toast("导出失败", true); return; }
  const blob = await resp.blob();
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = "assets.csv";
  a.click();
}

/* ---------- 监控任务 ---------- */
async function loadMonitors() {
  const d = await api("/api/monitors");
  if (!d.ok) return;
  const rows = d.monitors.map((m) => `<tr>
    <td>${esc(m.target)}</td><td>${esc(String(m.interval_h))}h</td>
    <td>${m.enabled ? '<span class="badge ok">启用</span>' : '<span class="badge">停用</span>'}</td>
    <td class="muted">${esc(m.last_run || "—")} ${esc(m.last_status || "")}</td>
    <td>${m.last_diff ? `<a href="#/reports" style="color:var(--accent)">${esc(m.last_diff)}</a>` : "—"}</td>
    <td>${esc(String(m.runs || 0))}</td>
    <td>
      <button class="btn" data-mtoggle="${esc(m.monitor_id)}" data-on="${m.enabled ? "0" : "1"}">${m.enabled ? "停用" : "启用"}</button>
      <button class="btn danger" data-mdel="${esc(m.monitor_id)}">删除</button>
    </td></tr>`).join("");
  $("#monitor-list").innerHTML = d.monitors.length
    ? `<table class="grid"><thead><tr><th>目标</th><th>间隔</th><th>状态</th><th>上次运行</th><th>最近 diff</th><th>轮次</th><th>操作</th></tr></thead><tbody>${rows}</tbody></table>`
    : '<div class="empty">暂无监控（创建后按间隔自动跑 L1 并 diff）</div>';
  $$("button[data-mtoggle]").forEach((b) => b.onclick = () =>
    post(`/api/monitors/${b.dataset.mtoggle}/toggle`, { enabled: b.dataset.on === "1" }).then(() => loadMonitors()));
  $$("button[data-mdel]").forEach((b) => b.onclick = async () => {
    if (!(await confirmBox("删除监控", "停止该目标的定时扫描？"))) return;
    post(`/api/monitors/${b.dataset.mdel}/delete`).then(() => loadMonitors());
  });
}

/* ---------- 模型接入 ---------- */
async function loadModel() {
  const d = await api("/api/model");
  if (!d.ok) return;
  const m = d.model;
  $("#model-info").innerHTML = Object.entries({
    "当前模型": m.name, "提供商": m.provider, "API 根地址": m.api_base || "（默认）",
    "Key 环境变量": m.api_key_env || "（未设置）", "Key 已配置": m.api_key_configured ? "是" : "否",
    "Fallback": (m.fallback || []).join(", ") || "无",
    "环境覆盖": Object.entries(m.env_overrides).filter(([, v]) => v).map(([k]) => k).join(", ") || "无",
  }).map(([k, v]) => `<div class="kv"><b>${esc(k)}</b><span>${esc(String(v))}</span></div>`).join("");
}

async function saveModel(e) {
  e.preventDefault();
  const f = new FormData(e.target);
  const r = await post("/api/model/save", {
    name: f.get("name") || "", api_base: f.get("api_base") || "",
    api_key: f.get("api_key") || "", api_key_env: f.get("api_key_env") || "",
    timeout: f.get("timeout") || null, fallback: f.get("fallback") || "",
  });
  $("#model-result").textContent = r.ok ? r.message : r.error;
  $("#model-result").style.color = r.ok ? "var(--ok)" : "var(--danger)";
  if (r.ok) loadModel();
}

async function testModel() {
  const btn = $("#model-test");
  btn.disabled = true; btn.textContent = "测试中…";
  const f = new FormData($("#model-form"));
  try {
    const r = await post("/api/model/test", {
      name: f.get("name") || "", api_base: f.get("api_base") || "",
      api_key: f.get("api_key") || "", api_key_env: f.get("api_key_env") || "",
      timeout: f.get("timeout") || null,
    });
    const el = $("#model-result");
    el.innerHTML = r.ok
      ? `✓ 连通 · 实际应答 <b>${esc(r.responded_as)}</b> · ${r.latency_ms}ms` +
        (r.usage && r.usage.cost != null ? ` · cost $${esc(String(r.usage.cost))}` : "")
      : `✗ ${esc(r.error)}`;
    el.style.color = r.ok ? "var(--ok)" : "var(--danger)";
  } finally { btn.disabled = false; btn.textContent = "测试连接（单次 ping）"; }
}

/* ---------- 情报源 ---------- */
async function loadIntel() {
  const d = await api("/api/intel");
  if (!d.ok) return;
  const rows = d.channels.map((c) => `<tr>
    <td>${esc(c.channel)}</td>
    <td><span class="badge ${c.configured ? "ok" : ""}">${c.configured ? "已配置" : "未配置（报告声明未启用）"}</span></td>
    <td class="muted">${esc(c.primary_field)}</td></tr>`).join("");
  $("#intel-list").innerHTML =
    `<table class="grid"><thead><tr><th>渠道</th><th>状态</th><th>配置字段</th></tr></thead><tbody>${rows}</tbody></table>
     <div class="muted" style="margin-top:8px">webhook 通知: ${d.webhook_url ? "已配置" : "未配置（config.yaml NOTIFY_WEBHOOK_URL）"}</div>`;
}

/* ---------- v1.2 事件绑定 ---------- */
function bindV12() {
  $("#orchestrate-form").addEventListener("submit", (e) => { e.preventDefault(); startOrchestration(e.target); });
  $("#orchestrate-preset").addEventListener("change", () => {
    // 前端无法直接读服务端预设成员表——按勾选工具名启发填充：
    const preset = $("#orchestrate-preset").value;
    if (!preset) return;
    const presets = {
      asset_recon: ["subdomain_enum", "wayback_urls", "takeover_check", "datasource_query", "nmap_scan", "fingerprint"],
      deep_probe: ["deep_fingerprint", "dir_enum"],
      l3_passive_active: ["dns_enum", "alive_os_probe", "service_banner", "vhost_scan", "origin_hunt", "reverse_dns", "cloud_enum"],
    };
    renderOrchestrateGrid(Object.fromEntries((presets[preset] || []).map((n) => [n, true])));
  });
  $("#console-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const f = new FormData(e.target);
    const r = await post("/api/console/target", { target: f.get("target").trim() });
    toast(r.ok ? r.message : r.error, !r.ok);
    renderConsoleState(r.console);
    if (r.ok) { toolCache = []; loadConsole(); }
  });
  $("#console-unlock2").onclick = () => consoleUnlock(2);
  $("#console-unlock3").onclick = () => consoleUnlock(3);
  $("#console-run").onclick = runConsoleTool;
  $("#assets-refresh").onclick = loadAssets;
  $("#assets-q").addEventListener("keydown", (e) => { if (e.key === "Enter") loadAssets(); });
  $("#assets-export").onclick = exportAssetsCsv;
  $$("#assets-tabs .tab").forEach((t) => t.onclick = () => {
    $$("#assets-tabs .tab").forEach((x) => x.classList.remove("active"));
    t.classList.add("active");
    assetsTab = t.dataset.t;
    renderAssetsTable();
  });
  $("#monitor-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const f = new FormData(e.target);
    const r = await post("/api/monitors/add", { target: f.get("target").trim(), interval_h: f.get("interval_h") });
    toast(r.ok ? r.message : r.error, !r.ok);
    if (r.ok) loadMonitors();
  });
  $("#model-form").addEventListener("submit", saveModel);
  $("#model-test").onclick = testModel;
  $("#model-reload").onclick = () => post("/api/config/reload").then((r) => toast(r.ok ? "配置已重载" : r.error, !r.ok));
  $("#intel-refresh").onclick = loadIntel;
}

boot();
})();
