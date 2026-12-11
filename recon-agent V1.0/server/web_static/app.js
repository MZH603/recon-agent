/* recon-agent Web 控制台 — 应用外壳（原生 ES 模块，无构建 / 无 CDN）。
   职责：面板注册与路由、侧栏三态、主题、顶栏状态、门控确认弹窗（HARD）、命令面板、令牌门、全局事件。
   各面板在 panel-*.js 中实现，统一导出 PANELS = { id: { title, group, icon, wide, load(params), bind } }。 */
import {
  $, $$, KIND_LABEL, SCAN_STATUS, api, catalog, connectWS, disconnectWS, emit, esc, fuzzyScore, getToken, guard, net, on,
  parseHash, prefs, setActivePanel, setToken, wsSend,
} from "./core.js";
import { closeDrawer, confirmBox, icon, registerOverlay, setLoading, toast } from "./components.js";
import {
  activityUnread, goto, openActivityStream, openTaskDetail, resetActivityUnread, trackActivityUnread, viewReport,
} from "./actions.js";
import { PANELS as OVERVIEW_PANELS } from "./panel-overview.js";
import { PANELS as TASK_PANELS } from "./panel-tasks.js";
import { PANELS as CONSOLE_PANELS } from "./panel-console.js";
import { PANELS as SESSION_PANELS } from "./panel-session.js";
import { PANELS as REPORT_PANELS } from "./panel-reports.js";
import { PANELS as ASSET_PANELS } from "./panel-assets.js";
import { PANELS as TOOLING_PANELS } from "./panel-tooling.js";
import { PANELS as OPS_PANELS } from "./panel-ops.js";

/* ================= 面板注册 ================= */
// 合并顺序即侧栏顺序（各组内按此顺序排列）
const PANELS = {
  ...OVERVIEW_PANELS, ...TASK_PANELS, ...CONSOLE_PANELS, ...SESSION_PANELS,
  ...REPORT_PANELS, ...ASSET_PANELS, ...TOOLING_PANELS, ...OPS_PANELS,
};
const GROUPS = [["workbench", "工作台"], ["scan", "扫描任务"], ["data", "数据资产"], ["system", "系统配置"]];
const GROUP_LABEL = Object.fromEntries(GROUPS);

function renderNav() {
  const html = [];
  for (const [gid, label] of GROUPS) {
    html.push(`<div class="nav-group-title" title="${esc(label)}">${esc(label)}</div>`);
    for (const [id, p] of Object.entries(PANELS)) {
      if (p.group !== gid) continue;
      html.push(`<a href="#/${id}" data-nav="${id}" title="${esc(p.title)}">${icon(p.icon, 16)}<span class="nav-label">${esc(p.title)}</span></a>`);
    }
  }
  $("#nav").innerHTML = html.join("");
}

/* ================= 路由 ================= */
let tokenGateOpen = false;

function route() {
  const { panel: name, params } = parseHash(location.hash);
  const section = $(`.panel[data-panel="${CSS.escape(name)}"]`);
  const panel = PANELS[name];
  if (!panel || !section) {
    if (name !== "overview") location.replace("#/overview");   // 未知面板回总览（hashchange 再次进入 route）
    return;
  }
  setActivePanel(name);
  $$(".panel").forEach((el) => el.classList.toggle("active", el === section));
  $$("#nav a").forEach((a) => {
    const current = a.dataset.nav === name;
    a.classList.toggle("active", current);
    if (current) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
  });
  $("#panel-title").textContent = panel.title;
  $("#panel-group").textContent = GROUP_LABEL[panel.group] || "";
  document.title = `${panel.title} · recon-agent`;
  closeDrawer();
  $("#panels").scrollTop = 0;
  if (mqDrawer.matches) setSidebar("closed");
  if (!tokenGateOpen && typeof panel.load === "function") panel.load(params);
}

/* ================= 侧栏三态 ================= */
// 桌面（≥1024px）：完整 / 紧凑（记忆到偏好）；平板及以下：抽屉，默认收起
const mqDrawer = window.matchMedia("(max-width: 1023px)");
const sidebarPref = () => (prefs.get("sidebar", "full") === "compact" ? "compact" : "full");

function setSidebar(mode) {
  $("#app").dataset.sidebar = mode;
  const open = mqDrawer.matches ? mode === "open" : mode !== "compact";
  const btn = $("#nav-toggle");
  btn.setAttribute("aria-expanded", String(open));
  btn.title = open ? "收起侧栏" : "展开侧栏";
}
function toggleSidebar() {
  if (!mqDrawer.matches) prefs.set("sidebar", sidebarPref() === "compact" ? "full" : "compact");
  setSidebar(mqDrawer.matches ? ($("#app").dataset.sidebar === "open" ? "closed" : "open") : sidebarPref());
}
function initSidebar() {
  setSidebar(mqDrawer.matches ? "closed" : sidebarPref());
  mqDrawer.addEventListener("change", () => setSidebar(mqDrawer.matches ? "closed" : sidebarPref()));
}

/* ================= 主题 ================= */
const THEME_MODE = [["auto", "跟随系统", "monitor"], ["light", "浅色", "sun"], ["dark", "深色", "moon"]];
const THEME_META = { dark: "#0b0f14", light: "#f2f5f8" };
const systemLight = window.matchMedia("(prefers-color-scheme: light)");

/** 与 boot-theme.js 同口径：auto 跟随系统，无法识别的值一律按 auto。 */
function resolveTheme(mode) {
  return mode === "light" || (mode !== "dark" && systemLight.matches) ? "light" : "dark";
}
function applyTheme() {
  const mode = prefs.get("theme", "auto");
  const entry = THEME_MODE.find(([id]) => id === mode) || THEME_MODE[0];
  const theme = resolveTheme(mode);
  document.documentElement.dataset.theme = theme;
  $("#theme-meta").setAttribute("content", THEME_META[theme]);
  $("#theme-btn").innerHTML = icon(entry[2]);
  $("#theme-btn").title = `主题：${entry[1]}（点击切换）`;
}
function cycleTheme() {
  const mode = prefs.get("theme", "auto");
  const next = THEME_MODE[(THEME_MODE.findIndex(([id]) => id === mode) + 1) % THEME_MODE.length];
  prefs.set("theme", next[0]);
  applyTheme();
  toast(`主题：${next[1]}`, "info", { timeout: 1500 });
}

/* ================= 顶栏：连接状态 / 未读 / 门控角标 ================= */
const WS_UI = { online: ["dot-on", "实时连接"], connecting: ["dot-busy", "连接中…"], reconnecting: ["dot-busy", "重连中…"], idle: ["dot-off", "未连接"] };

function renderNet() {
  const [cls, label] = WS_UI[net.ws] || WS_UI.idle;
  $("#ws-dot").className = `dot ${cls}`;
  $("#ws-label").textContent = label;
  $("#ws-pill").title = `实时连接：${label}`;
  const banner = $("#net-banner");
  const text = !net.online ? "浏览器已离线：实时推送与操作暂不可用，联网后自动恢复。"
    : net.down ? "无法连接本地服务：请确认 recon-agent 进程仍在运行，恢复后将自动重连。" : "";
  banner.hidden = !text;
  if (text) banner.textContent = text;
  syncGateUI();
}

function updateUnread() {
  const { count, errors } = activityUnread();
  const el = $("#log-unread");
  el.hidden = count === 0;
  el.textContent = count > 999 ? "999+" : String(count);
  el.className = `badge ${errors ? "bad" : "warn"}`;
}

/* ================= 门控确认弹窗（HARD：确认码由操作者逐字输入） ================= */
let gateActive = null;       // 正在确认的提示
const gateQueue = [];        // 排队中的提示（request_id 已去重）
let gateDetach = null;

function showGate(m) {
  gateActive = m;
  const modal = $("#gate-modal");
  const input = $("#gate-answer");
  input.value = "";          // 永不预填，也不复用上一次输入
  $("#gate-prompt").textContent = m.prompt || "（提示内容缺失：无法确认目标与级别，请点「abort 中止」）";
  modal.classList.remove("hidden");
  gateDetach = registerOverlay({ root: modal, autoFocus: () => input });   // 不提供 escape：Esc 不能绕过确认
  syncGateUI();
}

function hideGate() {
  $("#gate-modal").classList.add("hidden");
  $("#gate-answer").value = "";
  gateActive = null;
  if (gateDetach) { gateDetach(); gateDetach = null; }
  syncGateUI();
  const next = gateQueue.shift();
  if (next) showGate(next);
}

function syncGateUI() {
  const waiting = gateQueue.length;
  $("#gate-queue").textContent = waiting ? `另有 ${waiting} 项等待确认（按到达顺序逐个处理）` : "";
  const online = net.ws === "online";
  $("#gate-submit").disabled = !online;
  $("#gate-conn").hidden = online;
  const badge = $("#gate-badge");
  badge.hidden = !gateActive && !waiting;
  badge.textContent = gateActive ? `门控确认中${waiting ? ` · 排队 ${waiting}` : ""}` : `门控待确认 ${waiting}`;
}

/** 服务端重连会重放全部待确认提示：已在处理的按 request_id 去重；仅当当前提示缺文本时用重放补全。 */
function onGatePrompt(m) {
  if (!m || !m.request_id) return;
  if (gateActive) {
    if (gateActive.request_id === m.request_id) {
      if (m.prompt && !gateActive.prompt) { gateActive.prompt = m.prompt; $("#gate-prompt").textContent = m.prompt; }
      return;
    }
    if (!gateQueue.some((g) => g.request_id === m.request_id)) gateQueue.push(m);
    syncGateUI();
    return;
  }
  showGate(m);
}

function answerGate() {
  const m = gateActive;
  if (!m) return;
  const value = $("#gate-answer").value;
  if (!value.trim()) { toast("请按提示逐字输入确认码；放弃请点「abort 中止」", "warn"); return; }
  if (!wsSend({ type: "gate_answer", request_id: m.request_id, value })) {
    toast("实时连接未建立，未能提交；重连后请重新输入", "err");
    syncGateUI();
    return;
  }
  hideGate();
}

async function abortGate() {
  const m = gateActive;
  if (!m) return;
  const yes = await confirmBox({
    title: "中止任务", danger: true, okText: "确认中止",
    text: "向门控提交 abort：当前等待确认的任务立即中止，不会产出完整报告（已产生的日志保留）。确认中止？",
  });
  if (!yes || gateActive !== m) return;
  if (!wsSend({ type: "gate_answer", request_id: m.request_id, value: "abort" })) {
    toast("实时连接未建立，未能提交 abort；重连后重试", "err");
    return;
  }
  hideGate();
}

function bindGate() {
  $("#gate-submit").onclick = answerGate;
  $("#gate-abort").onclick = abortGate;
  $("#gate-answer").addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); answerGate(); } });
  on("gate_prompt", onGatePrompt);
  on("net", syncGateUI);
  $("#gate-badge").onclick = () => $("#gate-answer").focus();
}

/* ================= 命令面板 ================= */
const palette = { root: null, input: null, list: null, detach: null, open: false, seq: 0, items: [], visible: [], active: 0 };

function staticItems() {
  const items = Object.entries(PANELS).map(([id, p]) => ({
    group: "面板", label: p.title, sub: GROUP_LABEL[p.group], icon: p.icon, run: () => goto(id),
  }));
  items.push(
    { group: "动作", label: "打开活动流", sub: "全部任务实时日志", icon: "activity", keywords: "log 日志 console 控制台", run: () => openActivityStream() },
    { group: "动作", label: "切换主题", sub: "跟随系统 / 浅色 / 深色", icon: "moon", keywords: "theme dark light", run: cycleTheme },
    { group: "动作", label: "收起 / 展开侧栏", sub: "界面", icon: "sidebar", run: toggleSidebar },
  );
  for (const t of (catalog.data && catalog.data.tools) || []) {
    if (t.enabled) items.push({ group: "工具", label: t.name, sub: `L${t.min_level} · 在调用台打开`, icon: "command",
      keywords: t.description, searchOnly: true, run: () => goto("console", { tool: t.name }) });
  }
  return items;
}

function recentItems(scans, reports) {
  const items = [];
  for (const s of (scans && scans.ok && scans.scans) || []) {
    items.push({ group: "最近任务", label: s.target, sub: `${KIND_LABEL[s.kind] || s.kind} · ${(SCAN_STATUS[s.status] || {}).label || s.status} · ${s.started || ""}`,
      icon: "tasks", run: () => openTaskDetail(s.scan_id) });
  }
  for (const r of (reports && reports.ok && reports.reports) || []) {
    const file = r.formats.markdown || r.formats.json || Object.values(r.formats || {})[0];
    if (file) items.push({ group: "最近报告", label: r.name, sub: `报告 · ${r.mtime || ""}`, icon: "reports", run: () => viewReport(file) });
  }
  return items;
}

function itemHtml(it, q, index) {
  const label = String(it.label);
  const at = q ? label.toLowerCase().indexOf(q) : -1;
  const shown = at < 0 ? esc(label)
    : `${esc(label.slice(0, at))}<mark>${esc(label.slice(at, at + q.length))}</mark>${esc(label.slice(at + q.length))}`;
  return `<div class="palette-item" id="palette-item-${index}" role="option" data-i="${index}" aria-selected="${index === palette.active}">` +
    `${icon(it.icon || "dot", 16)}<span class="pi-label">${shown}</span><span class="pi-sub">${esc(it.sub || "")}</span></div>`;
}

function renderPalette() {
  const q = palette.input.value.trim().toLowerCase();
  const scored = [];
  for (const it of palette.items) {
    if (q) {
      const score = fuzzyScore(q, `${it.label} ${it.sub || ""} ${it.keywords || ""}`);
      if (score >= 0) scored.push({ it, score });
    } else if (!it.searchOnly) scored.push({ it, score: 0 });
  }
  scored.sort((a, b) => b.score - a.score);   // 稳定排序：空查询保持「面板 → 动作 → 最近」的原有顺序
  // 空查询：面板全列（等价于一份导航目录），其余组各取前几项；有关键词时各组最多 12 项
  const cap = q ? 12 : (it) => (it.group === "面板" ? Infinity : 4);
  const groups = new Map();
  palette.visible = [];
  for (const { it } of scored) {
    const bucket = groups.get(it.group) || [];
    const limit = typeof cap === "function" ? cap(it) : cap;
    if (bucket.length >= limit) continue;
    bucket.push([it, palette.visible.length]);
    palette.visible.push(it);
    groups.set(it.group, bucket);
  }
  palette.active = 0;
  palette.list.innerHTML = [...groups].map(([group, bucket]) =>
    `<div class="palette-group">${esc(group)}</div>${bucket.map(([it, i]) => itemHtml(it, q, i)).join("")}`).join("") ||
    `<div class="palette-empty">${q ? `没有匹配「${esc(q)}」的结果` : "输入关键字搜索面板、任务、报告或工具"}</div>`;
  highlightPalette();
}

function highlightPalette() {
  palette.list.querySelectorAll(".palette-item").forEach((el) => {
    const on = Number(el.dataset.i) === palette.active;
    el.classList.toggle("active", on);
    el.setAttribute("aria-selected", String(on));
  });
  const current = palette.list.querySelector(".palette-item.active");
  palette.input.setAttribute("aria-activedescendant", current ? current.id : "");
  if (current) current.scrollIntoView({ block: "nearest" });
}

function movePalette(delta) {
  if (!palette.visible.length) return;
  palette.active = (palette.active + delta + palette.visible.length) % palette.visible.length;
  highlightPalette();
}

function runPaletteItem(index) {
  const it = palette.visible[index];
  if (!it) return;
  closePalette();
  it.run();
}

function buildPalette() {
  document.body.insertAdjacentHTML("beforeend", `
    <div id="palette" class="modal-host hidden">
      <div class="modal-box" role="dialog" aria-modal="true" aria-label="命令面板">
        <div class="palette-input">${icon("search", 16)}<input autocomplete="off" spellcheck="false" aria-label="搜索面板、任务、报告、工具"
          aria-controls="palette-list" aria-autocomplete="list" placeholder="搜索面板、任务、报告、工具…"></div>
        <div class="palette-list" id="palette-list" role="listbox"></div>
        <div class="palette-foot"><span><kbd>↑</kbd><kbd>↓</kbd> 选择</span><span><kbd>Enter</kbd> 打开</span><span><kbd>Esc</kbd> 关闭</span></div>
      </div>
    </div>`);
  palette.root = $("#palette");
  palette.input = palette.root.querySelector("input");
  palette.list = palette.root.querySelector(".palette-list");
  palette.input.addEventListener("input", renderPalette);
  palette.input.addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown") { e.preventDefault(); movePalette(1); }
    else if (e.key === "ArrowUp") { e.preventDefault(); movePalette(-1); }
    else if (e.key === "Enter") { e.preventDefault(); runPaletteItem(palette.active); }
  });
  palette.list.addEventListener("mousemove", (e) => {
    const el = e.target.closest(".palette-item");
    if (el && Number(el.dataset.i) !== palette.active) { palette.active = Number(el.dataset.i); highlightPalette(); }
  });
  palette.list.addEventListener("click", (e) => {
    const el = e.target.closest(".palette-item");
    if (el) runPaletteItem(Number(el.dataset.i));
  });
}

async function openPalette() {
  if (!palette.root) buildPalette();
  palette.open = true;
  palette.seq += 1;
  const seq = palette.seq;
  palette.root.classList.remove("hidden");
  palette.detach = registerOverlay({ root: palette.root, escape: closePalette, autoFocus: () => palette.input });
  palette.input.value = "";
  palette.items = staticItems();
  renderPalette();
  catalog.get().catch(() => {});   // 工具项：后台补齐缓存，下次打开即可按名称搜索工具
  const [scans, reports] = await Promise.all([guard(api("/api/scans"), { quiet: true }), guard(api("/api/reports"), { quiet: true })]);
  if (!palette.open || seq !== palette.seq) return;   // 等待期间已关闭或重新打开
  palette.items = staticItems().concat(recentItems(scans, reports));
  renderPalette();
}

function closePalette() {
  palette.open = false;
  palette.root.classList.add("hidden");
  if (palette.detach) { palette.detach(); palette.detach = null; }
}

/* ================= 令牌门 ================= */
function showTokenGate(reason = "") {
  if (tokenGateOpen) return;   // 已打开时不重复覆盖原因、不抢焦点（后台请求的 401 会反复触发）
  let gate = $("#token-gate");
  if (!gate) {
    document.body.insertAdjacentHTML("beforeend", `
      <div id="token-gate">
        <h1><span class="brand-mark" aria-hidden="true"></span> RECON-AGENT 控制台</h1>
        <p>本地服务仅监听 127.0.0.1。请输入访问令牌——在启动 recon-agent 的终端日志中打印。</p>
        <form autocomplete="off">
          <input id="token-input" autocomplete="off" spellcheck="false" aria-label="访问令牌" placeholder="访问令牌">
          <button class="btn primary" type="submit">进入</button>
        </form>
        <p id="token-err" class="err-text" role="alert"></p>
      </div>`);
    gate = $("#token-gate");
    gate.addEventListener("submit", submitToken);
  }
  tokenGateOpen = true;
  $("#token-input").value = "";   // 不回显上一次（已失效）的令牌
  $("#token-err").textContent = reason;
  gate.classList.remove("hidden");
  $("#token-input").focus();
}

async function submitToken(e) {
  e.preventDefault();
  const value = $("#token-input").value.trim();
  if (!value) return;
  setToken(value);
  const restore = setLoading(e.target.querySelector("button"), "校验中…");
  let state = null;
  let problem = "";
  try { state = await api("/api/state"); }
  catch (err) { problem = err.code === 401 ? "令牌校验失败：请核对终端日志中的访问令牌" : (err.message || "无法连接本地服务"); }
  restore();
  if (!state || !state.ok) { $("#token-err").textContent = problem || "令牌校验失败"; return; }
  enterConsole();
}

/** 令牌有效：关闭令牌门 → 建立实时连接 → 加载当前面板。 */
function enterConsole() {
  tokenGateOpen = false;
  const gate = $("#token-gate");
  if (gate) gate.classList.add("hidden");
  connectWS();
  route();
}

async function verifyToken() {
  try { await api("/api/state"); }
  catch (err) {
    // 401 已由 unauthorized 事件打开令牌门；网络失败需提示先启动服务
    if (err.code !== 401) showTokenGate("无法连接本地服务：请先启动 recon-agent Web 控制台，再输入访问令牌。");
    return;
  }
  enterConsole();
}

/* ================= 全局事件 ================= */
function bindGlobal() {
  window.addEventListener("hashchange", route);
  window.addEventListener("online", () => { net.online = true; emit("net", { ...net }); });
  window.addEventListener("offline", () => { net.online = false; emit("net", { ...net }); });
  // 回到前台时立即重连，而不是等退避计时器
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && getToken()) connectWS();
  });
  window.addEventListener("unhandledrejection", (e) => console.error("[recon-web] 未处理的 Promise 拒绝", e.reason));

  on("net", renderNet);
  on("ui:error", ({ message }) => toast(message, "err"));
  on("unauthorized", () => { disconnectWS(); showTokenGate("访问令牌无效或已变更（服务可能已重启），请输入新令牌。"); });
  on("server_restarted", () => {
    toast("本地服务已重启：任务与会话列表已清空，令牌可能需要重新输入", "warn", { timeout: 8000 });
    const { panel, params } = parseHash(location.hash);
    if (PANELS[panel] && typeof PANELS[panel].load === "function" && !tokenGateOpen) PANELS[panel].load(params);
  });
  on("log", updateUnread);
  on("logs_cleared", () => { resetActivityUnread(); updateUnread(); });
  // 任务结束的通知由 panel-tasks 统一发出（带「详情」入口），外壳不重复提示

  document.addEventListener("keydown", (e) => {
    if (!(e.ctrlKey || e.metaKey) || e.key.toLowerCase() !== "k") return;
    e.preventDefault();
    if (palette.open) { closePalette(); return; }
    // 已有其他弹窗（门控 / 确认框）置顶时不叠加命令面板
    const blocking = [...document.querySelectorAll(".modal-host")].some((el) => el.id !== "palette" && !el.classList.contains("hidden"));
    if (!blocking && !tokenGateOpen) openPalette();
  });
}

function bindShell() {
  $("#nav-toggle").onclick = toggleSidebar;
  $("#sidebar-backdrop").onclick = () => setSidebar("closed");
  // 抽屉形态下点击导航项后收起（hash 未变时不会触发 route）
  $("#nav").addEventListener("click", (e) => { if (mqDrawer.matches && e.target.closest("a")) setSidebar("closed"); });
  $("#theme-btn").onclick = cycleTheme;
  $("#palette-btn").onclick = () => openPalette();
  $("#log-btn").onclick = () => { resetActivityUnread(); updateUnread(); openActivityStream() };
  systemLight.addEventListener("change", applyTheme);
}

/* ================= 启动 ================= */
function hydrateIcons() {
  // 静态占位：<div class="search" data-icon="search"> / <button data-icon="menu"> → 首个子节点插入 svg
  $$("[data-icon]").forEach((el) => { el.insertAdjacentHTML("afterbegin", icon(el.dataset.icon)); });
}

function boot() {
  // 启动日志打印的地址形如 /?token=…：存入会话存储后从地址栏清除（保留 hash 深链）
  const url = new URL(location.href);
  const urlToken = url.searchParams.get("token");
  if (urlToken) {
    setToken(urlToken);
    url.searchParams.delete("token");
    history.replaceState(null, "", `${url.pathname}${url.search}${url.hash}`);
  }
  hydrateIcons();
  renderNav();
  initSidebar();
  applyTheme();
  bindShell();
  bindGate();
  trackActivityUnread();   // 先于 updateUnread 订阅：同一事件内先计数再刷新角标
  bindGlobal();
  for (const p of Object.values(PANELS)) if (typeof p.bind === "function") p.bind();
  renderNet();
  updateUnread();
  route();                 // 先切换面板骨架；令牌校验通过后才由 enterConsole 触发加载
  if (getToken()) verifyToken();
  else showTokenGate("未检测到访问令牌。");
}

boot();
