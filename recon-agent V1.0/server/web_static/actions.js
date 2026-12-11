/* recon-agent Web 控制台 — 跨面板动作层：导航 / 活动流抽屉 / 任务详情抽屉。
   面板模块与外壳（app.js）都依赖本层，彼此之间不直接引用，避免循环依赖。 */
import {
  $, KIND_HOME, api, buildHash, debounce, elapsedSec, esc, fmtDuration, guard, latestStage, logs, on,
  post,
} from "./core.js";
import {
  badge, bindActions, confirmBox, copyText, createLogFeed, downloadText, emptyState, icon, kindBadge, kvGrid,
  levelPips, mountLevelChips, openDrawer, raw, shortId, skeleton, statusBadge, toast,
} from "./components.js";

/* ================= 导航 ================= */
export function goto(panel, params) { location.hash = buildHash(panel, params); }
export const viewReport = (name) => goto("reports", { view: name });

const onSource = (src) => (src.scanId ? openTaskDetail(src.scanId) : goto("session", { s: src.sessionId }));

/* ================= 活动流抽屉（全部任务与服务日志） ================= */
const lineText = (e) => `[${e.ts}] [${e.level}]${e.scan_id ? ` [${e.scan_id}]` : e.session_id ? ` [${e.session_id}]` : ""} ${e.text}`;

let activityFeed = null;
let unread = 0, unreadErr = 0;

/** 自上次打开活动流以来的新日志条数（顶栏角标）。 */
export const activityUnread = () => ({ count: unread, errors: unreadErr });
export function resetActivityUnread() { unread = 0; unreadErr = 0; }
/** 抽屉未打开时累计新日志；由 app 启动时调用一次。 */
export function trackActivityUnread() {
  on("log", (e) => {
    if (activityFeed) return;
    unread = Math.min(999, unread + 1);
    if (e.level === "err") unreadErr += 1;
  });
}

export function openActivityStream({ scanId = "", sessionId = "" } = {}) {
  const d = openDrawer({
    title: "活动流", subtitle: "服务端日志实时推送 · 断线重连自动去重", size: "lg",
    onClose: () => { activityFeed?.destroy(); activityFeed = null; levelChips.destroy(); },
  });
  d.body.classList.add("drawer-body-fill");
  d.body.innerHTML = `
    <div class="toolbar">
      <div class="chips" id="act-levels" role="group" aria-label="日志级别（可多选）"></div>
      <div class="search grow"><input class="input" id="act-q" placeholder="筛选日志文本" aria-label="筛选日志" autocomplete="off"></div>
      <button class="btn sm" id="act-pause" aria-pressed="false">暂停</button>
      <button class="btn sm" id="act-dl" title="按当前筛选下载">下载</button>
      <button class="btn sm" id="act-copy" title="按当前筛选复制">复制</button>
      <button class="btn sm danger" id="act-clear">清空</button>
    </div>
    <div id="act-source" class="row"></div>
    <div id="act-feed" class="fill"></div>`;
  const body = d.body;
  activityFeed = createLogFeed($("#act-feed", body), { scanId, sessionId, limit: 800, onSource });
  const levelChips = mountLevelChips($("#act-levels", body), activityFeed);

  const renderSource = () => {
    const src = scanId ? `任务 ${scanId}` : sessionId ? `会话 ${sessionId}` : "";
    $("#act-source", body).innerHTML = src
      ? `<span class="badge acc">${icon(src.startsWith("任务") ? "tasks" : "session", 11)} ${esc(src)}</span><button class="btn sm" id="act-clear-src">显示全部来源</button>`
      : '<span class="muted">全部来源</span>';
  };
  renderSource();

  body.addEventListener("click", async (e) => {
    const btn = e.target.closest("button[id]");
    if (!btn) return;
    const lines = logs.all().filter(activityFeed.match).map(lineText);
    if (btn.id === "act-pause") {
      const paused = !activityFeed.state.paused;
      activityFeed.setPaused(paused);
      btn.setAttribute("aria-pressed", String(paused));
      btn.textContent = paused ? "继续" : "暂停";
    } else if (btn.id === "act-dl" || btn.id === "act-copy") {
      if (!lines.length) return toast("当前筛选下没有日志", "warn");
      if (btn.id === "act-dl") downloadText(lines.join("\n"), `recon-activity-${Date.now()}.log`);
      else await copyText(lines.join("\n"), `已复制 ${lines.length} 行日志`);
    } else if (btn.id === "act-clear") {
      logs.clear();
    } else if (btn.id === "act-clear-src") {
      scanId = ""; sessionId = "";
      activityFeed.setSource({});
      renderSource();
      levelChips.render();
    }
  });
  $("#act-q", body).addEventListener("input", (e) => activityFeed.setQuery(e.target.value));
  return d;
}

/* ================= 任务详情抽屉（对标 ARTEX「任务 · 执行过程」） ================= */
let detailCleanup = null;

/** 「复跑」参数：只带入目标与运行选项；授权声明必须由操作者重新勾选（HARD）。 */
export function rerunParams(scan) {
  const p = { target: scan.target };
  if (scan.kind === "cascade") {
    p.level = String(scan.level || 1);
    if (scan.serial) p.serial = "1";
  }
  if (scan.kind === "custom" && scan.tools && scan.tools.length) p.tools = scan.tools.join(",");
  if (scan.kind !== "pipeline" && scan.agents) p.agents = String(scan.agents);
  if (scan.kind !== "pipeline" && scan.auto_confirm) p.auto_confirm = "1";
  if (scan.note) p.note = scan.note;
  return p;
}

const yesNo = (v, yes, no = "否") => (v ? yes : no);

export async function openTaskDetail(scanId) {
  const d = openDrawer({
    title: "任务详情", size: "lg",
    onClose: () => { detailCleanup?.(); detailCleanup = null; },
  });
  const body = d.body;
  body.innerHTML = skeleton(5);
  const data = await guard(api("/api/scans"));
  if (!body.isConnected) return;   // 等待期间抽屉已被关闭
  const scan = data && Array.isArray(data.scans) ? data.scans.find((s) => s.scan_id === scanId) : null;
  if (!scan) {
    body.innerHTML = emptyState("任务不存在：任务列表保存在服务进程内存中，服务重启后清空", "alert");
    return;
  }
  d.setTitle(`任务 · ${scan.target}`);

  body.innerHTML = `
    <div id="td-head" class="row"></div>
    <div id="td-stage" class="callout" hidden></div>
    <div class="row" id="td-actions"></div>
    <div><div class="drawer-section-title">参数</div><div id="td-meta" class="kv-grid cols-2"></div></div>
    <div id="td-summary" hidden><div class="drawer-section-title">执行汇总</div><div id="td-summary-body"></div></div>
    <div><div class="drawer-section-title">该目标的报告 <span class="faint">按时间倒序，最多 6 份</span></div><div id="td-reports" class="row"></div></div>
    <div><div class="drawer-section-title">执行过程 <span class="faint">该任务产生的日志 · 实时</span></div>
      <div id="td-feed" class="feed-side"></div></div>`;
  const feed = createLogFeed($("#td-feed", body), { scanId, limit: 800, onSource });

  const renderHead = () => {
    const sec = elapsedSec(scan.started, scan.finished);
    $("#td-head", body).innerHTML = `<span class="td-target">${esc(scan.target)}</span>${kindBadge(scan.kind)}` +
      `${statusBadge(scan.status)}${raw(levelPips(scan.level, scan.gate_level))}` +
      `<span class="spacer"></span><span class="muted mono">${esc(shortId(scan.scan_id))}</span>` +
      `<span class="muted mono">${scan.finished ? "耗时" : "已运行"} ${sec == null ? "—" : fmtDuration(sec)}</span>`;
    if (scan.error) $("#td-head", body).insertAdjacentHTML("beforeend", `<div class="callout danger mt-8">${esc(scan.error)}</div>`);
  };
  const renderStage = () => {
    const box = $("#td-stage", body);
    const stage = scan.status === "running" ? latestStage(logs.all(), scanId) : "";
    box.hidden = !stage;
    if (stage) box.innerHTML = `<strong>当前阶段：</strong>${esc(stage)}`;
  };
  const renderMeta = () => {
    $("#td-meta", body).innerHTML = kvGrid([
      ["任务号", scan.scan_id],
      ["级别", raw(`${levelPips(scan.level, scan.gate_level)} <span class="muted">请求 L${scan.level ?? "—"} · 门控已解锁 L${scan.gate_level ?? 0}</span>`)],
      ["开始", scan.started || "—"],
      ["结束", scan.finished || "—"],
      ["退出码", scan.exit ?? "—"],
      ["agent 并发", scan.agents ? `${scan.agents}` : "默认"],
      ["执行路径", scan.kind === "pipeline" ? "—" : yesNo(scan.serial, "串行（--serial）", "多 agent 并发")],
      ["门控确认", scan.kind === "pipeline" ? "不涉及" : yesNo(scan.auto_confirm, "自动（--auto-confirm）", "浏览器逐字输入")],
      ["授权背景", scan.note || "（未提供；授权声明见审计日志）"],
      ["工具清单", scan.kind === "custom" ? raw((scan.tools || []).map((t) => badge(t, "acc")).join(" ")) : "—"],
    ]);
  };
  const renderSummary = () => {
    const box = $("#td-summary", body);
    const s = scan.summary || {};
    if (scan.kind !== "custom" || !Object.keys(s).length) { box.hidden = true; return; }
    box.hidden = false;
    const executed = Object.entries(s.executed || {});
    $("#td-summary-body", body).innerHTML = kvGrid([
      ["工具调用", `${s.calls ?? 0} 次 · 成功 ${s.successes ?? 0}`],
      ["达到级别", `L${s.level_reached ?? "—"}`],
      ["跳过项", (s.skipped || []).join(", ") || "无"],
    ]) + (executed.length ? `<div class="chips mt-8">${executed.map(([name, v]) =>
      `<span class="badge ${v.ok ? "ok" : "bad"}">${esc(name)} · ${v.calls} 次 · ${v.ok ? "成功" : "失败"}</span>`).join("")}</div>` : "");
  };
  const renderReports = () => {
    const names = scan.reports || [];
    $("#td-reports", body).innerHTML = names.length
      ? names.map((n) => `<button class="btn sm" data-report="${esc(n)}">${icon("eye", 13)} ${esc(n)}</button>`).join(" ")
      : '<span class="muted">暂无（任务完成后产出）</span>';
  };
  const renderActions = () => {
    const running = scan.status === "running";
    const hasGate = scan.kind !== "pipeline";
    $("#td-actions", body).innerHTML =
      (running && hasGate ? '<button class="btn sm" data-act="abort">优雅中止</button>' : "") +
      (running ? '<button class="btn sm danger" data-act="cancel">强制取消</button>' : "") +
      (!running ? `<button class="btn sm primary" data-act="rerun">${icon("refresh", 13)} 复跑</button>` : "") +
      `<button class="btn sm" data-act="copy">${icon("copy", 13)} 复制目标</button>` +
      `<button class="btn sm" data-act="activity">${icon("activity", 13)} 在活动流中查看</button>`;
  };
  const renderAll = () => { renderHead(); renderStage(); renderMeta(); renderSummary(); renderReports(); renderActions(); };
  renderAll();

  bindActions(body, {
    async abort() {
      const r = await post(`/api/scan/${scanId}/abort`);
      toast(r.ok ? r.message : r.error, r.ok ? "ok" : "err");
      if (r.ok) renderActions();   // 优雅中止已请求：等待任务结束事件刷新状态
    },
    async cancel() {
      if (!(await confirmBox({ title: "强制取消", danger: true, okText: "取消任务",
        text: "强制取消不产出报告（状态文件保留，可续跑）。确认取消该任务？" }))) return;
      const r = await post(`/api/scan/${scanId}/cancel`);
      toast(r.ok ? r.message : r.error, r.ok ? "ok" : "err");
    },
    rerun() { d.close(); goto(KIND_HOME[scan.kind] || "scan", rerunParams(scan)); },
    copy() { copyText(scan.target, "目标已复制"); },
    activity() { openActivityStream({ scanId }); },
    report(el) { d.close(); viewReport(el.dataset.report); },
  });

  const offs = [
    on("scan_status", (m) => {
      if (!m.scan || m.scan.scan_id !== scanId) return;
      Object.assign(scan, m.scan);
      renderAll();
    }),
    on("log", debounce(() => { if (body.isConnected) renderStage(); }, 300)),
  ];
  detailCleanup = () => { feed.destroy(); offs.forEach((off) => off()); };
}
