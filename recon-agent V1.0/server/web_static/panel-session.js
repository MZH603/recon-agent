/* 面板：LLM 会话（LangGraph · 受控采集 REPL）。
   多会话切换 / Markdown 渲染 / 执行记录时间线（对标 ARTEX「会话 / 工具调用」）/ 会话运行日志 / 快捷命令。
   当前会话 id 存 sessionStorage：页面刷新后自动回到原会话（会话本身保存在服务进程内存 + SQLite）。 */
import {
  $, $$, api, buildHash, esc, fmtDuration, fmtNum, getActivePanel, guard, mdRender, on, post, tabState,
} from "./core.js";
import {
  confirmBox, copyText, createLogFeed, emptyState, icon, inputBox, setLoading, toast,
} from "./components.js";

const CUR_KEY = "session_id";
const EVENTS_MAX = 300;
const POLL_MS = 4000;
const INPUT_MAX = 4000;

const ses = {
  current: "", sessions: [], state: null, busy: false,
  events: new Map(),     // session_id → [event]（执行记录）
  shown: new Map(),      // session_id → 已渲染的消息条数（增量渲染）
  feed: null,            // 当前会话的运行日志流
  history: [],           // 输入历史（↑ / ↓ 回溯）
  echo: null,            // 本轮回显 { atCount }
  pendingSig: "",
};
let pollTimer = null;

const now = () => new Date().toLocaleTimeString("zh-CN", { hour12: false });
const atBottom = (el) => el.scrollHeight - el.scrollTop - el.clientHeight < 48;
const statusClass = (st) => (st === "running" || st === "paused" ? "warn" : st === "error" ? "bad" : "acc");

function upsert(session) {
  const i = ses.sessions.findIndex((s) => s.session_id === session.session_id);
  if (i >= 0) ses.sessions[i] = { ...ses.sessions[i], ...session };
  else ses.sessions.push(session);
}

/* ================= 会话切换 ================= */
function renderTabs() {
  $("#session-tabs").innerHTML = ses.sessions.length ? ses.sessions.map((s) => {
    const on = s.session_id === ses.current;
    return `<button class="session-tab${on ? " active" : ""}" role="tab" aria-selected="${on}" data-s="${esc(s.session_id)}">
      <span class="badge ${statusClass(s.status)}">${esc(s.status_label || s.status || "—")}</span>
      <span class="mono">${esc(s.target)}</span></button>`;
  }).join("") : '<span class="muted">尚无活动会话：在下方开始一个新会话</span>';
}

function mountWorkArea() {
  const feed = $("#chat-feed");
  feed.innerHTML = "";
  ses.shown.delete(ses.current);
  const events = $("#session-events");
  events.innerHTML = "";
  delete events.dataset.count;
  ses.feed?.destroy();
  ses.feed = createLogFeed($("#session-runlog"), { sessionId: ses.current, limit: 400 });
  renderEvents();
}

async function selectSession(id) {
  if (id === ses.current) return;
  ses.current = id;
  tabState.set(CUR_KEY, id);
  history.replaceState(null, "", buildHash("session", { s: id }));   // 不触发路由，仅同步地址栏
  renderTabs();
  mountWorkArea();
  $("#session-work").hidden = false;
  await refreshState();
}

function dropSession(id, message) {
  ses.sessions = ses.sessions.filter((s) => s.session_id !== id);
  ses.events.delete(id);
  ses.shown.delete(id);
  if (ses.current === id) {
    ses.current = "";
    ses.state = null;
    tabState.del(CUR_KEY);
    $("#session-work").hidden = true;
    history.replaceState(null, "", buildHash("session"));
  }
  renderTabs();
  if (message) toast(message, "info");
}

async function refreshState({ quiet = false } = {}) {
  if (!ses.current) return;
  const d = await guard(api(`/api/session/${encodeURIComponent(ses.current)}/state`), { quiet: true });
  if (!d || d.ok !== true) {
    if (d && d.error && /不存在/.test(d.error)) dropSession(ses.current, "会话已不存在（服务可能已重启）");
    else if (!quiet && d && d.error) toast(d.error, "err");
    return;
  }
  upsert(d.session);
  render(d.session);
}

/* ================= 渲染 ================= */
function bubble(m) {
  const div = document.createElement("div");
  if (typeof m === "string") {
    div.className = "chat-msg assistant";
    div.innerHTML = mdRender(m);
    return div;
  }
  const role = m && m.role;
  const content = typeof (m && m.content) === "string" ? m.content : JSON.stringify((m && m.content) ?? m, null, 2);
  if (role === "user") { div.className = "chat-msg user"; div.textContent = content; }
  else if (role === "assistant") { div.className = "chat-msg assistant"; div.innerHTML = mdRender(content); }
  else {   // tool / 其它角色：折叠显示
    div.className = "chat-msg sys";
    div.innerHTML = `<details><summary>${esc(role || "记录")}${m && m.name ? ` · ${esc(m.name)}` : ""}</summary>` +
      `<pre class="md-raw">${esc(String(content).slice(0, 2000))}</pre></details>`;
  }
  return div;
}

/** 增量渲染：只追加新消息；本轮流式回答用独立气泡原地更新（不重绘整个对话）。 */
function renderMessages(st) {
  const feed = $("#chat-feed");
  // system 提示词不展示；/new 之后历史变短则整体重绘
  const shown = (Array.isArray(st.messages) ? st.messages : [])
    .filter((m) => !(m && typeof m === "object" && m.role === "system"));
  let count = ses.shown.get(ses.current) || 0;
  const stick = atBottom(feed);
  if (count > shown.length) { feed.innerHTML = ""; count = 0; }
  feed.querySelector(".empty-state")?.remove();
  for (; count < shown.length; count++) feed.appendChild(bubble(shown[count]));
  ses.shown.set(ses.current, count);

  // 本地回显：服务端历史里出现这条输入后移除；整体重绘后尚未落库的回显要补回
  let echo = feed.querySelector(".chat-msg.user.echo");
  if (ses.echo) {
    if (shown.length > ses.echo.atCount) {
      ses.echo = null;
      echo?.remove();
    } else if (!echo) {
      echo = document.createElement("div");
      echo.className = "chat-msg user echo";
      echo.textContent = ses.echo.text;
      feed.appendChild(echo);
    }
  } else echo?.remove();

  let live = feed.querySelector(".chat-msg.assistant.live");
  if (st.answer) {
    if (!live) { live = document.createElement("div"); live.className = "chat-msg assistant live"; feed.appendChild(live); }
    if (live._sig !== st.answer) { live._sig = st.answer; live.innerHTML = mdRender(st.answer); }
  } else live?.remove();

  if (!feed.children.length && !ses.echo) feed.innerHTML = emptyState("向 Agent 下达任务，或回答它的提问", "session");
  if (stick) feed.scrollTop = feed.scrollHeight;
}

function renderPending(st) {
  const box = $("#chat-pending");
  const pending = st && st.pending;
  if (!pending) { box.innerHTML = ""; ses.pendingSig = ""; return; }
  const sig = JSON.stringify(pending);
  const options = Array.isArray(pending.options) ? pending.options : [];
  box.innerHTML = `<div class="chat-pending-card" role="status">
      <div class="q">${icon("alert", 14)} 等待你的输入${pending.kind ? `（${esc(pending.kind)}）` : ""}：\n${esc(pending.question || "")}</div>
      ${options.length ? `<div class="row">${options.map((o) => `<button class="btn sm opt" data-opt="${esc(String(o))}">${esc(String(o))}</button>`).join("")}</div>` : ""}
    </div>`;
  $$("[data-opt]", box).forEach((b) => { b.onclick = () => say(b.dataset.opt); });
  if (sig !== ses.pendingSig) {   // 仅在提问首次出现时聚焦输入框（轮询不抢焦点）
    ses.pendingSig = sig;
    if (!ses.busy) $("#chat-form").text.focus();
  }
}

function setBusy(busy) {
  const btn = $("#chat-send");
  btn.disabled = busy;
  btn.innerHTML = busy ? '<span class="spinner" aria-hidden="true"></span>执行中' : "发送";
  if (!ses.state || ses.state.session_id !== ses.current) return;
  const running = busy || ses.state.status === "running";
  const el = $("#session-status");
  el.textContent = running ? "执行中" : (ses.state.status_label || ses.state.status || "—");
  el.className = `badge ${running ? "warn" : statusClass(ses.state.status)}`;
}

function render(s) {
  if (!s || s.session_id !== ses.current) return;
  ses.state = s;
  const st = s.state || {};
  $("#session-target").textContent = s.target;
  const usage = [];
  if (st.session_used_tokens != null) usage.push(`tokens ${fmtNum(st.session_used_tokens)}`);
  if (st.session_used_cost != null) usage.push(`cost $${st.session_used_cost}`);
  if (st.decisions != null) usage.push(`决策 ${st.decisions} · 动作 ${st.actions}`);
  $("#session-usage").textContent = usage.join(" · ");
  renderMessages(st);
  renderPending(st);
  setBusy(ses.busy);
}

/* ================= 执行记录时间线 ================= */
const OUTCOME = { timeout: "超时", cancelled: "已取消", partial: "部分成功" };
/** 工具耗时：不足一分钟保留一位小数（否则都显示成 0s），更长走 fmtDuration。 */
const secs = (v) => (v < 60 ? `${Number(v).toFixed(1)}s` : fmtDuration(v));
const EVENT_TEXT = {
  model_start: () => "模型调用开始",
  model_end: (e) => `模型回复结束${e.success === false ? " · 失败" : ""}`,
  new_task: () => "开启新任务",
  completed: () => "任务完成",
  retry: () => "模型重试中",
  fallback: () => "切换备用模型",
  plan: (e) => `计划更新：${e.text || ""}`,
  pause: (e) => `暂停：${e.reason || (e.pending && e.pending.kind) || "等待输入"}`,
  context: (e) => `上下文 ${fmtNum(e.context_tokens)} / ${fmtNum(e.context_capacity)} tokens`,
  tool_start: (e) => `工具 ${e.name || "?"} 开始执行`,
  tool_wait: (e) => `等待工具 ${e.name || "?"} 返回 · ${Math.round(e.elapsed_seconds || 0)}s`,
  tool_end: (e) => `工具 ${e.name || "?"} ${OUTCOME[(e.result || {}).status] || (e.success === false ? "失败" : "成功")}` +
    (e.elapsed ? ` · ${secs(e.elapsed)}` : ""),
  tool_late: (e) => `工具 ${e.name || "?"} 迟到返回`,
  tool_cancelled: (e) => `工具 ${e.name || "?"} 已取消`,
};

function eventHtml(ev) {
  const kind = ev.kind || "";
  const cls = kind === "completed" ? "ok"
    : kind === "tool_end" ? (ev.success === false ? "err" : "ok")
      : ["pause", "retry", "fallback", "tool_cancelled", "tool_late"].includes(kind) ? "warn"
        : kind === "model_end" && ev.success === false ? "err" : "";
  const text = (EVENT_TEXT[kind] || ((e) => `· ${e.kind || "事件"}`))(ev);
  const detail = kind === "tool_start" && ev.arguments ? ev.arguments
    : kind === "tool_end" && ev.result ? ev.result : null;
  return `<div class="tl-item ${cls}"><span class="tl-time">${esc(ev.at || "")}</span>
      <span class="tl-text">${esc(text)}</span>
      ${detail != null ? `<details class="tl-detail"><summary>详情</summary><pre>${esc(JSON.stringify(detail, null, 1).slice(0, 600))}</pre></details>` : ""}
    </div>`;
}

function renderEvents() {
  const box = $("#session-events");
  const list = ses.events.get(ses.current) || [];
  const stick = atBottom(box);
  let from = Number(box.dataset.count || 0);
  if (from > list.length) { box.innerHTML = ""; from = 0; }
  if (list.length) box.querySelector(".empty-state")?.remove();
  for (; from < list.length; from++) box.insertAdjacentHTML("beforeend", eventHtml(list[from]));
  box.dataset.count = String(from);
  if (!list.length && !box.children.length) box.innerHTML = emptyState("暂无执行记录", "activity");
  if (stick) box.scrollTop = box.scrollHeight;
}

function onSessionEvent(m) {
  if (!m.session_id) return;
  const list = ses.events.get(m.session_id) || [];
  list.push({ ...(m.event || {}), at: now() });
  if (list.length > EVENTS_MAX) list.splice(0, list.length - EVENTS_MAX);
  ses.events.set(m.session_id, list);
  if (m.session_id === ses.current && getActivePanel() === "session") renderEvents();
}

/* ================= 动作 ================= */
async function startSession(form) {
  const status = form.querySelector('[role="status"]');
  const target = form.elements.target.value.trim();
  if (!target) { toast("请填写目标域名", "warn"); form.elements.target.focus(); return; }
  const restore = setLoading(form.querySelector('button[type="submit"]'), "建立中…");
  try {
    const r = await post("/api/session/start", {
      target,
      model: form.elements.model.value.trim() || null,
      resume_id: form.elements.resume_id.value.trim() || null,
    });
    restore();
    if (!r.ok) { status.textContent = r.error || "会话建立失败"; toast(r.error || "会话建立失败", "err"); return; }
    status.textContent = "";
    upsert(r.session);
    ses.current = r.session.session_id;
    tabState.set(CUR_KEY, ses.current);
    history.replaceState(null, "", buildHash("session", { s: ses.current }));
    renderTabs();
    mountWorkArea();
    $("#session-work").hidden = false;
    render(r.session);
    form.elements.resume_id.value = "";
    toast(`会话已建立：${r.session.target}`, "ok");
  } catch (err) {
    restore();
    if (err.code !== 401) { status.textContent = err.message; toast(err.message, "err"); }
  }
}

/** 发送一轮输入。请求会阻塞到本轮结束（可能数分钟），期间界面由 WS 事件 + 轮询驱动。 */
async function say(rawText) {
  const text = String(rawText ?? "").trim();
  if (!text || !ses.current) return;
  if (ses.busy) { toast("上一轮仍在执行：请等待完成，或先 stop / abort", "warn"); return; }
  if (text.length > INPUT_MAX) { toast(`输入过长（上限 ${INPUT_MAX} 字符）`, "warn"); return; }
  ses.history = [text, ...ses.history].slice(0, 20);
  const feed = $("#chat-feed");
  feed.querySelector(".empty-state")?.remove();
  feed.querySelector(".chat-msg.user.echo")?.remove();
  feed.querySelector(".chat-msg.assistant.live")?.remove();
  const echo = document.createElement("div");
  echo.className = "chat-msg user echo";
  echo.textContent = text;
  feed.appendChild(echo);
  feed.scrollTop = feed.scrollHeight;
  ses.echo = { text, atCount: ses.shown.get(ses.current) || 0 };
  ses.busy = true;
  setBusy(true);
  try {
    const r = await post(`/api/session/${encodeURIComponent(ses.current)}/say`, { text });
    if (r.ok) render(r.session);
    else toast(r.error || "发送失败", "err");
  } catch (err) {
    if (err.code !== 401) toast(err.message, "err");
  } finally {
    ses.busy = false;
    await refreshState({ quiet: true });
    setBusy(false);
  }
}

async function command(text, okMsg) {
  if (!ses.current) return;
  try {
    const r = await post(`/api/session/${encodeURIComponent(ses.current)}/command`, { text });
    toast(r.ok ? okMsg : (r.error || "命令未生效"), r.ok ? "ok" : "err");
    if (r.ok && r.session) render(r.session);
  } catch (err) {
    if (err.code !== 401) toast(err.message, "err");
  }
}

async function stopSession(abort) {
  if (!ses.current) return;
  if (abort && !(await confirmBox({
    title: "abort 中止", danger: true, okText: "中止",
    text: "abort 立即中止当前任务，未保存的中间进度将丢失，且不可撤销。确认中止？",
  }))) return;
  try {
    const r = await post(`/api/session/${encodeURIComponent(ses.current)}/stop`, { abort });
    toast(r.ok ? (abort ? "已中止（不可撤销）" : "已保存并停止") : (r.error || "操作失败"), r.ok ? "ok" : "err");
    if (r.ok && r.session) render(r.session);
  } catch (err) {
    if (err.code !== 401) toast(err.message, "err");
  }
}

async function closeSession() {
  if (!ses.current) return;
  const resume = (ses.state || {}).resume_id || "";
  if (!(await confirmBox({
    title: "关闭会话", okText: "关闭",
    text: `关闭 ${ses.current}？会话状态已持久化（SQLite），之后可用会话 ID 重新恢复。${resume ? `\n恢复 ID：${resume}` : ""}`,
  }))) return;
  try {
    const r = await post(`/api/session/${encodeURIComponent(ses.current)}/close`);
    const message = r.message || r.error || "会话已关闭";
    dropSession(ses.current, r.ok ? message : "");
    if (!r.ok) toast(message, "err");
  } catch (err) {
    if (err.code !== 401) toast(err.message, "err");
  }
}

async function setBudget() {
  if (!ses.current) return;
  const value = await inputBox({
    title: "费用预算", okText: "设置",
    text: "设置本任务的费用上限（USD）。达到上限后任务会暂停并等待处理；留空提交则不修改。",
    placeholder: "例如 2.5",
    validate: (v) => (!v ? "请输入金额" : !(Number(v) > 0) ? "必须是大于 0 的数字" : null),
  });
  if (value == null) return;
  await command(`/budget cost ${Number(value)}`, `费用预算已设为 $${Number(value)}`);
}

/* ================= 面板装配 ================= */
async function loadSessionPanel(params = new URLSearchParams()) {
  const d = await guard(api("/api/state"), { quiet: true });
  if (d && d.ok) ses.sessions = d.sessions || [];
  const wanted = params.get("s") || ses.current || tabState.get(CUR_KEY, "");
  const known = !!wanted && ses.sessions.some((s) => s.session_id === wanted);
  if (wanted && !known) tabState.del(CUR_KEY);   // 服务重启后内存中的会话已丢失
  const changed = known && wanted !== ses.current;
  ses.current = known ? wanted : "";
  if (known) tabState.set(CUR_KEY, ses.current);
  renderTabs();
  if (!ses.current) { $("#session-work").hidden = true; return; }
  if (changed || $("#session-work").hidden) { mountWorkArea(); $("#session-work").hidden = false; }
  await refreshState();
  if (!pollTimer) pollTimer = setInterval(() => {
    if (getActivePanel() === "session" && ses.current) refreshState();
  }, POLL_MS);
}

function autosize(area) {
  area.style.height = "auto";
  area.style.height = `${Math.min(160, area.scrollHeight)}px`;
}

function bindSession() {
  $("#session-form").addEventListener("submit", (e) => { e.preventDefault(); startSession(e.target); });
  $("#session-tabs").addEventListener("click", (e) => {
    const tab = e.target.closest(".session-tab");
    if (tab) selectSession(tab.dataset.s);
  });
  const area = $("#chat-form").text;
  $("#chat-form").addEventListener("submit", (e) => {
    e.preventDefault();
    if (ses.busy || !area.value.trim()) return;
    const text = area.value;
    area.value = "";
    autosize(area);
    say(text);
  });
  area.addEventListener("input", () => autosize(area));
  area.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey && !e.isComposing) { e.preventDefault(); $("#chat-form").requestSubmit(); }
    else if (e.key === "ArrowUp" && (area.value === "" || area.selectionStart === 0)) {
      const prev = ses.history[0];
      if (prev) { e.preventDefault(); area.value = prev; autosize(area); area.setSelectionRange(0, 0); }
    }
  });
  // 聊天区内的站内锚点链接不应触发单页路由
  $("#chat-feed").addEventListener("click", (e) => {
    const a = e.target.closest('a[href^="#"]');
    if (a) e.preventDefault();
  });
  $("#session-new").onclick = () => command("/new", "已开启新任务");
  $("#session-report").onclick = async () => {
    if (!ses.current) return;
    const restore = setLoading($("#session-report"), "生成中…");
    try {
      const r = await post(`/api/session/${encodeURIComponent(ses.current)}/report`,
        { format: $("#session-report-format").value });
      restore();
      if (!r.ok) { toast(r.error || "报告生成失败", "err"); return; }
      toast(`会话报告已生成：${r.selected}`, "ok",
        { timeout: 9000, action: { label: "复制路径", onClick: () => copyText(r.selected, null) } });
    } catch (err) {
      restore();
      if (err.code !== 401) toast(err.message, "err");
    }
  };
  $("#session-stop").onclick = () => stopSession(false);
  $("#session-abort").onclick = () => stopSession(true);
  $("#session-close").onclick = closeSession;
  $("#session-quick").innerHTML = [
    ["状态", "让 Agent 汇报当前进度"], ["报告", "让 Agent 汇总阶段性结论"],
    ["继续", "在暂停后指示继续推进"],
  ].map(([label, tip]) => `<button class="chip" data-say="${esc(label)}" title="${esc(tip)}">${esc(label)}</button>`).join("") +
    `<button class="chip" id="session-budget" title="设置本任务费用上限（/budget cost USD）">/budget</button>`;
  $("#session-quick").addEventListener("click", (e) => {
    const chip = e.target.closest("[data-say]");
    if (chip) say(chip.dataset.say);
  });
  $("#session-budget").onclick = setBudget;
  $("#session-side-tabs").addEventListener("click", (e) => {
    const tab = e.target.closest(".tab");
    if (!tab) return;
    $$("#session-side-tabs .tab").forEach((t) => {
      const on = t === tab;
      t.classList.toggle("active", on);
      t.setAttribute("aria-selected", String(on));
    });
    $("#session-events").hidden = tab.dataset.t !== "events";
    $("#session-runlog").hidden = tab.dataset.t !== "runlog";
  });
  on("session_status", (m) => {
    if (!m.session) return;
    upsert(m.session);
    if (m.session.session_id === ses.current && !ses.busy) render(m.session);
    if (getActivePanel() === "session") renderTabs();
  });
  on("session_event", onSessionEvent);
  on("session_closed", (m) => {
    const target = (ses.sessions.find((s) => s.session_id === m.session_id) || {}).target || m.session_id;
    dropSession(m.session_id, `会话已关闭：${target}`);
  });
}

export const PANELS = {
  session: { title: "LLM 会话", group: "workbench", icon: "session", wide: true, load: loadSessionPanel, bind: bindSession },
};
