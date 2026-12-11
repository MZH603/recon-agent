/* recon-agent Web 控制台 — 核心层：纯函数 / API / WebSocket / 渲染器。
   无构建 / 无 CDN / 原生 ES 模块。纯函数集中在本文件（tests/web/*.test.mjs 直接导入做单测），
   模块顶层不触碰 DOM，保证 node 可导入。
   鉴权：token 存 sessionStorage（随标签页失效）；WS 接收日志流 / 门控提示 / 任务与会话事件。 */
"use strict";

// ================= DOM 快捷 =================
export const $ = (sel, root = document) => root.querySelector(sel);
export const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

// ================= 纯工具 =================
const ESC_MAP = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
export const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ESC_MAP[c]);
export const clamp = (n, lo, hi) => Math.min(hi, Math.max(lo, n));

export function debounce(fn, wait = 200) {
  let timer = null;
  const wrapped = (...args) => {
    clearTimeout(timer);
    timer = setTimeout(() => { timer = null; fn(...args); }, wait);
  };
  wrapped.cancel = () => { clearTimeout(timer); timer = null; };
  return wrapped;
}

const pad2 = (n) => String(n).padStart(2, "0");

/** 秒 → 紧凑时长（45s / 5m 03s / 2h 13m / 3d 4h）。 */
export function fmtDuration(sec) {
  const s = Math.max(0, Math.floor(Number(sec) || 0));
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m ${pad2(s % 60)}s`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ${pad2(Math.floor((s % 3600) / 60))}m`;
  return `${Math.floor(s / 86400)}d ${Math.floor((s % 86400) / 3600)}h`;
}

export function fmtBytes(n) {
  const b = Number(n) || 0;
  if (b < 1024) return `${b} B`;
  if (b < 1048576) return `${(b / 1024).toFixed(1)} KB`;
  return `${(b / 1048576).toFixed(1)} MB`;
}

export const fmtNum = (n) => Number(n ?? 0).toLocaleString("zh-CN");

/** 服务端时间串（"YYYY-MM-DD HH:MM:SS"，本地时区）→ Date；无法解析返回 null。 */
export function parseTime(s) {
  if (!s) return null;
  const d = new Date(String(s).replace(" ", "T"));
  return Number.isNaN(d.getTime()) ? null : d;
}

/** 任务耗时（秒）：已结束用起止差，进行中用到现在；缺起点返回 null。 */
export function elapsedSec(started, finished, now = Date.now()) {
  const a = parseTime(started);
  if (!a) return null;
  const b = parseTime(finished) || new Date(now);
  return Math.max(0, Math.floor((b - a) / 1000));
}

// ================= 路由（#/panel?k=v） =================
export function parseHash(hash) {
  const raw = String(hash ?? "").replace(/^#\/?/, "");
  const qAt = raw.indexOf("?");
  const path = (qAt >= 0 ? raw.slice(0, qAt) : raw).replace(/\/+$/, "");
  return { panel: path || "overview",
    params: new URLSearchParams(qAt >= 0 ? raw.slice(qAt + 1) : "") };
}

export function buildHash(panel, params) {
  const qs = params ? new URLSearchParams(params).toString() : "";
  return `#/${panel}${qs ? `?${qs}` : ""}`;
}

// ================= 口径标签 =================
export const SCAN_STATUS = {
  running: { cls: "warn", label: "运行中" },
  done: { cls: "ok", label: "已完成" },
  failed: { cls: "bad", label: "失败" },
  cancelled: { cls: "", label: "已取消" },
  error: { cls: "bad", label: "异常" },
};
export const KIND_LABEL = { cascade: "级联扫描", pipeline: "L1 流水线", custom: "编排" };
export const KIND_SHORT = { cascade: "级联", pipeline: "L1流水线", custom: "编排" };
export const LEVEL_CLASS = (lv) => (Number(lv) >= 3 ? "bad" : Number(lv) === 2 ? "warn" : "acc");
/** 各类扫描的启动面板（任务详情「复跑」跳转用）。 */
export const KIND_HOME = { cascade: "scan", pipeline: "pipeline", custom: "orchestrate" };

/** 任务当前阶段：该任务最近一条 section 级日志（如 "Stage L2 · 深度指纹"）。 */
export function latestStage(entries, scanId) {
  for (let i = entries.length - 1; i >= 0; i--) {
    const e = entries[i];
    if (e.scan_id === scanId && e.level === "section") return e.text;
  }
  return "";
}

/** 模糊匹配打分（子序列；连续命中与词首加分）；不匹配返回 -1。 */
export function fuzzyScore(query, text) {
  const t = String(text ?? "");
  const q = String(query ?? "").toLowerCase();
  if (!q) return 0;
  const lower = t.toLowerCase();
  let score = 0;
  const exact = lower.indexOf(q);
  if (exact === 0) score += 100;
  else if (exact >= 0) score += 60;
  let qi = 0, last = -2;
  for (let ti = 0; ti < lower.length && qi < q.length; ti++) {
    if (lower[ti] === q[qi]) {
      score += ti === last + 1 ? 8 : 1;
      if (ti === 0 || /[\s/_\-.:]/.test(lower[ti - 1])) score += 6;
      last = ti;
      qi++;
    }
  }
  return qi === q.length ? score - Math.floor(t.length / 20) : -1;
}

// ================= 日志环形缓冲 =================
export const LOG_RING_MAX = 3000;
const logBuf = [];
let logSeq = 0;          // 已入库的最大 seq（服务进程内单调递增；重连重放据此去重）
let serverStartedAt = 0; // 服务进程启动时刻（WS hello 帧）；变化 = 服务重启 → seq 基线重置

export const logs = {
  push(entry) {
    if (!entry || typeof entry !== "object") return false;
    if (typeof entry.seq === "number") {
      if (entry.seq <= logSeq) return false;
      logSeq = entry.seq;
    }
    logBuf.push(entry);
    if (logBuf.length > LOG_RING_MAX) logBuf.splice(0, logBuf.length - LOG_RING_MAX);
    return true;
  },
  /** 服务进程重启后 seq 从头计数：重置基线（否则新日志会被全部当作重复丢弃）。 */
  resetSequence() { logSeq = 0; },
  all() { return logBuf.slice(); },
  by(key, value) { return logBuf.filter((e) => e[key] === value); },
  /** 清空缓冲并广播 logs_cleared（已挂载的日志流组件同步清屏）。 */
  clear() { logBuf.length = 0; emit("logs_cleared"); },
  get size() { return logBuf.length; },
  get serverStartedAt() { return serverStartedAt; },
  set serverStartedAt(v) { serverStartedAt = v; },
};

// ================= 事件总线 =================
const listeners = new Map();
export function on(type, fn) {
  if (!listeners.has(type)) listeners.set(type, new Set());
  listeners.get(type).add(fn);
  return () => { listeners.get(type)?.delete(fn); };
}
export function emit(type, detail) {
  for (const fn of listeners.get(type) || []) {
    try { fn(detail); } catch (err) { console.error(`[bus] ${type}`, err); }
  }
}

let activePanel = "overview";
export const getActivePanel = () => activePanel;
export const setActivePanel = (id) => { activePanel = id; };

/** 仅当指定面板处于激活状态时才执行（WS 事件驱动刷新用；未激活面板进入时自会重载）。 */
export function whenActive(ids, fn, wait = 120) {
  return debounce(() => { if (ids.includes(activePanel)) fn(); }, wait);
}

// ================= 存储 =================
function safeArea(get) {
  try { return get(); } catch { return null; }
}
const prefsArea = safeArea(() => window.localStorage);
const sessionArea = safeArea(() => window.sessionStorage);
function areaGet(area, key) { return area ? safeArea(() => area.getItem(key)) : null; }
function areaSet(area, key, value) { if (area) safeArea(() => area.setItem(key, value)); }
function areaDel(area, key) { if (area) safeArea(() => area.removeItem(key)); }

/** 界面偏好（主题/侧栏等，非敏感）→ localStorage。 */
export const prefs = {
  get(key, fallback) {
    const raw = areaGet(prefsArea, `recon_${key}`);
    if (raw == null) return fallback;
    try { return JSON.parse(raw); } catch { return fallback; }
  },
  set(key, value) { areaSet(prefsArea, `recon_${key}`, JSON.stringify(value)); },
};
/** 页签级状态（当前会话 id 等）→ sessionStorage。 */
export const tabState = {
  get(key, fallback) {
    const raw = areaGet(sessionArea, `recon_${key}`);
    return raw == null ? fallback : raw;
  },
  set: (key, value) => areaSet(sessionArea, `recon_${key}`, value ?? ""),
  del: (key) => areaDel(sessionArea, `recon_${key}`),
};

// ================= 令牌与网络状态 =================
export const TOKEN_KEY = "recon_web_token";
export const WEB_TOKEN_HEADER = "X-Recon-Token";
let token = areaGet(sessionArea, TOKEN_KEY) || "";
export const getToken = () => token;
export function setToken(value) {
  token = value || "";
  if (token) areaSet(sessionArea, TOKEN_KEY, token); else areaDel(sessionArea, TOKEN_KEY);
}

export const net = {
  ws: "idle",            // idle | connecting | online | reconnecting
  online: typeof navigator === "undefined" ? true : navigator.onLine,
  down: false,           // 最近一次 REST 请求网络失败
};
function setNet(patch) { Object.assign(net, patch); emit("net", { ...net }); }

// ================= API =================
async function request(path, opts = {}) {
  const headers = Object.assign({}, opts.headers || {});
  headers[WEB_TOKEN_HEADER] = token;
  if (opts.body && !headers["Content-Type"]) headers["Content-Type"] = "application/json";
  let resp;
  try {
    resp = await fetch(path, { ...opts, headers });
  } catch (err) {
    setNet({ down: true });
    const e = new Error("无法连接本地服务（服务可能已停止）");
    e.code = "network";
    throw e;
  }
  if (net.down) setNet({ down: false });
  if (resp.status === 401) {
    emit("unauthorized");
    const e = new Error("访问令牌无效或已变更");
    e.code = 401;
    throw e;
  }
  return resp;
}

export async function api(path, opts = {}) {
  const resp = await request(path, opts);
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok && !data.error) data.error = `HTTP ${resp.status}`;
  return data;
}
export const post = (path, body) => api(path, { method: "POST", body: JSON.stringify(body ?? {}) });
export const get = (path) => api(path);

/** 二进制下载（CSV/日志导出）；非 2xx 抛错。 */
export async function apiBlob(path) {
  const resp = await request(path);
  if (!resp.ok) {
    const data = await resp.json().catch(() => ({}));
    throw new Error(data.error || `HTTP ${resp.status}`);
  }
  return resp.blob();
}

/** 统一加载错误出口：401 → 令牌门（app 监听 unauthorized）；其余 → ui:error 提示。失败返回 null。 */
export async function guard(promise, { quiet = false } = {}) {
  try { return await promise; }
  catch (err) {
    if (!quiet && err && err.code !== 401) emit("ui:error", { message: err.message || String(err) });
    return null;
  }
}

/** 工具目录缓存（工具目录 / 调用台 / 编排面板共用；含 inputSchema 与编排预设）。 */
export const catalog = {
  data: null, at: 0, inflight: null,
  async get({ ttl = 60000, force = false } = {}) {
    if (!force && this.data && Date.now() - this.at < ttl) return this.data;
    if (!force && this.inflight) return this.inflight;
    this.inflight = (async () => {
      const d = await api("/api/tools");
      if (d.ok) { this.data = d; this.at = Date.now(); emit("catalog", d); }
      return d.ok ? d : null;
    })().finally(() => { this.inflight = null; });
    return this.inflight;
  },
};

// ================= WebSocket =================
const PING_INTERVAL_MS = 30000, PONG_TIMEOUT_MS = 20000;
let ws = null, retryTimer = null, pingTimer = null, pongTimer = null;
let attempts = 0, manualClose = false;

export function wsSend(obj) {
  if (ws && ws.readyState === 1) { ws.send(JSON.stringify(obj)); return true; }
  return false;
}

function stopHeartbeat() {
  clearInterval(pingTimer); pingTimer = null;
  clearTimeout(pongTimer); pongTimer = null;
}

function startHeartbeat(socket) {
  stopHeartbeat();
  pingTimer = setInterval(() => {
    if (ws !== socket || socket.readyState !== 1) return;
    socket.send(JSON.stringify({ type: "ping" }));
    clearTimeout(pongTimer);
    pongTimer = setTimeout(() => { pongTimer = null; try { socket.close(); } catch { /* 已关闭 */ } },
      PONG_TIMEOUT_MS);
  }, PING_INTERVAL_MS);
}

function scheduleReconnect() {
  if (manualClose || !token) return;
  clearTimeout(retryTimer);
  const delay = Math.min(15000, 1000 * 2 ** attempts) + Math.random() * 400;
  attempts = Math.min(attempts + 1, 5);
  setNet({ ws: "reconnecting" });
  retryTimer = setTimeout(() => { retryTimer = null; connectWS(); }, delay);
}

function onHello(m) {
  if (!m || !m.started_at) return;
  if (serverStartedAt && serverStartedAt !== m.started_at) {
    logs.resetSequence();
    emit("server_restarted", m);
  }
  serverStartedAt = m.started_at;
  emit("server_hello", m);
}

function handleMessage(m) {
  switch (m.type) {
    case "log": if (logs.push(m)) emit("log", m); break;
    case "hello": onHello(m); break;
    case "pong": clearTimeout(pongTimer); pongTimer = null; break;
    default:
      if (m.type) emit(m.type, m);
  }
}

export function connectWS() {
  clearTimeout(retryTimer); retryTimer = null;
  if (!token) return;
  if (ws && (ws.readyState === 0 || ws.readyState === 1)) return;
  manualClose = false;
  const proto = location.protocol === "https:" ? "wss" : "ws";
  let socket;
  try {
    socket = new WebSocket(`${proto}://${location.host}/ws?token=${encodeURIComponent(token)}`);
  } catch { scheduleReconnect(); return; }
  ws = socket;
  setNet({ ws: attempts ? "reconnecting" : "connecting" });
  socket.onopen = () => {
    if (ws !== socket) return;
    attempts = 0;
    setNet({ ws: "online" });
    startHeartbeat(socket);
    emit("ws_open", {});
  };
  socket.onmessage = (e) => {
    if (ws !== socket) return;
    let m;
    try { m = JSON.parse(e.data); } catch { return; }
    if (m && typeof m === "object") handleMessage(m);
  };
  socket.onclose = () => {
    if (ws !== socket) return;   // 旧连接的迟到事件不影响新连接状态
    stopHeartbeat();
    ws = null;
    if (manualClose) setNet({ ws: "idle" });
    else scheduleReconnect();
  };
  socket.onerror = () => { try { socket.close(); } catch { /* 忽略 */ } };
}

export function disconnectWS() {
  manualClose = true;
  clearTimeout(retryTimer); retryTimer = null;
  stopHeartbeat();
  if (ws) { const socket = ws; ws = null; try { socket.close(); } catch { /* 忽略 */ } }
  setNet({ ws: "idle" });
}

// ================= Markdown 渲染（安全：全部文本转义，链接协议白名单） =================
const SCHEME_RE = /^[a-z][a-z0-9+.-]*:/i;
const SAFE_SCHEME_RE = /^(https?:|mailto:)/i;
// eslint-disable-next-line no-control-regex
const CTRL_RE = /[\u0000-\u001f\u007f\s]/;

/** 链接 href 白名单：仅 http(s)/mailto 与站内相对地址；其余（javascript:、data:、//host）返回空串。
 *  报告内容含目标站点可控文本（标题/路径/LLM 输出），此处是 XSS 的唯一出入口。 */
export function safeUrl(url) {
  const u = String(url ?? "").trim();
  if (!u || CTRL_RE.test(u)) return "";
  if (u.startsWith("//")) return "";
  if (SCHEME_RE.test(u)) return SAFE_SCHEME_RE.test(u) ? u : "";
  return u;
}

/** 行内标记（作用于**原始**文本：匹配到的语法生成标签，其余片段逐段转义）。
 *  有意不支持斜体：安全报告里 *.example.com、a*b*c 这类写法常见，误判代价高。
 *  每次调用新建正则（递归调用不能共享带 lastIndex 的全局正则）。 */
export function inlineMd(raw) {
  const re = /`([^`\n]+)`|\*\*([^*\n]+?)\*\*|\[([^\]\n]+)\]\(([^)\s]+)\)/g;
  let out = "", last = 0, m;
  while ((m = re.exec(raw))) {
    out += esc(raw.slice(last, m.index));
    if (m[1] != null) out += `<code>${esc(m[1])}</code>`;
    else if (m[2] != null) out += `<b>${inlineMd(m[2])}</b>`;
    else {
      const url = safeUrl(m[4]);
      const text = inlineMd(m[3]);
      out += url
        ? `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${text}</a>`
        : esc(m[0]);
    }
    last = m.index + m[0].length;
  }
  return out + esc(raw.slice(last));
}

/** 表格行 → 单元格（支持 \| 转义竖线）。 */
function splitRow(line) {
  const inner = line.trim().replace(/^\|/, "").replace(/\|$/, "");
  const cells = [];
  let cur = "";
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    if (ch === "\\" && inner[i + 1] === "|") { cur += "|"; i++; }
    else if (ch === "|") { cells.push(cur.trim()); cur = ""; }
    else cur += ch;
  }
  cells.push(cur.trim());
  return cells;
}

const SEP_CELL = /^:?-{1,}:?$/;

function tableHtml(block) {
  const rows = block.map(splitRow);
  let align = [], start = 0;
  if (rows.length > 1 && rows[1].length && rows[1].every((c) => SEP_CELL.test(c))) {
    align = rows[1].map((c) => (c.startsWith(":") && c.endsWith(":")) ? "center"
      : c.endsWith(":") ? "right" : c.startsWith(":") ? "left" : "");
    start = 2;
  }
  const th = (c, i) => `<th${align[i] ? ` style="text-align:${align[i]}"` : ""}>${inlineMd(c)}</th>`;
  const head = `<thead><tr>${(rows[0] || []).map(th).join("")}</tr></thead>`;
  const body = rows.slice(start).map((r) => `<tr>${r.map((c, i) =>
    `<td${align[i] ? ` style="text-align:${align[i]}"` : ""}>${inlineMd(c)}</td>`).join("")}</tr>`).join("");
  return `<div class="table-wrap"><table>${head}<tbody>${body}</tbody></table></div>`;
}

/** 标题大纲（报告目录侧栏用）：[{level, text, id}]，与 mdRender 生成的锚点一一对应。 */
export function mdHeadings(md) {
  const out = [];
  String(md ?? "").replace(/\r\n?/g, "\n").split("\n").forEach((line) => {
    const m = line.match(/^ {0,3}(#{1,6})\s+(.*)$/);
    if (m) out.push({ level: m[1].length, text: m[2].replace(/\s+#+\s*$/, ""), id: `h-${out.length}` });
  });
  return out;
}

const TABLE_LINE = /^\s*\|.*\|\s*$/;
const FENCE_RE = /^ {0,3}(`{3,}|~{3,})(.*)$/;
const LI_RE = /^(\s*)([-*+]|\d+[.)])\s+(.*)$/;

/** Markdown → HTML（标题/嵌套列表/表格/引用/围栏代码/分隔线/行内代码·加粗·链接）。
 *  原始 HTML 标签一律转义不渲染；mermaid 等围栏按代码块展示。 */
export function mdRender(md, { headingOffset = 1 } = {}) {
  const lines = String(md ?? "").replace(/\r\n?/g, "\n").split("\n");
  let html = "", para = [], quote = [], listStack = [], hIndex = 0, inCode = false;
  const flushPara = () => {
    if (para.length) { html += `<p>${inlineMd(para.join("\n"))}</p>`; para = []; }
  };
  const flushQuote = () => {
    if (quote.length) { html += `<blockquote>${quote.map(inlineMd).join("<br>")}</blockquote>`; quote = []; }
  };
  // 列表项的 open 标记「该层有未闭合的 <li>」；嵌套列表开在父项的 <li> 内部
  const closeList = () => {
    const top = listStack.pop();
    html += `${top.open ? "</li>" : ""}</${top.type}>`;
  };
  const closeLists = () => { while (listStack.length) closeList(); };
  const flushBlocks = () => { flushPara(); closeLists(); flushQuote(); };

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];

    if (inCode) {
      if (FENCE_RE.test(line)) { html += "</code></pre>"; inCode = false; }
      else html += `${esc(line)}\n`;
      continue;
    }
    const fence = line.match(FENCE_RE);
    if (fence) {
      flushBlocks();
      const lang = fence[2].trim().split(/\s+/)[0].replace(/`/g, "");
      html += `<pre><code${lang ? ` class="lang-${esc(lang)}"` : ""}>`;
      inCode = true;
      continue;
    }
    if (TABLE_LINE.test(line)) {
      const block = [];
      while (i < lines.length && TABLE_LINE.test(lines[i])) block.push(lines[i++].trim());
      i--;
      flushBlocks();
      html += tableHtml(block);
      continue;
    }
    const heading = line.match(/^ {0,3}(#{1,6})\s+(.*)$/);
    if (heading) {
      flushBlocks();
      const level = Math.min(heading[1].length + headingOffset, 6);
      const text = heading[2].replace(/\s+#+\s*$/, "");
      html += `<h${level} id="h-${hIndex++}">${inlineMd(text)}</h${level}>`;
      continue;
    }
    if (/^ {0,3}([-*_])(\s*\1){2,}\s*$/.test(line)) { flushBlocks(); html += "<hr>"; continue; }

    const li = line.match(LI_RE);
    if (li) {
      flushPara(); flushQuote();
      const indent = li[1].replace(/\t/g, "        ").length;
      const type = /\d/.test(li[2][0]) ? "ol" : "ul";
      while (listStack.length && listStack[listStack.length - 1].indent > indent) closeList();
      const top = listStack[listStack.length - 1];
      if (top && top.indent === indent && top.type === type) html += "</li>";
      else {
        if (top && top.indent === indent) closeList();   // 同级不同类型：另起列表
        html += `<${type}>`;
        listStack.push({ indent, type, open: false });
      }
      html += `<li>${inlineMd(li[3])}`;
      listStack[listStack.length - 1].open = true;
      continue;
    }
    const bq = line.match(/^ {0,3}>\s?(.*)$/);
    if (bq) { flushPara(); closeLists(); quote.push(bq[1]); continue; }

    if (!line.trim()) { flushBlocks(); continue; }
    closeLists(); flushQuote();
    para.push(line.replace(/\s+$/, ""));
  }
  if (inCode) html += "</code></pre>";
  flushBlocks();
  return html;
}

// ================= CSV =================
/** RFC 4180 CSV 解析（引号、转义双引号、字段内逗号与换行）。 */
export function csvParse(text) {
  const s = String(text ?? "");
  const rows = [];
  let row = [], field = "", quoted = false;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (quoted) {
      if (c === '"') {
        if (s[i + 1] === '"') { field += '"'; i++; } else quoted = false;
      } else field += c;
    } else if (c === '"') quoted = true;
    else if (c === ",") { row.push(field); field = ""; }
    else if (c === "\n") { row.push(field); rows.push(row); row = []; field = ""; }
    else if (c !== "\r") field += c;
  }
  if (field !== "" || row.length) { row.push(field); rows.push(row); }
  return rows;
}

export function csvTable(text) {
  const rows = csvParse(text);
  if (!rows.length) return "";
  const head = `<thead><tr>${rows[0].map((c) => `<th>${esc(c)}</th>`).join("")}</tr></thead>`;
  const body = rows.slice(1).map((r) => `<tr>${r.map((c) => `<td>${esc(c)}</td>`).join("")}</tr>`).join("");
  return `<div class="table-wrap"><table>${head}<tbody>${body}</tbody></table></div>`;
}

// ================= JSON 树 =================
/** JSON → 可折叠树。filter 非空时只保留键名或值命中的路径（祖先自动保留；
 *  键名命中时其整棵子树保留）。 */
export function jsonTree(data, key = "", opts = {}) {
  const filter = String(opts.filter ?? "").trim().toLowerCase();
  const maxLeaf = opts.maxLeaf ?? 400;
  const openDepth = opts.openDepth ?? 1;

  const leaf = (k, value) => {
    const text = typeof value === "string" ? value : (JSON.stringify(value) ?? String(value));
    const shown = typeof value === "string" ? `"${value}"` : text;
    const long = shown.length > maxLeaf;
    return `<div class="leaf" title="点击复制值"><b>${esc(k)}</b>: ` +
      `<span class="leaf-v${long ? " long" : ""}">${esc(long ? shown.slice(0, maxLeaf) + "…" : shown)}</span></div>`;
  };
  const render = (node, k, depth, parentHit) => {
    const kHit = parentHit || !filter || String(k).toLowerCase().includes(filter);
    if (node === null || typeof node !== "object") {
      const text = typeof node === "string" ? node : (JSON.stringify(node) ?? String(node));
      if (!kHit && !text.toLowerCase().includes(filter)) return "";
      return leaf(k, node);
    }
    const entries = Array.isArray(node) ? node.map((v, i) => [String(i), v]) : Object.entries(node);
    const brace = Array.isArray(node) ? "[" : "{";
    if (!entries.length) return kHit ? leaf(k, Array.isArray(node) ? "[]" : "{}") : "";
    const inner = entries.map(([kk, v]) => render(v, kk, depth + 1, kHit)).join("");
    if (!kHit && !inner) return "";
    return `<details class="json-node"${depth < openDepth ? " open" : ""}>` +
      `<summary>${esc(k)} <span class="muted">${brace}${entries.length}${Array.isArray(node) ? "]" : "}"}</span></summary>` +
      `${inner}</details>`;
  };
  return `<div class="json-tree">${render(data, key, 0, false)}</div>`;
}

// ================= 调用台：JSON Schema → 参数 =================
const isNum = (t) => t === "integer" || t === "number";

/** 字段的输入控件类型：text | number | checkbox | select | textarea。 */
export function fieldKind(spec) {
  const type = Array.isArray(spec.type) ? spec.type[0] : spec.type;
  if (type === "boolean") return "checkbox";
  if (Array.isArray(spec.enum) && spec.enum.length) return "select";
  if (isNum(type)) return "number";
  if (type === "array" || type === "object") return "textarea";
  return "text";
}

/** 表单原始值 → 参数值；非法数值/JSON 返回 undefined（该项不提交）。 */
export function parseArg(raw, spec) {
  const type = Array.isArray(spec.type) ? spec.type[0] : spec.type;
  if (type === "boolean") return !!raw;
  const text = String(raw ?? "").trim();
  if (type === "integer") { const n = parseInt(text, 10); return Number.isFinite(n) ? n : undefined; }
  if (type === "number") { const n = parseFloat(text); return Number.isFinite(n) ? n : undefined; }
  if (type === "object") {
    if (!text) return undefined;
    try { const v = JSON.parse(text); return v && typeof v === "object" && !Array.isArray(v) ? v : undefined; }
    catch { return undefined; }
  }
  if (type === "array") {
    if (!text) return undefined;
    if (text.startsWith("[")) {
      try { const v = JSON.parse(text); return Array.isArray(v) ? v : undefined; } catch { return undefined; }
    }
    const itemType = spec.items && spec.items.type;
    const items = text.split(/[\n,]/).map((s) => s.trim()).filter(Boolean);
    return items.map((s) => isNum(itemType) ? Number(s) : s);
  }
  return text === "" ? undefined : text;
}
