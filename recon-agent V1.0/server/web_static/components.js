/* recon-agent Web 控制台 — 通用组件层（DOM）。
   表格(排序/分页) / 筛选 chips / 抽屉 / 模态 / Toast 栈 / 日志流 / 复制下载 / 图标。
   约定：所有接受文本的组件默认转义；需要插入 HTML 时显式传 raw("<b>…</b>")。 */
import {
  KIND_LABEL, LEVEL_CLASS, SCAN_STATUS, debounce, esc, fmtNum, logs, on,
} from "./core.js";

// ================= 图标（Feather，MIT） =================
const ICONS = {
  overview: '<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/>',
  tasks: '<line x1="8" y1="6" x2="21" y2="6"/><line x1="8" y1="12" x2="21" y2="12"/><line x1="8" y1="18" x2="21" y2="18"/><line x1="3" y1="6" x2="3.01" y2="6"/><line x1="3" y1="12" x2="3.01" y2="12"/><line x1="3" y1="18" x2="3.01" y2="18"/>',
  scan: '<circle cx="12" cy="12" r="10"/><line x1="22" y1="12" x2="18" y2="12"/><line x1="6" y1="12" x2="2" y2="12"/><line x1="12" y1="6" x2="12" y2="2"/><line x1="12" y1="22" x2="12" y2="18"/>',
  pipeline: '<polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/>',
  orchestrate: '<line x1="6" y1="3" x2="6" y2="15"/><circle cx="18" cy="6" r="3"/><circle cx="6" cy="18" r="3"/><path d="M18 9a9 9 0 0 1-9 9"/>',
  console: '<polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/>',
  session: '<path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/>',
  reports: '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/>',
  assets: '<ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/>',
  monitors: '<circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/>',
  tools: '<path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z"/>',
  model: '<rect x="4" y="4" width="16" height="16" rx="2"/><rect x="9" y="9" width="6" height="6"/><line x1="9" y1="1" x2="9" y2="4"/><line x1="15" y1="1" x2="15" y2="4"/><line x1="9" y1="20" x2="9" y2="23"/><line x1="15" y1="20" x2="15" y2="23"/><line x1="20" y1="9" x2="23" y2="9"/><line x1="20" y1="14" x2="23" y2="14"/><line x1="1" y1="9" x2="4" y2="9"/><line x1="1" y1="14" x2="4" y2="14"/>',
  intel: '<circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/>',
  anonymity: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>',
  audit: '<line x1="4" y1="9" x2="20" y2="9"/><line x1="4" y1="15" x2="20" y2="15"/><line x1="10" y1="3" x2="8" y2="21"/><line x1="16" y1="3" x2="14" y2="21"/>',
  doctor: '<path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/>',
  cleanup: '<polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/>',
  config: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1 0 2.83 2 2 0 0 1-2.83 0l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-2 2 2 2 0 0 1-2-2v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83 0 2 2 0 0 1 0-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1-2-2 2 2 0 0 1 2-2h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 0-2.83 2 2 0 0 1 2.83 0l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 2-2 2 2 0 0 1 2 2v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 0 2 2 0 0 1 0 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 2 2 2 2 0 0 1-2 2h-.09a1.65 1.65 0 0 0-1.51 1z"/>',
  mcp: '<path d="M12 22v-5"/><path d="M9 8V2"/><path d="M15 8V2"/><path d="M18 8v5a4 4 0 0 1-4 4h-4a4 4 0 0 1-4-4V8z"/>',
  menu: '<line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="18" x2="21" y2="18"/>',
  sidebar: '<rect x="3" y="3" width="18" height="18" rx="2"/><line x1="9" y1="3" x2="9" y2="21"/>',
  search: '<circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/>',
  x: '<line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/>',
  sun: '<circle cx="12" cy="12" r="5"/><line x1="12" y1="1" x2="12" y2="3"/><line x1="12" y1="21" x2="12" y2="23"/><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"/><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"/><line x1="1" y1="12" x2="3" y2="12"/><line x1="21" y1="12" x2="23" y2="12"/><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"/><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"/>',
  moon: '<path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/>',
  monitor: '<rect x="2" y="3" width="20" height="14" rx="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/>',
  copy: '<rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
  download: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/>',
  refresh: '<polyline points="23 4 23 10 17 10"/><polyline points="1 20 1 14 7 14"/><path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15"/>',
  "chevron-down": '<polyline points="6 9 12 15 18 9"/>',
  "chevron-up": '<polyline points="18 15 12 9 6 15"/>',
  "chevron-left": '<polyline points="15 18 9 12 15 6"/>',
  "chevron-right": '<polyline points="9 18 15 12 9 6"/>',
  unfold: '<polyline points="8 9 12 5 16 9"/><polyline points="8 15 12 19 16 15"/>',
  play: '<polygon points="5 3 19 12 5 21 5 3"/>',
  stop: '<rect x="5" y="5" width="14" height="14" rx="2"/>',
  pause: '<rect x="6" y="4" width="4" height="16"/><rect x="14" y="4" width="4" height="16"/>',
  check: '<polyline points="20 6 9 17 4 12"/>',
  alert: '<path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>',
  external: '<path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><polyline points="15 3 21 3 21 9"/><line x1="10" y1="14" x2="21" y2="3"/>',
  activity: '<polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/>',
  trash: '<polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/><line x1="10" y1="11" x2="10" y2="17"/><line x1="14" y1="11" x2="14" y2="17"/>',
  plus: '<line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/>',
  eye: '<path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/>',
  info: '<circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/>',
  inbox: '<polyline points="22 12 16 12 14 15 10 15 8 12 2 12"/><path d="M5.45 5.11 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z"/>',
  target: '<circle cx="12" cy="12" r="10"/><circle cx="12" cy="12" r="6"/><circle cx="12" cy="12" r="2"/>',
  send: '<line x1="22" y1="2" x2="11" y2="13"/><polygon points="22 2 15 22 11 13 2 9 22 2"/>',
  command: '<path d="M18 3a3 3 0 0 0-3 3v12a3 3 0 0 0 3 3 3 3 0 0 0 3-3 3 3 0 0 0-3-3H6a3 3 0 0 0-3 3 3 3 0 0 0 3 3 3 3 0 0 0 3-3V6a3 3 0 0 0-3-3 3 3 0 0 0-3 3 3 3 0 0 0 3 3h12a3 3 0 0 0 3-3 3 3 0 0 0-3-3z"/>',
  diff: '<line x1="12" y1="5" x2="12" y2="19"/><polyline points="19 12 12 19 5 12"/>',
  sparkles: '<path d="M12 3l1.9 5.1L19 10l-5.1 1.9L12 17l-1.9-5.1L5 10l5.1-1.9z"/><path d="M19 15l.8 2.2L22 18l-2.2.8L19 21l-.8-2.2L16 18l2.2-.8z"/>',
  history: '<path d="M3 3v5h5"/><path d="M3.05 13A9 9 0 1 0 6 5.3L3 8"/><polyline points="12 7 12 12 15 15"/>',
  key: '<path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/>',
  offline: '<line x1="1" y1="1" x2="23" y2="23"/><path d="M16.72 11.06A10.94 10.94 0 0 1 19 12.55"/><path d="M5 12.55a10.94 10.94 0 0 1 5.17-2.39"/><path d="M10.71 5.05A16 16 0 0 1 22.58 9"/><path d="M1.42 9a15.91 15.91 0 0 1 4.7-2.88"/><path d="M8.53 16.11a6 6 0 0 1 6.95 0"/><line x1="12" y1="20" x2="12.01" y2="20"/>',
  dot: '<circle cx="12" cy="12" r="4"/>',
};
export const icon = (name, size = 16, cls = "") =>
  `<svg class="icon ${cls}" width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICONS[name] || ICONS.dot}</svg>`;

// ================= 小部件 =================
class Raw {
  constructor(html) { this.html = html; }
  /** 允许直接插进模板字符串或与字符串拼接（否则得到 "[object Object]"）。 */
  toString() { return this.html; }
}
/** 标记一段已安全处理的 HTML（调用方负责转义），供默认转义的组件直接插入。 */
export const raw = (html) => new Raw(html);
const text = (v) => (v instanceof Raw ? v.html : esc(v));

export const badge = (label, cls = "", title = "") =>
  `<span class="badge ${cls}"${title ? ` title="${esc(title)}"` : ""}>${esc(label)}</span>`;
export const statusBadge = (status) => {
  const item = SCAN_STATUS[status] || { cls: "", label: status || "—" };
  return badge(item.label, item.cls);
};
export const kindBadge = (kind) => badge(KIND_LABEL[kind] || kind || "—", "acc");
export const levelBadge = (level) => badge(`L${level ?? "—"}`, LEVEL_CLASS(level));

/** 级别进度条 L1→L3：亮起 = 门控已解锁到该级；空心 = 请求级别尚未解锁。 */
export function levelPips(level = 1, gateLevel = 0) {
  const want = Number(level) || 0, got = Number(gateLevel) || 0;
  const title = `请求级别 L${want} · 已解锁 L${got}`;
  return `<span class="pips" role="img" aria-label="${title}" title="${title}">` +
    [1, 2, 3].map((lv) => `<span class="pip ${lv <= got ? `on ${LEVEL_CLASS(lv)}` : lv <= want ? "want" : ""}">L${lv}</span>`).join("") +
    "</span>";
}

/** 键值网格：值默认转义；需 HTML 时传 raw()。 */
export const kvGrid = (pairs, cols = 2) => `<div class="kv-grid cols-${cols}">` +
  pairs.filter(([, v]) => v !== undefined && v !== null && v !== "")
    .map(([k, v]) => `<div class="kv"><b>${esc(k)}</b><span>${text(v)}</span></div>`).join("") + "</div>";

export const emptyState = (msg, iconName = "inbox", extra = "") =>
  `<div class="empty-state">${icon(iconName, 22)}<div>${esc(msg)}</div>${extra}</div>`;
export const skeleton = (lines = 3) => `<div class="skeleton" aria-busy="true">${Array.from({ length: lines },
  (_, i) => `<div class="sk-line" style="width:${[92, 76, 64, 84, 58][i % 5]}%"></div>`).join("")}</div>`;
export const helpTip = (tip) => `<span class="hint" tabindex="0" aria-label="${esc(tip)}" title="${esc(tip)}">?</span>`;

/** 按钮忙碌态：禁用并换标签（可带转圈）；返回还原函数。
 *  按钮已处于忙碌态时返回空操作（连点 / 重复提交）：不得把「转圈中」记成原始标签，否则还原后按钮卡死。 */
export function setLoading(btn, busyText = "处理中…") {
  if (btn.disabled) return () => {};
  const original = btn.innerHTML;
  btn.disabled = true;
  btn.innerHTML = `<span class="spinner" aria-hidden="true"></span>${esc(busyText)}`;
  return () => { btn.disabled = false; btn.innerHTML = original; };
}

// ================= 复制 / 下载 =================
export async function copyText(value, okMsg = "已复制到剪贴板") {
  const str = String(value ?? "");
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(str);
    } else {
      const ta = document.createElement("textarea");
      ta.value = str;
      ta.setAttribute("readonly", "");
      ta.style.cssText = "position:fixed;top:-1000px;opacity:0";
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
    }
    if (okMsg) toast(okMsg, "ok", { timeout: 1600 });
    return true;
  } catch {
    toast("复制失败：浏览器未授予剪贴板权限", "err");
    return false;
  }
}

export function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1500);
}
export const downloadText = (value, filename, mime = "text/plain;charset=utf-8") =>
  downloadBlob(new Blob([value], { type: mime }), filename);
/** CSV 下载带 BOM：中文表头在 Excel 中不乱码。 */
export const downloadCsv = (value, filename) =>
  downloadText(`\ufeff${value}`, filename, "text/csv;charset=utf-8");

// ================= 覆盖层（焦点圈定 / Esc / 焦点还原） =================
const FOCUSABLE = 'a[href],button:not([disabled]),input:not([disabled]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex="-1"])';
const overlays = [];

/** 把一个覆盖层注册进栈：Tab 在层内循环，Esc 触发 escape()，关闭后焦点还原。 */
export function registerOverlay({ root, escape = null, autoFocus = null }) {
  const prevFocus = document.activeElement;
  const handle = { root, escape };
  overlays.push(handle);
  requestAnimationFrame(() => {
    const target = (typeof autoFocus === "function" ? autoFocus() : autoFocus) ||
      root.querySelector(FOCUSABLE);
    if (target) target.focus();
  });
  return () => {
    const idx = overlays.indexOf(handle);
    if (idx >= 0) overlays.splice(idx, 1);
    if (prevFocus && document.contains(prevFocus)) prevFocus.focus();
  };
}

// 覆盖层键盘调度（捕获阶段，先于面板快捷键）；顶层判空以保证 node 可导入做单测
if (typeof document !== "undefined") {
  document.addEventListener("keydown", (e) => {
    if (e.key !== "Tab" && e.key !== "Escape") return;
    const top = overlays[overlays.length - 1];
    if (!top) return;
    if (e.key === "Escape") {
      if (top.escape) { e.preventDefault(); top.escape(); }
      return;
    }
    const items = Array.from(top.root.querySelectorAll(FOCUSABLE)).filter((el) => el.offsetParent !== null);
    if (!items.length) return;
    const first = items[0], last = items[items.length - 1];
    if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    else if (!top.root.contains(document.activeElement)) { e.preventDefault(); first.focus(); }
  }, true);
}

// ================= Toast 栈 =================
const TOAST_TIMEOUT = { ok: 3500, info: 4500, warn: 6000, err: 8000 };
const TOAST_ICON = { ok: "check", info: "info", warn: "alert", err: "alert" };

/** 轻提示（右上角堆叠，最多 4 条；悬停暂停计时）。type: ok | info | warn | err。 */
export function toast(message, type = "info", { timeout, action = null } = {}) {
  const host = document.getElementById("toasts");
  if (!host) return;
  while (host.children.length >= 4) host.firstElementChild.remove();
  const el = document.createElement("div");
  el.className = `toast toast-${type}`;
  el.setAttribute("role", type === "err" ? "alert" : "status");
  el.innerHTML = `${icon(TOAST_ICON[type] || "info")}<div class="toast-msg">${esc(message)}</div>` +
    (action ? `<button class="btn ghost sm toast-action">${esc(action.label)}</button>` : "") +
    `<button class="icon-btn sm" aria-label="关闭提示">${icon("x", 14)}</button>`;
  let timer = null;
  const dismiss = () => { clearTimeout(timer); el.classList.add("leaving"); setTimeout(() => el.remove(), 180); };
  const arm = () => { timer = setTimeout(dismiss, timeout ?? TOAST_TIMEOUT[type] ?? 4500); };
  el.querySelector(".icon-btn").onclick = dismiss;
  if (action) el.querySelector(".toast-action").onclick = () => { dismiss(); action.onClick(); };
  el.addEventListener("mouseenter", () => clearTimeout(timer));
  el.addEventListener("mouseleave", arm);
  host.appendChild(el);
  arm();
}

// ================= 模态：确认 / 输入式确认 =================
function modal({ title, body, actions, escape, wide = false, autoFocus = null }) {
  const stacked = document.querySelectorAll(".modal-host").length;
  const root = document.createElement("div");
  root.className = "modal-host";
  root.style.zIndex = String(350 + stacked * 2);
  root.innerHTML = `<div class="modal-box${wide ? " wide" : ""}" role="dialog" aria-modal="true" aria-labelledby="modal-title">
      <h2 id="modal-title">${esc(title)}</h2><div class="modal-body"></div>
      <div class="modal-actions"></div></div>`;
  const bodyEl = root.querySelector(".modal-body");
  const actionsEl = root.querySelector(".modal-actions");
  if (body instanceof Node) bodyEl.appendChild(body); else bodyEl.innerHTML = body;
  document.body.appendChild(root);
  const close = () => { detach(); root.remove(); };
  // 焦点默认落在第一个动作按钮（约定为「取消」）：危险操作必须有意移到确认键，防回车误触
  const detach = registerOverlay({
    root,
    escape: () => { close(); escape?.(); },
    autoFocus: () => (autoFocus ? autoFocus() : actionsEl.firstElementChild),
  });
  for (const act of actions) {
    const btn = document.createElement("button");
    btn.className = `btn ${act.className || ""}`;
    btn.textContent = act.label;
    btn.onclick = () => { close(); act.onClick?.(); };
    actionsEl.appendChild(btn);
  }
  return { root, body: bodyEl, close, actions: actionsEl };
}

/** 确认框（Esc / 取消 = false）。danger 使用红色主按钮。 */
export function confirmBox({ title = "确认操作", text = "", danger = false, okText = "确认执行", cancelText = "取消" }) {
  return new Promise((resolve) => {
    const m = modal({
      title,
      escape: () => resolve(false),
      body: '<p class="modal-text"></p>',
      actions: [
        { label: cancelText, onClick: () => resolve(false) },
        { label: okText, className: danger ? "danger" : "primary", onClick: () => resolve(true) },
      ],
    });
    m.root.querySelector(".modal-text").textContent = text;
  });
}

/** 输入弹窗：返回去掉首尾空白的输入；Esc / 取消返回 null。validate(v) 返回错误文案表示不通过（弹窗保持打开）。 */
export function inputBox({ title, text = "", value = "", placeholder = "", okText = "确定", validate = null }) {
  return new Promise((resolve) => {
    const input = document.createElement("input");
    input.autocomplete = "off";
    input.spellcheck = false;
    input.value = value;
    input.placeholder = placeholder;
    input.setAttribute("aria-label", title);
    const m = modal({
      title, escape: () => resolve(null), autoFocus: () => input, body: "",
      actions: [{ label: "取消", onClick: () => resolve(null) }, { label: okText, className: "primary" }],
    });
    if (text) {
      const p = document.createElement("p");
      p.className = "modal-text";
      p.textContent = text;
      m.body.appendChild(p);
    }
    const error = document.createElement("div");
    error.className = "err-text mb-8";
    error.setAttribute("role", "alert");
    error.hidden = true;
    m.body.appendChild(input);
    m.body.appendChild(error);
    const ok = m.actions.lastElementChild;
    // 覆盖默认的「先关闭再回调」：校验不通过时弹窗必须保持打开
    ok.onclick = () => {
      const v = input.value.trim();
      const problem = validate ? validate(v) : null;
      if (problem) {
        error.textContent = problem;
        error.hidden = false;
        input.classList.add("invalid");
        input.focus();
        return;
      }
      m.close();
      resolve(v);
    };
    input.addEventListener("keydown", (e) => { if (e.key === "Enter") ok.click(); });
    input.addEventListener("input", () => { error.hidden = true; input.classList.remove("invalid"); });
  });
}

/** 逐字输入式确认（破坏性操作）：必须原样输入 phrase 才能提交。 */
export function typeConfirm({ title, text, phrase, okText = "确认执行" }) {
  return new Promise((resolve) => {
    const input = document.createElement("input");
    input.autocomplete = "off";
    input.spellcheck = false;
    input.placeholder = `请输入 ${phrase} 以确认`;
    input.setAttribute("aria-label", `输入 ${phrase} 以确认`);
    const m = modal({
      title, escape: () => resolve(false), autoFocus: () => input,
      body: '<p class="modal-text"></p>',
      actions: [
        { label: "取消", onClick: () => resolve(false) },
        { label: okText, className: "danger", onClick: () => resolve(true) },
      ],
    });
    m.root.querySelector(".modal-text").textContent = text;
    m.body.appendChild(input);
    const ok = m.actions.lastElementChild;
    ok.disabled = true;
    input.addEventListener("input", () => { ok.disabled = input.value.trim() !== phrase; });
    input.addEventListener("keydown", (e) => { if (e.key === "Enter" && !ok.disabled) ok.click(); });
  });
}

// ================= 抽屉（右侧滑出，任务详情 / 活动流） =================
let currentDrawer = null;
export const getDrawer = () => currentDrawer;

export function closeDrawer() {
  if (!currentDrawer) return;
  const { root, backdrop, detach, onClose } = currentDrawer;
  currentDrawer = null;
  onClose?.();
  detach();
  root.remove();
  backdrop.remove();
}

export function openDrawer({ title, subtitle = "", size = "md", onClose = null }) {
  closeDrawer();
  const root = document.createElement("aside");
  root.className = `drawer drawer-${size}`;
  root.setAttribute("role", "dialog");
  root.setAttribute("aria-modal", "true");
  root.setAttribute("aria-label", title);
  root.innerHTML = `<header class="drawer-head">
      <div class="drawer-title"><h2></h2>${subtitle ? `<div class="muted"></div>` : ""}</div>
      <button class="icon-btn" aria-label="关闭">${icon("x")}</button></header>
      <div class="drawer-body"></div>`;
  root.querySelector("h2").textContent = title;
  if (subtitle) root.querySelector(".muted").textContent = subtitle;
  const backdrop = document.createElement("div");
  backdrop.className = "drawer-backdrop";
  document.body.appendChild(backdrop);
  document.body.appendChild(root);
  const detach = registerOverlay({ root, escape: closeDrawer, autoFocus: root.querySelector(".icon-btn") });
  const close = () => {
    if (currentDrawer && currentDrawer.root === root) closeDrawer();
  };
  root.querySelector(".icon-btn").onclick = close;
  backdrop.addEventListener("click", close);
  currentDrawer = { root, backdrop, detach, onClose };
  return { root, body: root.querySelector(".drawer-body"), close, setTitle: (t) => { root.querySelector("h2").textContent = t; } };
}

// ================= 筛选 chips =================
/** 单选 chips：items [{value,label,count}]；点击切换并回调。返回 {set(value)}。 */
export function chipRow(el, { items, value, onChange, allValue = "" }) {
  const render = (active) => {
    el.innerHTML = items.map((it) => `<button class="chip${it.value === active ? " active" : ""}" data-v="${esc(it.value)}" aria-pressed="${it.value === active}">${esc(it.label)}${it.count != null ? `<span class="chip-n">${fmtNum(it.count)}</span>` : ""}</button>`).join("");
  };
  render(value);
  el.onclick = (e) => {
    const btn = e.target.closest(".chip");
    if (!btn || btn.dataset.v === el.dataset.active) return;
    el.dataset.active = btn.dataset.v;
    render(btn.dataset.v);
    onChange(btn.dataset.v);
  };
  el.dataset.active = value ?? allValue;
  return { set: (v) => { el.dataset.active = v ?? allValue; render(el.dataset.active); } };
}

// ================= 数据表格（排序 + 分页） =================
const normSort = (v) => {
  if (v === null || v === undefined || v === "") return { empty: true, n: null, s: "" };
  if (typeof v === "number") return { empty: false, n: Number.isFinite(v) ? v : null, s: String(v) };
  if (typeof v === "boolean") return { empty: false, n: v ? 1 : 0, s: String(v) };
  return { empty: false, n: null, s: String(v) };
};

/**
 * dataTable({ columns, rows, pageSize, sortKey, sortDir, onRowClick, rowAttrs, emptyText })
 * columns: [{ key, label, sortable, sortValue(row), render(row), width, className, defaultDir }]
 * render(row) 返回 HTML 字符串（调用方自行转义）或 raw(...)；两者都按 HTML 插入。未提供 render 时单元格文本自动转义。
 */
export function dataTable(opts) {
  const state = { sortKey: opts.sortKey ?? null, sortDir: opts.sortDir ?? "asc", page: 1, pageSize: opts.pageSize ?? 20 };
  let rows = opts.rows || [], columns = opts.columns, view = [];
  const root = document.createElement("div");
  root.className = "dt";
  root.innerHTML = '<div class="dt-wrap"></div><div class="dt-foot"></div>';
  const wrap = root.firstChild, foot = root.lastChild;

  function sorted() {
    const col = columns.find((c) => c.key === state.sortKey);
    if (!col) return rows.slice();
    const dir = state.sortDir === "asc" ? 1 : -1;
    const vals = new Map(rows.map((r) => [r, normSort(col.sortValue ? col.sortValue(r) : r[col.key])]));
    return rows.slice().sort((a, b) => {   // Array.prototype.sort 稳定：同值保持原序
      const va = vals.get(a), vb = vals.get(b);
      if (va.empty !== vb.empty) return va.empty ? 1 : -1;   // 空值恒排末尾
      return va.n !== null && vb.n !== null ? (va.n - vb.n) * dir
        : va.s.localeCompare(vb.s, "zh-CN") * dir;
    });
  }

  function render() {
    const list = sorted();
    const pages = Math.max(1, Math.ceil(list.length / state.pageSize));
    if (state.page > pages) state.page = pages;
    const start = (state.page - 1) * state.pageSize;
    view = list.slice(start, start + state.pageSize);
    const head = columns.map((c) => {
      const can = c.sortable !== false;
      const active = can && state.sortKey === c.key;
      const attrs = can ? ` class="sortable${active ? " sorted" : ""}" tabindex="0" role="button" aria-sort="${active ? (state.sortDir === "asc" ? "ascending" : "descending") : "none"}" data-sort="${esc(c.key)}"` : "";
      return `<th${attrs}${c.width ? ` style="width:${esc(c.width)}"` : ""}>${esc(c.label)}${can ? `<span class="sort-ind">${active ? icon(state.sortDir === "asc" ? "chevron-up" : "chevron-down", 12) : icon("unfold", 12)}</span>` : ""}</th>`;
    }).join("");
    const body = view.length ? view.map((row, i) => {
      const extra = opts.rowAttrs ? opts.rowAttrs(row) : "";
      return `<tr data-idx="${i}"${opts.onRowClick ? ' class="clickable" tabindex="0"' : ""}${extra}>${columns.map((c) =>
        `<td${c.className ? ` class="${esc(c.className)}"` : ""}${c.align ? ` style="text-align:${esc(c.align)}"` : ""}>${c.render ? c.render(row) : esc(row[c.key])}</td>`).join("")}</tr>`;
    }).join("") : `<tr><td colspan="${columns.length}">${emptyState(opts.emptyText || "暂无数据", opts.emptyIcon)}</td></tr>`;
    wrap.innerHTML = `<table class="grid${opts.compact ? " compact" : ""}"><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table>`;
    const sizes = opts.pageSizeOptions || [10, 20, 50, 100];
    foot.innerHTML = `<span class="muted">共 ${fmtNum(list.length)} 条${list.length ? ` · 第 ${state.page}/${pages} 页` : ""}</span>
      <div class="dt-pager"><label class="dt-size">每页
        <select data-size aria-label="每页条数">${sizes.map((n) => `<option value="${n}"${n === state.pageSize ? " selected" : ""}>${n}</option>`).join("")}</select></label>
        <button class="icon-btn" data-page="prev" aria-label="上一页"${state.page <= 1 ? " disabled" : ""}>${icon("chevron-left")}</button>
        <button class="icon-btn" data-page="next" aria-label="下一页"${state.page >= pages ? " disabled" : ""}>${icon("chevron-right")}</button></div>`;
    foot.hidden = !view.length;
  }

  wrap.addEventListener("click", (e) => {
    const th = e.target.closest("th[data-sort]");
    if (th) {
      const key = th.dataset.sort;
      const col = columns.find((c) => c.key === key);
      if (state.sortKey === key) state.sortDir = state.sortDir === "asc" ? "desc" : "asc";
      else { state.sortKey = key; state.sortDir = col && col.defaultDir ? col.defaultDir : "asc"; }
      state.page = 1;
      render();
      return;
    }
    const tr = e.target.closest("tr[data-idx]");
    if (tr && opts.onRowClick && !e.target.closest("button, a, input, select")) opts.onRowClick(view[Number(tr.dataset.idx)], e);
  });
  wrap.addEventListener("keydown", (e) => {
    if (e.key !== "Enter" && e.key !== " ") return;
    const el = e.target.closest("th[data-sort], tr[data-idx]");
    if (!el) return;
    e.preventDefault();
    el.click();
  });
  wrap.addEventListener("click", (e) => {
    const btn = e.target.closest("[data-copy]");
    if (btn) copyText(btn.dataset.copy, "已复制");
  });
  foot.addEventListener("click", (e) => {
    const btn = e.target.closest("[data-page]");
    if (!btn || btn.disabled) return;
    state.page += btn.dataset.page === "next" ? 1 : -1;
    render();
  });
  foot.addEventListener("change", (e) => {
    if (e.target.matches("[data-size]")) { state.pageSize = Number(e.target.value); state.page = 1; render(); }
  });
  render();
  return {
    el: root,
    state,
    /** 某一行元素对应的数据对象（行内按钮的事件处理用，避免从 DOM 文本反查）。 */
    rowOf(tr) { return view[Number(tr && tr.dataset ? tr.dataset.idx : NaN)]; },
    update(next = {}) {
      if (next.rows) rows = next.rows;
      if (next.columns) columns = next.columns;
      render();
    },
    goTo(page) { state.page = page; render(); },
  };
}

// ================= 日志流（活动流 / 任务执行过程 / 面板内实时控制台） =================
export const LOG_LEVELS = ["section", "info", "ok", "warn", "err"];
const LEVEL_LABEL = { section: "阶段", info: "信息", ok: "成功", warn: "警告", err: "错误" };

/** 多选日志级别 chips，绑定到一个 createLogFeed 实例；计数随日志刷新（去抖，避免高频重绘）。 */
export function mountLevelChips(el, feed) {
  const render = () => {
    const base = logs.all().filter(feed.matchSource);
    const all = feed.state.levels.size === LOG_LEVELS.length;
    const chip = (value, label, count, on) =>
      `<button class="chip${on ? " active" : ""}" data-level="${esc(value)}" aria-pressed="${on}">${esc(label)} <span class="chip-n">${fmtNum(count)}</span></button>`;
    el.innerHTML = chip("*", "全部", base.length, all) + LOG_LEVELS.map((lv) =>
      chip(lv, LEVEL_LABEL[lv], base.filter((e) => e.level === lv).length, feed.state.levels.has(lv))).join("");
  };
  const refresh = debounce(render, 200);
  el.onclick = (e) => {
    const btn = e.target.closest("[data-level]");
    if (!btn) return;
    if (btn.dataset.level === "*") feed.setLevels(LOG_LEVELS);
    else feed.toggleLevel(btn.dataset.level);
    render();
  };
  const off = on("log", refresh);
  const offClear = on("logs_cleared", render);
  render();
  return { render, destroy() { off(); offClear(); el.onclick = null; } };
}

const sourceChip = (e) => e.scan_id
  ? `<button class="src-chip" data-scan="${esc(e.scan_id)}" title="查看该任务的执行过程">${icon("tasks", 11)}${esc(shortId(e.scan_id))}</button>`
  : e.session_id
    ? `<button class="src-chip" data-session="${esc(e.session_id)}" title="查看该会话">${icon("session", 11)}${esc(shortId(e.session_id))}</button>`
    : "";
/** scan-12-ab34cd → scan-12（日志行内只显示短号，完整 id 放 title）。 */
export const shortId = (id) => String(id ?? "").replace(/^(scan|sess|session|mon)-(\d+).*$/, "$1-$2");

const lineHtml = (e) => `<div class="log-line lv-${esc(e.level)}">${sourceChip(e)}<span class="ts">${esc(e.ts)}</span>` +
  `<span class="lv-tag">${esc(LEVEL_LABEL[e.level] || e.level)}</span><span class="log-text">${esc(e.text)}</span></div>`;

/**
 * createLogFeed(container, { scanId, sessionId, limit, onSource })
 * 订阅全局日志缓冲并按条件过滤渲染；返回 { setLevels, setQuery, setSource, setPaused, rerender, destroy }。
 */
export function createLogFeed(container, opts = {}) {
  const state = {
    levels: new Set(opts.levels || LOG_LEVELS), q: "",
    scanId: opts.scanId || "", sessionId: opts.sessionId || "",
    paused: false, limit: opts.limit || 500,
  };
  let shown = 0, pending = 0;

  const matchSource = (e) => (!state.scanId || e.scan_id === state.scanId)
    && (!state.sessionId || e.session_id === state.sessionId);
  const match = (e) => matchSource(e)
    && state.levels.has(e.level)
    && (!state.q || String(e.text).toLowerCase().includes(state.q));
  const atBottom = () => container.scrollHeight - container.scrollTop - container.clientHeight < 48;

  function render() {
    const list = logs.all().filter(match).slice(-state.limit);
    container.innerHTML = list.map(lineHtml).join("") || emptyState("暂无日志", "activity");
    shown = list.length;
    pending = 0;
    delete container.dataset.pending;
    container.classList.remove("has-new");
    container.scrollTop = container.scrollHeight;
  }
  function onLog(e) {
    if (!match(e)) return;
    if (state.paused) { pending += 1; container.dataset.pending = String(pending); return; }
    const stick = shown === 0 || atBottom();
    container.querySelector(".empty-state")?.remove();
    if (shown >= state.limit) container.firstElementChild?.remove();
    else shown += 1;
    container.insertAdjacentHTML("beforeend", lineHtml(e));
    if (stick) container.scrollTop = container.scrollHeight;
    else container.classList.add("has-new");
  }
  const off = on("log", onLog);
  const offClear = on("logs_cleared", render);
  container.classList.add("log-feed");
  container.onclick = (e) => {
    const btn = e.target.closest(".src-chip");
    if (btn) opts.onSource?.(btn.dataset.scan ? { scanId: btn.dataset.scan } : { sessionId: btn.dataset.session });
  };
  render();
  return {
    state,
    match,      // 当前筛选（来源 + 级别 + 关键词）是否命中
    matchSource,
    rerender: render,
    setLevels(levels) { state.levels = new Set(levels); render(); },
    toggleLevel(level) {
      if (state.levels.has(level)) state.levels.delete(level); else state.levels.add(level);
      render();
    },
    setQuery(q) { state.q = String(q || "").toLowerCase(); render(); },
    setSource({ scanId = "", sessionId = "" } = {}) {
      state.scanId = scanId; state.sessionId = sessionId; render();
    },
    setPaused(paused) {
      state.paused = paused;
      if (!paused) render();
      else container.dataset.pending = "0";
    },
    destroy() { off(); offClear(); container.onclick = null; },
  };
}

// ================= 杂项 =================
/** 表单 → 普通对象（checkbox 记录布尔；同名多值取最后一个）。 */
export function formValues(form) {
  const out = {};
  for (const [k, v] of new FormData(form).entries()) out[k] = typeof v === "string" ? v.trim() : v;
  form.querySelectorAll('input[type="checkbox"]').forEach((c) => { out[c.name] = c.checked; });
  return out;
}

/** 委托绑定：root 内匹配 data-act 的按钮点击 → handlers[act](el)。 */
export function bindActions(root, handlers) {
  root.addEventListener("click", (e) => {
    const el = e.target.closest("[data-act]");
    if (!el || !root.contains(el)) return;
    const fn = handlers[el.dataset.act];
    if (fn) fn(el, e);
  });
}

/** 点击 .leaf 复制其 JSON 值（jsonTree 的交互约定）。 */
export function bindJsonCopy(root) {
  root.addEventListener("click", (e) => {
    const leaf = e.target.closest(".leaf");
    if (!leaf) return;
    const value = leaf.querySelector(".leaf-v");
    const key = leaf.querySelector("b");
    if (value) copyText(value.classList.contains("long") ? value.textContent : unquote(value.textContent), `已复制 ${key ? key.textContent : ""}`);
  });
}
const unquote = (s) => (s.length >= 2 && s.startsWith('"') && s.endsWith('"') ? s.slice(1, -1) : s);
