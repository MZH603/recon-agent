/* 面板：工具调用台（对标 Burp Repeater 式单点调用）。
   目标绑定 → 级别解锁（三级门控经浏览器逐字确认）→ 单工具调用（完整守卫链）。
   参数表单按工具 inputSchema 动态生成，支持「表单 / JSON」双模式与页签级调用历史。 */
import {
  $, $$, api, catalog, debounce, esc, fieldKind, getActivePanel, guard, jsonTree, on, parseArg,
  post, tabState,
} from "./core.js";
import {
  badge, bindActions, chipRow, copyText, downloadText, emptyState, icon, kvGrid, levelBadge, levelPips,
  raw, setLoading, toast,
} from "./components.js";

const HISTORY_KEY = "console_history";
const HISTORY_MAX = 20;
const STATUS_LABEL = { success: "成功", partial: "部分成功", failure: "失败", timeout: "超时", cancelled: "已取消" };

const con = {
  tools: [], selected: "", q: "", level: 0, mode: "form", extra: {},
  state: { target: "", level: 0, signature_ok: false, registry_size: 0 },
  result: null,
};
let levelRow = null;

const currentTool = () => con.tools.find((t) => t.name === con.selected) || null;
const unlocked = () => con.state.level || 0;

/* ================= 调用台状态 ================= */
function setState(c) {
  if (c) con.state = c;
  const s = con.state;
  $("#console-meta").innerHTML = s.target
    ? `<span class="badge acc">${icon("target", 12)} ${esc(s.target)}</span>` +
      raw(levelPips(unlocked(), unlocked())) +
      `<span class="badge ${s.signature_ok ? "ok" : ""}" title="解锁签名的完整性校验">签名校验 ${s.signature_ok ? "通过" : "—"}</span>` +
      `<span class="muted">已注册工具 ${s.registry_size} 个 · 参数表单按 schema 生成</span>`
    : '<span class="muted">未绑定目标：先在上方绑定，再选择工具</span>';
  for (const [id, level] of [["console-unlock2", 2], ["console-unlock3", 3]]) {
    const btn = $(`#${id}`);
    btn.disabled = !s.target || unlocked() >= level;
    btn.title = !s.target ? "先绑定目标" : unlocked() >= level ? `L${level} 已解锁` : "";
  }
  renderPicker();
  updateRunHint();
}

async function bindTarget(form) {
  const target = form.elements.target.value.trim();
  if (!target) { toast("请填写目标域名", "warn"); form.elements.target.focus(); return; }
  const restore = setLoading(form.querySelector('button[type="submit"]'), "绑定中…");
  try {
    const r = await post("/api/console/target", { target });
    restore();
    toast(r.message || r.error || "绑定失败", r.ok ? "ok" : "err");
    if (r.console) setState(r.console);
  } catch (err) {
    restore();
    if (err.code !== 401) toast(err.message, "err");
  }
}

async function unlock(level) {
  const restore = setLoading($(`#console-unlock${level}`), `解锁中（三级确认 ${level}）…`);
  try {
    const r = await post("/api/console/unlock", { level });
    restore();
    toast(r.message || r.error || "解锁未完成（门控提示需在弹窗中逐字输入）", r.ok ? "ok" : "warn");
    if (r.console) setState(r.console);
  } catch (err) {
    restore();
    if (err.code !== 401) toast(err.message, "err");
  }
}

/* ================= 工具选择器 ================= */
function renderPicker() {
  const q = con.q.toLowerCase();
  const rows = con.tools.filter((t) => (!con.level || t.min_level === con.level)
    && (!q || `${t.name} ${t.description || ""}`.toLowerCase().includes(q)));
  $("#console-count").textContent = `${con.tools.length} 个工具${rows.length !== con.tools.length ? ` · 匹配 ${rows.length}` : ""}`;
  $("#console-picker").innerHTML = rows.length ? rows.map((t) => `
    <button class="picker-item${t.name === con.selected ? " selected" : ""}" data-tool="${esc(t.name)}"
      role="option" aria-selected="${t.name === con.selected}" title="${esc(t.description || "")}">
      ${raw(levelBadge(t.min_level))}<span class="pi-name">${esc(t.name)}</span>
      ${con.state.target && t.min_level > unlocked() ? `<span class="badge muted">需解锁 L${t.min_level}</span>` : ""}
      <span class="pi-desc">${esc(t.description || "")}</span></button>`).join("")
    : emptyState(con.tools.length ? "没有匹配的工具" : "工具目录为空（到「工具目录」面板刷新）", "search");
  updateRunHint();
}

function selectTool(name) {
  con.selected = con.tools.some((t) => t.name === name) ? name : "";
  con.extra = {};
  const tool = currentTool();
  $("#console-tool-title").textContent = tool ? `单工具调用 · ${tool.name}` : "单工具调用";
  $("#console-tool-desc").textContent = tool ? (tool.description || "（无说明）") : "先绑定目标，再从左侧选择工具";
  renderArgsForm();
  $$("#console-picker .picker-item").forEach((b) => {
    const on = b.dataset.tool === con.selected;
    b.classList.toggle("selected", on);
    b.setAttribute("aria-selected", String(on));
  });
  if (tool && con.mode === "json") syncJsonFromForm();
  updateRunHint();
}

/* ================= 参数：表单 / JSON ================= */
function argField(key, spec, required) {
  const kind = fieldKind(spec);
  const type = Array.isArray(spec.type) ? spec.type[0] : (spec.type || "string");
  const id = `arg-${key}`;
  const desc = String(spec.description || "").trim();
  const label = `<label for="${esc(id)}"><span class="arg-key">${esc(key)}</span>` +
    `${required ? '<b title="必填">*</b>' : ""}${desc ? `<span class="arg-desc">${esc(desc)}</span>` : ""}</label>`;
  const attrs = `id="${esc(id)}" data-arg="${esc(key)}" data-type="${esc(type)}"`;
  const def = spec.default;
  const optional = required ? "" : ' placeholder="（不传）"';
  if (kind === "checkbox") return `<div class="arg-row">${label}<input type="checkbox" ${attrs}${def ? " checked" : ""}></div>`;
  if (kind === "select") {
    return `<div class="arg-row">${label}<select ${attrs}>${required ? "" : '<option value="">（不传）</option>'}` +
      (spec.enum || []).map((v) => `<option value="${esc(String(v))}"${String(v) === String(def) ? " selected" : ""}>${esc(String(v))}</option>`).join("") +
      "</select></div>";
  }
  if (kind === "number") {
    return `<div class="arg-row">${label}<input type="number" inputmode="decimal"${type === "number" ? ' step="any"' : ' step="1"'}` +
      `${spec.minimum != null ? ` min="${esc(String(spec.minimum))}"` : ""}${spec.maximum != null ? ` max="${esc(String(spec.maximum))}"` : ""}` +
      ` ${attrs} value="${def != null ? esc(String(def)) : ""}"${optional}></div>`;
  }
  if (kind === "textarea") {
    return `<div class="arg-row">${label}<textarea ${attrs} spellcheck="false" ` +
      `placeholder="${type === "array" ? "JSON 数组，或每行 / 逗号分隔一项" : "JSON 对象"}">${def != null ? esc(JSON.stringify(def, null, 2)) : ""}</textarea></div>`;
  }
  return `<div class="arg-row">${label}<input type="text" ${attrs} autocomplete="off" spellcheck="false" ` +
    `value="${def != null ? esc(String(def)) : ""}"${optional}></div>`;
}

function renderArgsForm() {
  const tool = currentTool();
  const wrap = $("#console-form-wrap");
  if (!tool) { wrap.innerHTML = emptyState("选择工具后生成参数表单", "tools"); return; }
  const schema = tool.input_schema || {};
  const props = schema.properties || {};
  const required = new Set(schema.required || []);
  const keys = Object.keys(props);
  wrap.innerHTML = keys.length ? keys.map((k) => argField(k, props[k], required.has(k))).join("")
    : emptyState("该工具没有参数", "info");
}

/** 表单 → 参数对象（只含已填项）；非法值在控件上标记 invalid。 */
function collectArgs() {
  const props = (currentTool()?.input_schema || {}).properties || {};
  const args = {};
  $$("#console-form-wrap [data-arg]").forEach((el) => {
    const spec = props[el.dataset.arg] || {};
    const isBool = el.dataset.type === "boolean";
    const value = parseArg(isBool ? el.checked : el.value, spec);
    el.classList.toggle("invalid", !isBool && el.value.trim() !== "" && value === undefined);
    if (value !== undefined) args[el.dataset.arg] = value;
  });
  return args;
}

function syncJsonFromForm() {
  $("#console-json").value = JSON.stringify({ ...con.extra, ...collectArgs() }, null, 2);
  $("#console-json-err").textContent = "";
}

/** JSON → 表单：schema 内的键回填控件；schema 外的键保存在 con.extra（切回 JSON 时不丢）。 */
function syncFormFromJson() {
  const text = $("#console-json").value.trim();
  let parsed;
  try { parsed = text ? JSON.parse(text) : {}; }
  catch {
    $("#console-json-err").textContent = "不是合法 JSON：请修正后再切回表单";
    return false;
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    $("#console-json-err").textContent = "参数必须是 JSON 对象";
    return false;
  }
  $("#console-json-err").textContent = "";
  con.extra = {};
  for (const [key, value] of Object.entries(parsed)) {
    const el = $(`#console-form-wrap [data-arg="${CSS.escape(key)}"]`);
    if (!el) { con.extra[key] = value; continue; }
    if (el.dataset.type === "boolean") el.checked = !!value;
    else if (el.tagName === "TEXTAREA") el.value = typeof value === "string" ? value : JSON.stringify(value, null, 2);
    else el.value = typeof value === "string" ? value : JSON.stringify(value);
  }
  return true;
}

function setMode(mode) {
  if (mode === con.mode) return;
  // JSON 有误时不允许切回表单，避免静默丢弃已输入的参数
  if (con.mode === "json" && mode === "form" && !syncFormFromJson()) return;
  if (con.mode === "form" && mode === "json" && currentTool()) syncJsonFromForm();
  con.mode = mode;
  $("#console-form-wrap").hidden = mode !== "form";
  $("#console-json-wrap").hidden = mode !== "json";
  $$("#console-argmode .chip").forEach((c) => {
    const on = c.dataset.m === mode;
    c.classList.toggle("active", on);
    c.setAttribute("aria-pressed", String(on));
  });
}

/* ================= 调用 ================= */
function currentArgs() {
  if (con.mode === "json") {
    const text = $("#console-json").value.trim();
    const parsed = text ? JSON.parse(text) : {};
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("参数必须是 JSON 对象");
    return parsed;
  }
  return { ...con.extra, ...collectArgs() };
}

function updateRunHint() {
  const tool = currentTool();
  const hint = $("#console-run-hint");
  $("#console-run").disabled = !tool || !con.state.target;
  hint.textContent = !con.state.target ? "未绑定目标"
    : !tool ? "未选择工具"
      : tool.min_level > unlocked() ? `该工具为 L${tool.min_level}，需先解锁；调用时逐项确认`
        : tool.min_level >= 2 ? "L2+ 工具：每次调用逐项确认" : "";
}

async function runTool() {
  const tool = currentTool();
  if (!tool) return;
  let args;
  try { args = currentArgs(); }
  catch (err) {
    if (con.mode === "json") $("#console-json-err").textContent = err.message;
    toast(err.message, "err");
    return;
  }
  const required = ((tool.input_schema || {}).required || []).filter((k) => args[k] === undefined);
  if (required.length) {
    toast(`缺少必填参数：${required.join("、")}`, "warn");
    setMode("form");
    $(`#console-form-wrap [data-arg="${CSS.escape(required[0])}"]`)?.focus();
    return;
  }
  const restore = setLoading($("#console-run"), "调用中…");
  const hint = $("#console-run-hint");
  const prevHint = hint.textContent;
  hint.textContent = "执行中（如触发门控，请在弹窗中逐字确认）";
  try {
    const r = await post("/api/tools/call", { name: tool.name, arguments: args });
    renderResult(tool.name, args, r);
    pushHistory(tool.name, args, r);
  } catch (err) {
    if (err.code !== 401) toast(err.message, "err");
  } finally {
    restore();
    hint.textContent = prevHint;
    updateRunHint();
  }
}

function renderResult(name, args, r) {
  const res = (r && r.result) || {};
  const has = Object.keys(res).length > 0;
  con.result = { name, arguments: args, response: r };
  $("#console-result-card").hidden = false;
  $("#console-result-title").textContent = `调用结果 · ${name}`;
  const statusCls = { success: "ok", partial: "warn", failure: "bad", timeout: "bad", cancelled: "" }[res.status]
    ?? (res.success ? "ok" : "bad");
  const notices = [
    !has && r && r.error ? `<div class="callout danger">${esc(r.error)}</div>` : "",
    res.error ? `<div class="callout danger"><strong>错误：</strong>${esc(res.error)}${res.error_code ? `（${esc(res.error_code)}）` : ""}</div>` : "",
    res.outcome_unknown ? '<div class="callout danger"><strong>结果未知：</strong>调用超时或被中断，目标侧状态不可确认，请勿当作「未执行」处理。</div>' : "",
    res.summary ? `<div class="callout">${esc(res.summary)}</div>` : "",
  ].join("");
  const list = (title, items, pick) => (items && items.length
    ? `<div class="drawer-section-title mt-12">${esc(title)}</div>` +
      items.map((it) => `<div class="leaf">▸ ${esc(String(pick ? pick(it) : it))}</div>`).join("") : "");
  const io = (res.stdout || res.stderr)
    ? `<details class="json-node mt-12"><summary>stdout / stderr</summary>` +
      (res.stdout ? `<pre class="md-raw">${esc(String(res.stdout).slice(0, 4000))}</pre>` : "") +
      (res.stderr ? `<pre class="md-raw">${esc(String(res.stderr).slice(0, 4000))}</pre>` : "") + "</details>" : "";
  $("#console-result").innerHTML = notices + kvGrid([
    ["状态", raw(badge(has ? (STATUS_LABEL[res.status] || (res.success ? "成功" : "失败")) : "失败", statusCls))],
    ["置信度", has ? String(res.confidence ?? "—") : "—"],
    ["耗时", res.elapsed_seconds ? `${Number(res.elapsed_seconds).toFixed(2)}s` : "—"],
    ["降级", res.degraded ? raw(badge("降级模式", "warn")) : "否"],
  ]) + (has ? jsonTree(res.data || {}, "data") : "") +
    list("产物", res.artifacts, (a) => (typeof a === "object" ? a.path ?? JSON.stringify(a) : a)) +
    list("证据来源", res.evidence) + io;
  $("#console-result-card").scrollIntoView({ behavior: "smooth", block: "start" });
}

/* ================= 调用历史（页签级） ================= */
function loadHistory() {
  try {
    const list = JSON.parse(tabState.get(HISTORY_KEY, "[]"));
    return Array.isArray(list) ? list : [];
  } catch { return []; }
}
function pushHistory(name, args, r) {
  const item = { name, arguments: args, ok: !!(r && r.ok),
    ts: new Date().toLocaleTimeString("zh-CN", { hour12: false }) };
  tabState.set(HISTORY_KEY, JSON.stringify([item, ...loadHistory()].slice(0, HISTORY_MAX)));
  renderHistory();
}
function renderHistory() {
  const list = loadHistory();
  $("#console-history").innerHTML = list.length
    ? `<div class="drawer-section-title">最近调用（仅当前页签）<button class="btn sm ghost" data-act="clear-history">清空</button></div>` +
      list.map((h, i) => {
        const brief = JSON.stringify(h.arguments).slice(0, 160);
        return `<div class="tl-item"><button class="btn sm ghost" data-act="use-history" data-i="${i}" title="载入这次调用的参数">${icon("history", 12)} ${esc(h.name)}</button>` +
          `<span class="tl-text">${esc(brief)}</span><span class="badge ${h.ok ? "ok" : "bad"}">${h.ok ? "成功" : "失败"}</span>` +
          `<span class="tl-text faint">${esc(h.ts)}</span></div>`;
      }).join("")
    : emptyState("暂无调用记录", "history");
}

/* ================= 面板装配 ================= */
async function loadConsole(params = new URLSearchParams()) {
  const [stateD, cat] = await Promise.all([guard(api("/api/console/state")), catalog.get()]);
  if (stateD && stateD.ok && stateD.console) con.state = stateD.console;
  if (cat && cat.tools) con.tools = cat.tools.filter((t) => t.enabled);
  const wanted = params.get("tool");
  if (wanted && wanted !== con.selected) {   // 从工具目录「调用」跳入：清掉选择器筛选
    con.q = "";
    $("#console-tool-q").value = "";
    con.level = 0;
    levelRow?.set(0);
  }
  setState();
  selectTool(wanted || con.selected);
}

function bindConsole() {
  $("#console-form").addEventListener("submit", (e) => { e.preventDefault(); bindTarget(e.target); });
  $("#console-unlock2").onclick = () => unlock(2);
  $("#console-unlock3").onclick = () => unlock(3);
  $("#console-picker").addEventListener("click", (e) => {
    const item = e.target.closest(".picker-item");
    if (item) selectTool(item.dataset.tool);
  });
  $("#console-tool-q").addEventListener("input", debounce((e) => { con.q = e.target.value; renderPicker(); }, 120));
  levelRow = chipRow($("#console-level"), {
    items: [{ value: 0, label: "全部级别" }, { value: 1, label: "L1" }, { value: 2, label: "L2" }, { value: 3, label: "L3" }],
    value: 0, onChange: (v) => { con.level = Number(v); renderPicker(); },
  });
  $("#console-argmode").addEventListener("click", (e) => {
    const chip = e.target.closest(".chip");
    if (chip) setMode(chip.dataset.m);
  });
  $("#console-json").addEventListener("input", () => { $("#console-json-err").textContent = ""; });
  $("#console-run").onclick = runTool;
  $("#console-history-toggle").onclick = (e) => {
    const box = $("#console-history");
    box.hidden = !box.hidden;
    e.currentTarget.setAttribute("aria-pressed", String(!box.hidden));
    if (!box.hidden) renderHistory();
  };
  $("#console-result-copy").onclick = () => con.result &&
    copyText(JSON.stringify(con.result.response, null, 2), "已复制完整响应 JSON");
  $("#console-result-dl").onclick = () => con.result &&
    downloadText(JSON.stringify(con.result.response, null, 2),
      `recon-console-${con.result.name}-${Date.now()}.json`, "application/json");
  bindActions($("#console-history"), {
    "use-history"(el) {
      const h = loadHistory()[Number(el.dataset.i)];
      if (!h) return;
      if (h.name !== con.selected) selectTool(h.name);
      con.extra = {};
      $("#console-json").value = JSON.stringify(h.arguments, null, 2);
      con.mode = "json";
      setMode("form");
    },
    "clear-history"() { tabState.set(HISTORY_KEY, "[]"); renderHistory(); },
  });
  on("console_status", (m) => setState(m.console));
  on("catalog", (d) => {   // 目录被其它面板刷新：仅当本面板激活时同步选择器
    if (getActivePanel() !== "console") return;
    con.tools = (d.tools || []).filter((t) => t.enabled);
    renderPicker();
  });
}

export const PANELS = {
  console: { title: "工具调用台", group: "scan", icon: "console", wide: true, load: loadConsole, bind: bindConsole },
};
