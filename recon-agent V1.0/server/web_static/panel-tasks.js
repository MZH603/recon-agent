/* 面板：任务中心 / 级联扫描 / 快速 L1 / 编排扫描。
   任务中心对标 ARTEX「任务列表」：搜索 + 类型/状态筛选 + 点击行打开「任务 · 执行过程」抽屉。 */
import {
  $, $$, KIND_LABEL, KIND_SHORT, SCAN_STATUS, api, buildHash, catalog, debounce, elapsedSec, esc,
  fmtDuration, getActivePanel, guard, latestStage, logs, on, post, whenActive,
} from "./core.js";
import {
  badge, chipRow, createLogFeed, dataTable, emptyState, kindBadge, levelBadge, levelPips,
  mountLevelChips, raw, setLoading, shortId, statusBadge, toast,
} from "./components.js";
import { openActivityStream, openTaskDetail } from "./actions.js";

let scans = [];
const centerFilter = { q: "", kind: "", status: "" };
let centerTable = null;
const recentTables = new Map();   // 「最近任务」容器 → dataTable

async function fetchScans() {
  const d = await guard(api("/api/scans"));
  if (!d || !d.ok) return false;
  scans = d.scans || [];
  return true;
}

/* ================= 任务列表 ================= */
// 运行中的行带 data-live：阶段 / 耗时由 tickLive 每秒就地刷新（日志只进活动流，
// 不触发列表重载；不重建表格则翻页、排序与键盘焦点都不受影响）
const liveAttr = (s, what) => (s.status === "running" ? ` data-live="${what}" data-scan="${esc(s.scan_id)}"` : "");
const stageHtml = (s) => (s.status !== "running" ? "" :
  `<div class="cell-dim truncate"${liveAttr(s, "stage")}>${esc(latestStage(logs.all(), s.scan_id))}</div>`);
const durationCell = (s) => {
  const sec = elapsedSec(s.started, s.finished);
  return `<span class="num"${liveAttr(s, "duration")}>${sec == null ? "—" : fmtDuration(sec)}</span>`;
};
const targetCell = (s) => `<div class="cell-main">${esc(s.target)}</div><div class="cell-dim">${esc(shortId(s.scan_id))}</div>`;
const startedCell = (s) => `<span class="mono nowrap">${esc(s.started || "—")}</span>`;
const reportCell = (s) => {
  const names = s.reports || [];
  return names.length
    ? `<a href="#/reports?view=${encodeURIComponent(names[0])}" title="${esc(names.join("\n"))}">${names.length} 份</a>`
    : '<span class="faint">—</span>';
};
const statusCell = (s) => `${statusBadge(s.status)}${s.status === "running" ? '<span class="spinner sm" aria-label="运行中"></span>' : ""}`;

const CENTER_COLUMNS = [
  { key: "target", label: "目标 / 任务号", render: targetCell },
  { key: "kind", label: "类型", render: (s) => kindBadge(s.kind) },
  { key: "level", label: "级别", sortValue: (s) => s.gate_level, render: (s) => levelPips(s.level, s.gate_level) },
  { key: "status", label: "状态 / 阶段", render: (s) => statusCell(s) + stageHtml(s) },
  { key: "started", label: "开始", defaultDir: "desc", render: startedCell },
  { key: "duration", label: "耗时", render: durationCell },
  { key: "reports", label: "报告", render: reportCell },
];
const RECENT_COLUMNS = [
  { key: "target", label: "目标", render: targetCell },
  { key: "status", label: "状态", render: (s) => statusCell(s) + stageHtml(s) },
  { key: "started", label: "开始", defaultDir: "desc", render: startedCell },
  { key: "duration", label: "耗时", render: durationCell },
  { key: "reports", label: "报告", render: reportCell },
];

const KIND_CHIPS = [{ value: "", label: "全部" }, { value: "cascade", label: "级联" },
  { value: "pipeline", label: "L1 流水线" }, { value: "custom", label: "编排" }];
const STATUS_CHIPS = [{ value: "", label: "全部" }, { value: "running", label: "运行中" },
  { value: "done", label: "已完成" }, { value: "failed", label: "失败" },
  { value: "cancelled", label: "已取消" }, { value: "error", label: "异常" }];

/** 就地刷新 chips 上的计数（不重建 DOM，键盘焦点不丢）。countFor(value) 返回该筛选值的条数。 */
function updateChipCounts(el, countFor) {
  $$(".chip", el).forEach((c) => {
    const n = c.querySelector(".chip-n");
    if (n) n.textContent = String(countFor(c.dataset.v));
  });
}

function renderRecent(container, kind) {
  if (!container) return;
  let table = recentTables.get(container);
  if (!table) {
    table = dataTable({
      columns: RECENT_COLUMNS, pageSize: 5, compact: true, sortKey: "started", sortDir: "desc",
      onRowClick: (s) => openTaskDetail(s.scan_id), emptyText: "暂无任务（启动后显示在此）",
    });
    container.replaceChildren(table.el);
    recentTables.set(container, table);
  }
  table.update({ rows: scans.filter((s) => s.kind === kind) });
}

function renderCenter() {
  if (!centerTable) return;
  const q = centerFilter.q.toLowerCase();
  const rows = scans.filter((s) => (!centerFilter.kind || s.kind === centerFilter.kind)
    && (!centerFilter.status || s.status === centerFilter.status)
    && (!q || `${s.target} ${s.scan_id} ${s.note || ""} ${KIND_LABEL[s.kind] || ""}`.toLowerCase().includes(q)));
  centerTable.update({ rows });
  updateChipCounts($("#tasks-kind"), (v) => scans.filter((s) => !v || s.kind === v).length);
  updateChipCounts($("#tasks-status"), (v) => scans.filter((s) => !v || s.status === v).length);
}

async function loadScans() {
  if (!(await fetchScans())) return;
  renderRecent($("#scan-list"), "cascade");
  renderRecent($("#pipeline-list"), "pipeline");
  renderRecent($("#orchestrate-list"), "custom");
  renderCenter();
}

async function loadTasks(params = new URLSearchParams()) {
  const open = params.get("scan");
  if (open) {
    history.replaceState(null, "", buildHash("tasks"));   // 只打开一次：刷新页面不重复弹抽屉
    openTaskDetail(open);
  }
  await loadScans();
}

const LIVE_PANELS = ["tasks", "scan", "pipeline", "orchestrate"];

/** 就地刷新当前页面上运行中行的阶段与耗时（仅在相关面板激活时每秒执行）。 */
function tickLive() {
  const running = new Map(scans.filter((s) => s.status === "running").map((s) => [s.scan_id, s]));
  if (!running.size) return;
  $$("[data-live]").forEach((el) => {
    const s = running.get(el.dataset.scan);
    if (!s) return;
    el.textContent = el.dataset.live === "stage"
      ? latestStage(logs.all(), s.scan_id) : fmtDuration(elapsedSec(s.started, s.finished) ?? 0);
  });
}

function bindTasks() {
  centerTable = dataTable({
    columns: CENTER_COLUMNS, pageSize: 20, sortKey: "started", sortDir: "desc",
    onRowClick: (s) => openTaskDetail(s.scan_id),
    emptyText: "暂无任务（任务列表保存在服务进程内存中，重启后清空）",
  });
  $("#tasks-table").replaceChildren(centerTable.el);
  chipRow($("#tasks-kind"), { items: KIND_CHIPS.map((c) => ({ ...c, count: 0 })), value: "",
    onChange: (v) => { centerFilter.kind = v; renderCenter(); } });
  chipRow($("#tasks-status"), { items: STATUS_CHIPS.map((c) => ({ ...c, count: 0 })), value: "",
    onChange: (v) => { centerFilter.status = v; renderCenter(); } });
  $("#tasks-q").addEventListener("input", debounce((e) => { centerFilter.q = e.target.value; renderCenter(); }, 150));
  $("#tasks-refresh").onclick = () => loadScans();
  setInterval(() => { if (LIVE_PANELS.includes(getActivePanel())) tickLive(); }, 1000);
  on("scan_status", whenActive(LIVE_PANELS, loadScans));
  on("scan_status", (m) => {   // 任务结束通知（带「详情」入口）
    const s = m.scan;
    if (!s || s.status === "running") return;
    const type = s.status === "done" ? "ok" : s.status === "cancelled" ? "info" : "err";
    toast(`${KIND_SHORT[s.kind] || "任务"} ${s.target} · ${SCAN_STATUS[s.status]?.label || s.status}`, type,
      { action: { label: "详情", onClick: () => openTaskDetail(s.scan_id) } });
  });
}

/* ================= 启动表单（级联 / 流水线） ================= */
function requireAuthorized(form) {
  const box = form.elements.authorized;
  if (box.checked) return true;
  toast("必须先勾选「我已获得合法书面授权」（HARD）", "warn");
  box.focus();
  return false;
}

/** agents 留空 → null（用配置默认值）；显式给出时必须是 1..4 的整数。 */
function agentsOf(form) {
  const raw = (form.elements.agents?.value || "").trim();
  if (!raw) return { agents: null };
  const n = Number(raw);
  return Number.isInteger(n) && n >= 1 && n <= 4
    ? { agents: n } : { error: "agent 并发必须是 1..4 的整数（留空用默认值）" };
}

async function startScan(form, mode) {
  const status = form.querySelector('[role="status"]');
  const target = form.elements.target.value.trim();
  if (!target) { toast("请填写目标域名", "warn"); form.elements.target.focus(); return; }
  if (!requireAuthorized(form)) return;
  const { agents, error } = agentsOf(form);
  if (error) { status.textContent = error; toast(error, "err"); return; }
  const body = { target, mode, authorized: true, agents, note: (form.elements.note?.value || "").trim() };
  if (mode === "cascade") {
    body.level = Number(form.elements.level.value);
    body.auto_confirm = form.elements.auto_confirm.checked;
    body.serial = form.elements.serial.checked;
  } else {
    body.output_format = form.elements.output_format.value;
    if (form.elements.diff_path.value.trim()) body.diff_path = form.elements.diff_path.value.trim();
  }
  const submitBtn = form.querySelector('button[type="submit"]');
  if (submitBtn.disabled) return;   // 正在提交（连点 / 重复回车）
  const restore = setLoading(submitBtn, "启动中…");
  try {
    const r = await post("/api/scan/start", body);
    restore();
    if (!r.ok) { status.textContent = r.error || "启动失败"; toast(r.error || "启动失败", "err"); return; }
    status.textContent = "";
    // 每次启动都是一次独立的授权声明：换目标再启动时必须重新勾选（HARD）
    form.elements.authorized.checked = false;
    toast(`${r.scan.target} 已启动`, "ok",
      { action: { label: "查看任务", onClick: () => openTaskDetail(r.scan.scan_id) } });
    await loadScans();
  } catch (err) {
    restore();
    if (err.code !== 401) { status.textContent = err.message; toast(err.message, "err"); }
  }
}

/** 「复跑」带入参数：只填目标与运行选项，授权声明必须由操作者重新勾选（HARD）。 */
function prefill(form, params, pick) {
  if (!params || !params.has("target")) return;
  form.elements.target.value = params.get("target") || "";
  pick(form, params);
  form.elements.authorized.checked = false;
  form.scrollIntoView({ behavior: "smooth", block: "start" });
  toast("已带入上次任务的参数，请重新确认授权声明", "info");
}

const pickCascade = (form, p) => {
  if (p.has("level")) form.elements.level.value = p.get("level");
  if (p.has("agents")) form.elements.agents.value = p.get("agents");
  if (p.has("note")) form.elements.note.value = p.get("note");
  form.elements.auto_confirm.checked = p.get("auto_confirm") === "1";
  form.elements.serial.checked = p.get("serial") === "1";
};

/* 绑定函数必须一个面板一个：外壳会对每个面板各调用一次 bind()，
   两个面板共用同一个函数会让 submit 监听注册两遍（一次点击启动两次请求）。 */
function bindScan() {
  $("#scan-form").addEventListener("submit", (e) => { e.preventDefault(); startScan(e.target, "cascade"); });
  const feed = createLogFeed($("#scan-feed"), { limit: 500 });
  mountLevelChips($("#scan-feed-levels"), feed);
  const pauseBtn = $("#scan-feed-pause");
  pauseBtn.onclick = () => {
    const paused = !feed.state.paused;
    feed.setPaused(paused);
    pauseBtn.setAttribute("aria-pressed", String(paused));
    pauseBtn.textContent = paused ? "继续" : "暂停";
  };
  $("#scan-feed-open").onclick = () => openActivityStream({});
}

function bindPipeline() {
  $("#pipeline-form").addEventListener("submit", (e) => { e.preventDefault(); startScan(e.target, "pipeline"); });
}

/* ================= 编排扫描 ================= */
// 工具对上游产物的依赖（口径与 server/web_orchestration.py 的 ORCHESTRATION_RECIPES 一致）：
// 「跳过」= 缺上游时该工具不发起任何调用；「仅主目标」= 缺上游时退回只处理主目标。
const UPSTREAM = {
  alive_os_probe: { needs: ["subdomain_enum"], why: "存活主机列表", effect: "未勾选时仅探测主目标" },
  deep_fingerprint: { needs: ["subdomain_enum"], why: "存活主机列表", effect: "未勾选时仅探测主目标" },
  dir_enum: { needs: ["fingerprint", "nmap_scan"], why: "高价值主机", effect: "未勾选时仅枚举主目标" },
  service_banner: { needs: ["nmap_scan"], why: "开放端口", effect: "未勾选时该工具跳过" },
  reverse_dns: { needs: ["origin_hunt"], why: "候选源站 IP", effect: "未勾选时该工具跳过" },
  topology_trace: { needs: ["nmap_scan"], why: "开放端口", effect: "未勾选时该工具跳过" },
  dir_enum_deep: { needs: ["fingerprint", "nmap_scan"], why: "高价值主机", effect: "未勾选时该工具跳过" },
  api_doc_probe: { needs: ["fingerprint", "nmap_scan"], why: "高价值主机", effect: "未勾选时该工具跳过" },
  param_mining: { needs: ["fingerprint", "nmap_scan"], why: "高价值主机", effect: "未勾选时该工具跳过" },
  surface_check: { needs: ["fingerprint", "nmap_scan"], why: "高价值主机", effect: "未勾选时该工具跳过" },
  vhost_scan: { needs: ["subdomain_enum"], why: "子域候选", effect: "未勾选时候选列表为空" },
  cloud_enum: { needs: ["subdomain_enum"], why: "子域列表", effect: "未勾选时列表为空" },
};
const LEVEL_HINT = { 1: "被动 / 基础侦察 · 无需门控", 2: "深度探测 · 三级门控", 3: "自适应低扰动 · 三级门控 + 逐项确认" };
const orch = { tools: [], presets: [], selected: new Set(), q: "", pendingTools: null };

function missingUpstream(name) {
  const up = UPSTREAM[name];
  return up ? up.needs.filter((n) => !orch.selected.has(n)) : [];
}
/** 依赖提示就地更新：选中工具但缺上游时显示「!」（不重建 DOM，键盘焦点不丢）。 */
function refreshHints() {
  $$("#orchestrate-tools .tool-check[data-tool]").forEach((label) => {
    const name = label.dataset.tool;
    const missing = orch.selected.has(name) ? missingUpstream(name) : [];
    let mark = label.querySelector(".hint-warn");
    if (!missing.length) { mark?.remove(); return; }
    const up = UPSTREAM[name];
    const tip = `依赖上游：${missing.join("、")}（提供${up.why}）—— ${up.effect}`;
    if (!mark) {
      label.insertAdjacentHTML("beforeend", '<span class="hint-warn" tabindex="0"></span>');
      mark = label.querySelector(".hint-warn");
    }
    mark.title = tip;
    mark.setAttribute("aria-label", tip);
  });
}

function refreshCounts() {
  $$("#orchestrate-tools .level-group").forEach((g) => {
    const boxes = $$("input[name=orch]", g);
    const on = boxes.filter((b) => b.checked).length;
    const count = g.querySelector("[data-count]");
    if (count) count.textContent = `已选 ${on}/${boxes.length}`;
    const btn = g.querySelector('[data-act="group"]');
    if (btn) btn.textContent = boxes.length && on === boxes.length ? "取消本组" : "全选本组";
  });
  const sel = orch.tools.filter((t) => orch.selected.has(t.name));
  const levels = [...new Set(sel.map((t) => t.min_level))].sort();
  const gated = levels.filter((lv) => lv > 1);
  $("#orchestrate-summary").textContent = !sel.length ? "尚未勾选工具"
    : `已选 ${sel.length} 项 · 最高 L${levels[levels.length - 1]}` +
      (gated.length ? ` · 启动后需通过 ${gated.map((lv) => `L${lv}`).join("、")} 三级门控` : " · 无需门控");
}

function renderOrchestrateGrid() {
  const q = orch.q.toLowerCase();
  const groups = [1, 2, 3].map((lv) => ({
    lv, tools: orch.tools.filter((t) => t.min_level === lv
      && (!q || `${t.name} ${t.description || ""}`.toLowerCase().includes(q))),
  })).filter((g) => g.tools.length);
  $("#orchestrate-tools").innerHTML = groups.map((g) => `
    <div class="level-group" data-lv="${g.lv}">
      <div class="level-group-head">${raw(levelBadge(g.lv))}<span class="muted">${LEVEL_HINT[g.lv]}</span><span class="spacer"></span>
        <span class="muted" data-count></span>
        <button class="btn sm ghost" data-act="group" data-lv="${g.lv}">全选本组</button></div>
      <div class="tool-grid">${g.tools.map((t) => `
        <label class="tool-check${orch.selected.has(t.name) ? " checked" : ""}" data-tool="${esc(t.name)}">
          <input type="checkbox" name="orch" value="${esc(t.name)}"${orch.selected.has(t.name) ? " checked" : ""}>
          <span class="tc-name">${esc(t.name)}</span>
          <span class="tc-desc" title="${esc(t.description || "")}">${esc(t.description || "")}</span>
        </label>`).join("")}</div>
    </div>`).join("") || emptyState("没有匹配的工具", "search");
  refreshCounts();
  refreshHints();
}

function renderPresetOptions() {
  const sel = $("#orchestrate-preset");
  const current = sel.value;
  sel.innerHTML = '<option value="">手动勾选</option>' + orch.presets.map((p) =>
    `<option value="${esc(p.id)}">${esc(p.label)}（${p.tools.length} 项）</option>`).join("");
  sel.value = orch.presets.some((p) => p.id === current) ? current : "";
}

function showPresetNote(presetId) {
  const box = $("#orchestrate-preset-note");
  const p = orch.presets.find((x) => x.id === presetId);
  box.hidden = !p;
  if (!p) return;
  const levelOf = (n) => (orch.tools.find((t) => t.name === n) || {}).min_level || 1;
  const levels = p.tools.map(levelOf);
  box.innerHTML = `<strong>${esc(p.label)}</strong>：${p.tools.map((n) => badge(n, "acc")).join(" ")}<br>` +
    `<span class="muted">共 ${p.tools.length} 项 · 最高 L${Math.max(...levels)}` +
    `${levels.some((lv) => lv > 1) ? " · 含需门控的工具" : " · 全部无需门控"}</span>`;
}

function setSelected(tools) {
  orch.selected = new Set(tools.filter((n) => orch.tools.some((t) => t.name === n)));
  $$("#orchestrate-tools input[name=orch]").forEach((b) => {
    const on = orch.selected.has(b.value);
    b.checked = on;
    b.closest(".tool-check").classList.toggle("checked", on);
  });
  refreshCounts();
  refreshHints();
}

async function startOrchestration(form) {
  const target = form.elements.target.value.trim();
  if (!target) { toast("请填写目标域名", "warn"); form.elements.target.focus(); return; }
  if (!requireAuthorized(form)) return;
  const { agents, error } = agentsOf(form);
  if (error) { toast(error, "err"); return; }
  const tools = [...orch.selected];
  if (!tools.length) { toast("请至少勾选一个工具", "warn"); return; }
  const restore = setLoading(form.querySelector('button[type="submit"]'), "启动中…");
  try {
    const r = await post("/api/scan/start", {
      target, mode: "custom", tools, authorized: true, agents,
      auto_confirm: form.elements.auto_confirm.checked, note: form.elements.note.value.trim(),
    });
    restore();
    if (!r.ok) { toast(r.error || "启动失败", "err"); return; }
    toast(`编排任务已启动（${tools.length} 项工具）`, "ok",
      { action: { label: "查看任务", onClick: () => openTaskDetail(r.scan.scan_id) } });
    await loadScans();
  } catch (err) {
    restore();
    if (err.code !== 401) toast(err.message, "err");
  }
}

async function loadOrchestration(params = new URLSearchParams()) {
  const form = $("#orchestrate-form");
  if (params.has("target")) {
    form.elements.target.value = params.get("target") || "";
    if (params.has("agents")) form.elements.agents.value = params.get("agents");
    if (params.has("note")) form.elements.note.value = params.get("note");
    form.elements.auto_confirm.checked = params.get("auto_confirm") === "1";
    form.elements.authorized.checked = false;   // HARD：授权声明每次重新勾选
    if (params.get("tools")) orch.pendingTools = params.get("tools").split(",");
    form.scrollIntoView({ behavior: "smooth", block: "start" });
    toast("已带入上次任务的参数，请重新确认授权声明", "info");
  }
  const data = await catalog.get();
  if (!data) {
    $("#orchestrate-tools").innerHTML = emptyState("工具目录加载失败，请到「工具目录」面板刷新", "alert");
    return;
  }
  orch.presets = data.presets || [];
  orch.tools = (data.tools || []).filter((t) => t.orchestratable);
  renderPresetOptions();
  if (orch.pendingTools) { setSelected(orch.pendingTools); orch.pendingTools = null; }
  renderOrchestrateGrid();
  await loadScans();
}

function bindOrchestration() {
  const form = $("#orchestrate-form");
  form.addEventListener("submit", (e) => { e.preventDefault(); startOrchestration(form); });
  $("#orchestrate-preset").addEventListener("change", (e) => {
    showPresetNote(e.target.value);
    const p = orch.presets.find((x) => x.id === e.target.value);
    if (p) setSelected(p.tools);
  });
  $("#orchestrate-q").addEventListener("input", debounce((e) => {
    orch.q = e.target.value;
    renderOrchestrateGrid();
  }, 150));
  $("#orchestrate-none").onclick = () => { setSelected([]); $("#orchestrate-preset").value = ""; showPresetNote(""); };
  $("#orchestrate-tools").addEventListener("change", (e) => {
    const box = e.target.closest("input[name=orch]");
    if (!box) return;
    box.checked ? orch.selected.add(box.value) : orch.selected.delete(box.value);
    box.closest(".tool-check").classList.toggle("checked", box.checked);
    refreshCounts();
    refreshHints();
  });
  $("#orchestrate-tools").addEventListener("click", (e) => {
    const btn = e.target.closest('[data-act="group"]');
    if (!btn) return;
    const boxes = $$(`.level-group[data-lv="${btn.dataset.lv}"] input[name=orch]`);
    const all = boxes.every((b) => b.checked);
    boxes.forEach((b) => { all ? orch.selected.delete(b.value) : orch.selected.add(b.value); });
    setSelected([...orch.selected]);
  });
}

/* ================= 面板注册 ================= */
export const PANELS = {
  tasks: { title: "任务中心", group: "workbench", icon: "tasks", wide: true, load: loadTasks, bind: bindTasks },
  scan: { title: "级联扫描", group: "scan", icon: "scan", load: loadScan, bind: bindScan },
  pipeline: { title: "快速 L1", group: "scan", icon: "pipeline", load: () => loadScans(), bind: bindPipeline },
  orchestrate: { title: "编排扫描", group: "scan", icon: "orchestrate", load: loadOrchestration, bind: bindOrchestration },
};

async function loadScan(params = new URLSearchParams()) {
  prefill($("#scan-form"), params, pickCascade);
  await loadScans();
}
