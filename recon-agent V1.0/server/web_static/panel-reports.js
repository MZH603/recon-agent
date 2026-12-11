/* 面板：报告中心。
   搜索 + 格式筛选 + 目录侧栏 + 原文/渲染切换 + AI 解读（未验证分析）+ 复制下载 + 双报告增量对比。
   深链：#/reports?view=<文件名> 直接打开某份报告（任务详情、监控 diff 等入口使用）。 */
import {
  $, $$, api, csvTable, debounce, esc, guard, jsonTree, mdHeadings, mdRender, on, post, whenActive,
} from "./core.js";
import {
  bindActions, bindJsonCopy, chipRow, copyText, dataTable, downloadText, icon, setLoading, skeleton, toast,
} from "./components.js";

const FORMAT_LABEL = { json: "JSON", markdown: "Markdown", csv: "CSV", state: "状态文件" };
const KIND_OPTIONS = ["json", "markdown", "csv", "state"];
const rep = { list: [], q: "", kind: "", table: null, view: null };

const pickDefault = (formats) => KIND_OPTIONS.find((k) => formats[k]) || Object.keys(formats)[0];
const extOf = (name) => ({ json: "json", md: "markdown", csv: "csv" })[String(name).split(".").pop()] || "json";
const baseOf = (file) => String(file).replace(/\.[^.]+$/, "");

const REPORT_COLUMNS = [
  { key: "name", label: "名称", render: (r) => `<div class="cell-main wrap-any">${esc(r.name)}</div>` },
  { key: "formats", label: "格式（点击查看）", sortable: false,
    render: (r) => Object.entries(r.formats || {}).map(([k]) =>
      `<button class="btn sm" data-act="open" data-fmt="${esc(k)}">${esc(FORMAT_LABEL[k] || k)}</button>`).join(" ") },
  { key: "mtime", label: "时间", defaultDir: "desc", render: (r) => `<span class="mono nowrap">${esc(r.mtime || "—")}</span>` },
  { key: "ai", label: "AI 解读", sortable: false,
    render: (r) => (r.formats && r.formats.json
      ? '<button class="btn sm" data-act="ai" title="调用模型解读该报告的 JSON（未验证分析）">解读</button>'
      : '<span class="faint" title="仅报告 JSON 支持解读">—</span>') },
];

/* ================= 列表 ================= */
function renderReports() {
  if (!rep.table) return;
  const q = rep.q.toLowerCase();
  rep.table.update({ rows: rep.list.filter((r) => (!rep.kind || r.formats[rep.kind])
    && (!q || r.name.toLowerCase().includes(q))) });
  $("#reports-meta").textContent = `${rep.list.length} 份`;
  // 就地刷新筛选计数（不重建 chips，键盘焦点不丢）
  $$("#reports-kind .chip").forEach((c) => {
    const n = c.querySelector(".chip-n");
    if (n) n.textContent = String(rep.list.filter((r) => !c.dataset.v || r.formats[c.dataset.v]).length);
  });
}

function renderDiffSelects() {
  const jsons = rep.list.filter((r) => r.formats && r.formats.json).map((r) => r.formats.json);
  const has = (f) => jsons.includes(f);
  // 首次进入默认选中最近两份；之后保持用户的选择（该文件仍存在时）
  const prevOld = $("#diff-old").value, prevNew = $("#diff-new").value;
  const oldFile = has(prevOld) ? prevOld : (jsons[1] || jsons[0] || "");
  const newFile = has(prevNew) ? prevNew : (jsons[0] || "");
  const options = jsons.map((f) => `<option value="${esc(f)}">${esc(baseOf(f))}</option>`).join("");
  $("#diff-old").innerHTML = options;
  $("#diff-new").innerHTML = options;
  $("#diff-old").value = oldFile;
  $("#diff-new").value = newFile;
  $("#diff-run").disabled = jsons.length < 2;
}

async function loadReports(params = new URLSearchParams()) {
  const d = await guard(api("/api/reports"));
  if (d && d.ok) { rep.list = d.reports || []; renderReports(); renderDiffSelects(); }
  const view = params.get("view");
  if (view && !(rep.view && rep.view.type === "file" && rep.view.file === view)) {
    await openReport(view, { scroll: true });
  }
}

/* ================= 查看器 ================= */
const setBanner = (html, cls = "warn") => {
  $("#report-view-banner").innerHTML = html ? `<div class="callout ${cls}">${html}</div>` : "";
};

function viewText(v) {
  if (!v) return "";
  if (v.type !== "file") return v.markdown || "";
  return v.kind === "json" || v.kind === "state" ? JSON.stringify((v.data && v.data.data) ?? {}, null, 2)
    : (v.data && v.data.text) || "";
}

function renderFormatChips() {
  const v = rep.view;
  $("#report-view-formats").innerHTML = v && v.type === "file"
    ? Object.entries(v.formats).map(([k]) =>
      `<button class="chip${k === v.kind ? " active" : ""}" data-act="fmt" data-fmt="${esc(k)}" aria-pressed="${k === v.kind}">${esc(FORMAT_LABEL[k] || k)}</button>`).join("")
    : "";
}

function renderViewActions() {
  const v = rep.view;
  const box = $("#report-view-actions");
  if (!v) { box.innerHTML = ""; return; }
  const isFileMd = v.type === "file" && v.kind === "markdown";
  box.innerHTML = `
    <button class="btn sm" data-act="copy">${icon("copy", 13)} 复制</button>
    <button class="btn sm" data-act="download">${icon("download", 13)} 下载</button>
    ${isFileMd ? `<button class="btn sm" data-act="raw" aria-pressed="${!!v.raw}">${v.raw ? "渲染视图" : "查看原文"}</button>` : ""}
    ${v.type === "file" && v.formats.json ? `<button class="btn sm primary" data-act="ai" title="调用模型解读报告 JSON（未验证分析）">${icon("sparkles", 13)} AI 解读</button>` : ""}`;
}

function buildToc(md) {
  const heads = mdHeadings(md);
  if (heads.length < 3) return null;
  const nav = document.createElement("nav");
  nav.className = "toc";
  nav.setAttribute("aria-label", "目录");
  nav.innerHTML = heads.map((h) => `<a href="#${h.id}" class="toc-h${h.level}">${esc(h.text)}</a>`).join("");
  return nav;
}

function renderViewBody() {
  const v = rep.view;
  if (!v) return;
  const body = $("#report-view");
  const viewer = $("#report-viewer");
  viewer.querySelector(".toc")?.remove();
  viewer.classList.remove("has-toc");
  const isJson = v.type === "file" && (v.kind === "json" || v.kind === "state");
  const md = v.type === "file" ? (v.data && v.data.text) || "" : v.markdown || "";
  if (isJson) { body.className = "report-view"; body.innerHTML = jsonTree(v.data.data, "", { openDepth: 2 }); }
  else if (v.type === "file" && v.kind === "csv") { body.className = "report-view"; body.innerHTML = csvTable(v.data.text); }
  else if (v.raw) { body.className = "report-view md-raw"; body.textContent = md; }
  else {
    body.className = "report-view md-body";
    body.innerHTML = mdRender(md);
    const toc = buildToc(md);
    if (toc) { viewer.prepend(toc); viewer.classList.add("has-toc"); }
  }
  body.scrollTop = 0;
}

function showLoading(title) {
  $("#report-view-card").hidden = false;
  $("#report-view-title").textContent = title;
  renderFormatChips();
  const body = $("#report-view");
  body.className = "report-view";
  body.innerHTML = skeleton(6);
}

/** 打开报告。nameOrFile 可以是列表里的条目名（不含扩展名）或具体文件名。 */
async function openReport(nameOrFile, { fmt = "", scroll = false } = {}) {
  const entry = rep.list.find((r) => r.name === nameOrFile || Object.values(r.formats || {}).includes(nameOrFile));
  const formats = (entry && entry.formats) || { [extOf(nameOrFile)]: nameOrFile };
  const kind = fmt && formats[fmt] ? fmt
    : Object.keys(formats).find((k) => formats[k] === nameOrFile) || pickDefault(formats);
  const file = formats[kind];
  rep.view = { type: "file", name: entry ? entry.name : baseOf(file), kind, file, formats, raw: false, data: null };
  renderViewActions();
  setBanner("");
  showLoading(rep.view.name);
  if (scroll) $("#report-view-card").scrollIntoView({ behavior: "smooth", block: "start" });
  const d = await guard(api(`/api/report/${encodeURIComponent(file)}`));
  if (!rep.view || rep.view.file !== file || rep.view.type !== "file") return;   // 等待期间已切换
  if (!d || !d.ok) {
    $("#report-view").innerHTML = `<div class="callout danger">${esc(d ? d.error : "加载失败")}</div>`;
    return;
  }
  rep.view.data = d;
  renderViewBody();
}

/** AI 解读（/api/report/{name}/analyze）：只接受报告 JSON，结果带「未验证分析」水印。 */
async function analyzeReport() {
  const v = rep.view;
  if (!v || !v.formats || !v.formats.json) return toast("仅支持对报告 JSON 生成 AI 解读", "warn");
  const file = v.formats.json;
  const btn = $("#report-view-actions [data-act='ai']");
  const restore = btn ? setLoading(btn, "AI 解读中…") : () => {};
  rep.view = { type: "analysis", name: v.name, file, markdown: "" };
  $("#report-view-title").textContent = `${v.name} · AI 解读`;
  renderFormatChips();
  setBanner("正在调用模型解读报告 JSON，通常需要十几秒…", "");
  $("#report-view").className = "report-view";
  $("#report-view").innerHTML = skeleton(6);
  try {
    const r = await post(`/api/report/${encodeURIComponent(file)}/analyze`);
    if (!rep.view || rep.view.file !== file || rep.view.type !== "analysis") return;
    if (!r.ok) {
      setBanner(`<strong>解读失败：</strong>${esc(r.error || "未知错误")}`, "danger");
      $("#report-view").innerHTML = "";
      return;
    }
    rep.view.markdown = r.markdown;
    setBanner(`<strong>未验证分析</strong>：由模型 ${esc(r.model || "")} 生成，仅作线索提示；定级与结论以实测为准。`);
    renderViewBody();
  } catch (err) {
    if (err.code !== 401) { setBanner(`<strong>解读失败：</strong>${esc(err.message)}`, "danger"); }
  } finally {
    restore();
    renderViewActions();
  }
}

async function runDiff() {
  const oldFile = $("#diff-old").value, newFile = $("#diff-new").value;
  if (!oldFile || !newFile) return toast("请选择两份报告 JSON", "warn");
  if (oldFile === newFile) return toast("请选择两份不同的报告", "warn");
  const restore = setLoading($("#diff-run"), "对比中…");
  try {
    const r = await post("/api/reports/diff", { old: oldFile, new: newFile });
    restore();
    if (!r.ok) return toast(r.error || "对比失败", "err");
    rep.view = { type: "diff", name: `${baseOf(oldFile)} → ${baseOf(newFile)}`, file: newFile, markdown: r.markdown, raw: false };
    renderFormatChips();
    renderViewActions();
    setBanner(`<strong>对比口径：</strong>旧 ${esc(baseOf(oldFile))} → 新 ${esc(baseOf(newFile))}；新增 / 消失 / 变更分别列出。`, "");
    renderViewBody();
    $("#report-view-title").textContent = `增量对比：${rep.view.name}`;
    $("#report-view-card").hidden = false;
    $("#report-view-card").scrollIntoView({ behavior: "smooth", block: "start" });
  } catch (err) {
    restore();
    if (err.code !== 401) toast(err.message, "err");
  }
}

/* ================= 面板装配 ================= */
function bindReports() {
  rep.table = dataTable({
    columns: REPORT_COLUMNS, pageSize: 20, sortKey: "mtime", sortDir: "desc",
    onRowClick: (r, e) => { if (!e.target.closest("[data-act]")) openReport(r.name, { scroll: true }); },
    emptyText: "暂无报告（完成一次扫描后生成）",
  });
  $("#reports-table").replaceChildren(rep.table.el);
  chipRow($("#reports-kind"), {
    items: [{ value: "", label: "全部", count: 0 },
      ...KIND_OPTIONS.map((k) => ({ value: k, label: FORMAT_LABEL[k], count: 0 }))],
    value: "", onChange: (v) => { rep.kind = v; renderReports(); },
  });
  $("#reports-q").addEventListener("input", debounce((e) => { rep.q = e.target.value; renderReports(); }, 150));
  $("#reports-refresh").onclick = () => loadReports();
  $("#diff-run").onclick = runDiff;
  bindJsonCopy($("#report-view"));

  const rowOf = (el) => rep.table.rowOf(el.closest("tr"));
  bindActions(rep.table.el, {
    open(el) { const r = rowOf(el); if (r) openReport(r.formats[el.dataset.fmt], { scroll: true }); },
    async ai(el) {
      const r = rowOf(el);
      if (r) { await openReport(r.formats.json, { scroll: true }); analyzeReport(); }
    },
  });
  bindActions($("#report-view-formats"), {
    fmt(el) { if (rep.view) openReport(rep.view.formats[el.dataset.fmt]); },
  });
  bindActions($("#report-view-actions"), {
    copy() { if (rep.view) copyText(viewText(rep.view), "已复制"); },
    download() {
      const v = rep.view;
      if (!v) return;
      const isJson = v.type === "file" && (v.kind === "json" || v.kind === "state");
      const name = v.type === "file" ? v.file : v.type === "analysis" ? `${baseOf(v.file)}_ai_analysis.md`
        : `${baseOf(v.file)}_diff.md`;
      downloadText(viewText(v), name, isJson ? "application/json" : "text/markdown;charset=utf-8");
    },
    raw(el) {
      rep.view.raw = !rep.view.raw;
      el.setAttribute("aria-pressed", String(rep.view.raw));
      el.textContent = rep.view.raw ? "渲染视图" : "查看原文";
      renderViewBody();
    },
    ai: analyzeReport,
  });
  // 站内锚点（目录 / 文内链接）只滚动查看器，不得触发单页路由
  $("#report-viewer").addEventListener("click", (e) => {
    const a = e.target.closest('a[href^="#"]');
    if (!a) return;
    e.preventDefault();
    const id = a.getAttribute("href").slice(1);
    const target = $("#report-view").querySelector(`[id="${CSS.escape(id)}"]`);
    if (target) target.scrollIntoView({ block: "start" });
  });
  on("scan_status", whenActive(["reports"], () => loadReports()));   // 新报告落盘后自动出现
}

export const PANELS = {
  reports: { title: "报告中心", group: "data", icon: "reports", wide: true, load: loadReports, bind: bindReports },
};
