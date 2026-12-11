/* recon-agent Web 控制台 — 主题预应用。
   必须在首帧渲染之前、依据已存偏好与系统偏好设置 <html data-theme>，避免深 / 浅主题闪变；
   因此是同步加载的经典脚本（模块脚本的执行时机太晚）。与 app.js 的 resolveTheme() 保持一致。 */
(function () {
  var mode = "auto";
  try {
    mode = JSON.parse(localStorage.getItem("recon_theme") || '"auto"') || "auto";
  } catch (err) { /* 存储被禁用或值损坏：跟随系统 */ }
  var systemLight = false;
  try { systemLight = window.matchMedia("(prefers-color-scheme: light)").matches; } catch (err) { /* 旧浏览器 */ }
  document.documentElement.dataset.theme = (mode === "light" || (mode !== "dark" && systemLight)) ? "light" : "dark";
})();
