/* 纯 SVG 图表：分组柱状图 + 环形图。
   不依赖 DOM / 第三方库，输入输出都是普通数据与字符串（tests/web/charts.test.mjs 直接单测）。
   文本一律转义；颜色用 CSS 变量，随深 / 浅主题切换。 */
import { esc } from "./core.js";

/** 坐标轴上限：取 {1,2,2.5,4,5}×10^n 的 4 倍中第一个不小于 max 的值，且保证刻度（上限 / 4）为整数。 */
export function axisTop(max) {
  if (!(max > 4)) return 4;
  for (let exp = 0; exp <= 9; exp++) {
    for (const m of [1, 2, 2.5, 4, 5]) {
      const top = m * Math.pow(10, exp) * 4;
      if (top >= max) {
        if (Number.isInteger(top / 4)) return top;
        break;   // 同一数量级内更大的档位刻度必为整数，直接看下一档
      }
    }
  }
  return Math.ceil(max);
}

const formatTick = (n) => (n >= 1000 ? `${Number((n / 1000).toFixed(1))}k` : String(n));
const shortLabel = (s) => (s.length > 12 ? `${s.slice(0, 11)}…` : s);

/**
 * 分组柱状图。rows: [{ label, title, values }]；series: [{ key, label, color }]。
 * 每根柱带 data-tip（悬停提示用，内容由调用方按纯文本显示）。
 */
export function barChart({ rows, series, width = 640, height = 240 }) {
  if (!rows.length || !series.length) return "";
  const pad = { l: 38, r: 10, t: 10, b: 30 };
  const innerW = width - pad.l - pad.r;
  const innerH = height - pad.t - pad.b;
  const top = axisTop(Math.max(1, ...rows.map((r) => Math.max(...series.map((s) => Number(r.values[s.key]) || 0)))));
  const groupW = innerW / rows.length;
  const barW = Math.max(2, Math.min(22, (groupW * 0.72) / series.length - 2));
  const groupInner = barW * series.length + 2 * (series.length - 1);

  let out = `<svg viewBox="0 0 ${width} ${height}" role="img" aria-label="分组柱状图">`;
  for (let i = 0; i <= 4; i++) {
    const y = (pad.t + innerH - (innerH * i) / 4).toFixed(1);
    out += `<line class="grid-line" x1="${pad.l}" x2="${width - pad.r}" y1="${y}" y2="${y}"/>` +
      `<text class="tick" x="${pad.l - 6}" y="${Number(y) + 3}" text-anchor="end">${formatTick((top * i) / 4)}</text>`;
  }
  rows.forEach((row, gi) => {
    const gx = pad.l + groupW * gi + (groupW - groupInner) / 2;
    series.forEach((s, si) => {
      const value = Number(row.values[s.key]) || 0;
      const h = value > 0 ? Math.max(1.5, (innerH * value) / top) : 0;
      if (h <= 0) return;   // 零值不画柱，也不留悬停热区
      const x = (gx + si * (barW + 2)).toFixed(1);
      const y = (pad.t + innerH - h).toFixed(1);
      out += `<rect x="${x}" y="${y}" width="${barW.toFixed(1)}" height="${h.toFixed(1)}" style="fill:${s.color}"` +
        ` data-tip="${esc(`${row.title || row.label}\n${s.label}：${value}`)}"/>`;
    });
    const cx = (pad.l + groupW * gi + groupW / 2).toFixed(1);
    const name = row.title || row.label;
    out += `<text class="tick" x="${cx}" y="${height - 9}" text-anchor="middle"><title>${esc(name)}</title>${esc(shortLabel(String(row.label)))}</text>`;
  });
  return `${out}</svg>`;
}

/** 环形图。parts: [{ label, value, color }]；总数为 0 返回空串。中心显示 center / sub 文本。 */
export function donutChart(parts, { size = 150, thickness = 18, center = "", sub = "" } = {}) {
  const total = parts.reduce((sum, p) => sum + (Number(p.value) || 0), 0);
  if (!total) return "";
  const r = (size - thickness) / 2;
  const circumference = 2 * Math.PI * r;
  let offset = 0;
  let out = `<svg viewBox="0 0 ${size} ${size}" width="${size}" height="${size}" role="img" aria-label="环形图">`;
  for (const p of parts) {
    const len = (circumference * (Number(p.value) || 0)) / total;
    const gap = parts.length > 1 ? Math.min(3, len / 2) : 0;
    const rest = Math.max(0, circumference - len + gap);   // 单段铺满时避免 -0.00
    out += `<circle cx="${size / 2}" cy="${size / 2}" r="${r}" fill="none" stroke-width="${thickness}"` +
      ` stroke-dasharray="${(len - gap).toFixed(2)} ${rest.toFixed(2)}" stroke-dashoffset="${(-offset).toFixed(2)}"` +
      ` style="stroke:${p.color}" transform="rotate(-90 ${size / 2} ${size / 2})"/>`;
    offset += len;
  }
  out += `<text class="donut-num" x="${size / 2}" y="${size / 2 + (sub ? -3 : 6)}" text-anchor="middle">${esc(center)}</text>`;
  if (sub) out += `<text class="tick" x="${size / 2}" y="${size / 2 + 14}" text-anchor="middle">${esc(sub)}</text>`;
  return `${out}</svg>`;
}
