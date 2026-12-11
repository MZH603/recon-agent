// Web 控制台图表单测（server/web_static/charts.js：坐标上限 / 分组柱状图 / 环形图）。
// 运行：node --test tests/web/*.test.mjs。
import test from "node:test";
import assert from "node:assert/strict";
import { axisTop, barChart, donutChart } from "../../server/web_static/charts.js";

const SERIES = [{ key: "a", label: "甲", color: "var(--s1)" }, { key: "b", label: "乙", color: "var(--s2)" }];
const count = (svg, tag) => (svg.match(new RegExp(`<${tag}[ />]`, "g")) || []).length;

test("axisTop：刻度上限取整数格，恒不小于数据最大值", () => {
  assert.equal(axisTop(0), 4);
  assert.equal(axisTop(1), 4);
  assert.equal(axisTop(7), 8);
  assert.equal(axisTop(13), 16);
  assert.equal(axisTop(42), 80);
  assert.equal(axisTop(101), 160);
  assert.equal(axisTop(999), 1000);
  assert.equal(axisTop(2500), 4000);
  for (const max of [5, 9, 23, 77, 314, 1234, 99999]) {
    assert.ok(axisTop(max) >= max, `${max} → ${axisTop(max)}`);
    assert.ok(Number.isInteger(axisTop(max) / 4), `${max} → ${axisTop(max)} 的刻度应为整数`);
  }
});

test("barChart：柱数 = 行 × 系列，零值不画柱，空输入返回空串", () => {
  const rows = [{ label: "t1", values: { a: 3, b: 0 } }, { label: "t2", values: { a: 10, b: 4 } }, { label: "t3", values: { a: 0, b: 7 } }];
  const svg = barChart({ rows, series: SERIES });
  assert.ok(svg.startsWith("<svg") && svg.endsWith("</svg>"));
  assert.equal(count(svg, "rect"), 4, "6 个值中有 2 个零");
  assert.equal(count(svg, "text"), 3 + 5, "3 个分组标签 + 5 个纵轴刻度");
  assert.equal(barChart({ rows: [], series: SERIES }), "");
  assert.equal(barChart({ rows, series: [] }), "");
});

test("barChart：最高柱顶到绘图区上沿，刻度上限来自数据最大值", () => {
  const rows = [{ label: "only", values: { a: 8, b: 2 } }];
  const svg = barChart({ rows, series: SERIES, width: 640, height: 240 });
  // innerH = 240 - 10 - 30 = 200；axisTop(8) = 8 → 最高柱高 200
  assert.ok(/height="200\.0"/.test(svg));
  assert.ok(svg.includes('>8</text>'), "纵轴顶部刻度为 8");
  assert.ok(svg.includes(">4</text>") && svg.includes(">0</text>"));
});

test("barChart：悬停提示与标签按纯文本转义（报告名来自目标站点）", () => {
  const rows = [{ label: "<img src=x onerror=1>", title: 'a"b<c>&d', values: { a: 1, b: 2 } }];
  const svg = barChart({ rows, series: SERIES });
  assert.ok(!svg.includes("<img") && !svg.includes("<c>"), "不得出现未转义的原样文本");
  assert.ok(svg.includes("&lt;img src=x …"), "超长标签截断并转义");
  assert.ok(svg.includes("a&quot;b&lt;c&gt;&amp;d"), "data-tip 与 title 中的引号、尖括号均转义");
  assert.ok(svg.includes("甲：1") && svg.includes("乙：2"));
});

test("donutChart：总数为 0 返回空串；各段弧长之和等于周长减去段间间隙", () => {
  assert.equal(donutChart([]), "");
  assert.equal(donutChart([{ label: "x", value: 0, color: "red" }]), "");

  const single = donutChart([{ label: "x", value: 5, color: "red" }], { size: 150, thickness: 18, center: "5" });
  const circumference = 2 * Math.PI * 66;
  const dash = (svg) => [...svg.matchAll(/stroke-dasharray="([\d.]+) ([\d.]+)"/g)].map((m) => [Number(m[1]), Number(m[2])]);
  assert.equal(dash(single).length, 1);
  assert.ok(Math.abs(dash(single)[0][0] - circumference) < 0.01, "单段铺满整圈，无间隙");
  assert.ok(single.includes('stroke-dashoffset="0.00"'));

  const halves = donutChart([{ label: "p", value: 3, color: "red" }, { label: "q", value: 1, color: "blue" }]);
  const segs = dash(halves);
  assert.ok(Math.abs(segs[0][0] - (0.75 * circumference - 3)) < 0.01, "3:1 的第一段占 3/4 圈并留出间隙");
  assert.ok(Math.abs(segs[1][0] - (0.25 * circumference - 3)) < 0.01);
  assert.ok(Math.abs(segs[1][0] + segs[1][1] - circumference) < 0.01, "每段 dasharray 之和恒为周长");
  assert.ok(halves.includes("rotate(-90 75 75)"), "从 12 点方向起画");
  assert.ok(single.includes(">5</text>"), "中心文本由调用方给出并原样显示");
});
