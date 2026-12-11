"""自定义编排扫描引擎（v1.2 Web 控制台「编排扫描」面板后端）。

对标 ARTEX/Goby 类平台的任务编排：操作者勾选工具 → 按 min_level 分组升序执行 →
L2/L3 组前走三级门控（提示经 GateRelay 到浏览器逐字确认，失败跳组记录）→
组内 gather + 信号量（并发安全由 tools/registry 的主机闸门/全局 inflight 兜底，
与多 agent 编排共享同一安全底座）→ 结果合并 ReportBuilder → 标准报告落盘。

HARD：全部调用走 ToolRegistry.execute 完整守卫链；每工具的参数由 ORCHESTRATION_
RECIPES 白名单构造（不接受任意参数）；上限与 full_scan stage 语义一致
（banner ≤5 台 / trace ≤8 台 / 深度链 ≤5 台）。
"""
from __future__ import annotations

import asyncio
import time
from typing import Any, Callable

from core.multiagent.constants import MAIN_PORTS, SUB_PATHS
from gate.scan_gate import ScanGate
from model.base import NormalizedToolCall
from observability.metrics import TaskMetrics
from output.report_builder import ReportBuilder
from utils.config import Settings
from utils.logger import info, ok, section, warn

# 上下文键：target / alive / subdomains / port_map / cards / ips / origin_ips / notes
Recipe = Callable[[dict], list[dict]]


def _target(ctx: dict) -> str:
    return ctx["target"]


def _ipv4_hosts(ctx: dict) -> list[str]:
    return [h for h in dict.fromkeys([ctx["target"], *ctx.get("alive", [])])
            if ":" not in h][:50]


def _open_port_hosts(ctx: dict, cap: int) -> list[str]:
    port_map = ctx.get("port_map") or {}
    return [h for h, ports in port_map.items() if ports][:cap]


def _banner_ports(ctx: dict, host: str) -> list[int]:
    whitelist = (21, 22, 25, 110, 143, 443, 445, 3306, 3389, 5432, 5900, 6379, 8080, 9200)
    ports = [p for p in (ctx.get("port_map") or {}).get(host, []) if p in whitelist]
    return [int(p) for p in ports][:20]


def _high_value_hosts(ctx: dict, cap: int = 5) -> list[str]:
    from core.multiagent.units import env_first_sort, high_value_hosts

    hosts = high_value_hosts(ctx.get("cards", []), ctx.get("port_map") or {})
    return env_first_sort(hosts)[:cap]


def _host_calls(tool: str, ctx: dict, hosts: list[str],
                extra: dict | None = None) -> list[dict]:
    return [{"tool": tool, "arguments": {"target": h, **(extra or {})}}
            for h in hosts]


def _reverse_dns_ips(ctx: dict) -> list[str]:
    ips = [ip for ip in (ctx.get("ips") or []) if ip]
    ips += ctx.get("origin_ips", [])
    return list(dict.fromkeys(ips))


ORCHESTRATION_RECIPES: dict[str, Recipe] = {
    # ---- L1 被动段 / 基础侦察 ----
    "subdomain_enum": lambda ctx: [{"tool": "subdomain_enum", "arguments": {
        "target": _target(ctx), "recursive": True, "brute": True, "max_hosts": 100}}],
    "wayback_urls": lambda ctx: [{"tool": "wayback_urls", "arguments": {"target": _target(ctx)}}],
    "takeover_check": lambda ctx: [{"tool": "takeover_check", "arguments": {"target": _target(ctx)}}],
    "fingerprint": lambda ctx: [{"tool": "fingerprint", "arguments": {"target": _target(ctx)}}],
    "datasource_query": lambda ctx: [{"tool": "datasource_query", "arguments": {"target": _target(ctx)}}],
    "nmap_scan": lambda ctx: [{"tool": "nmap_scan", "arguments": {
        "target": _target(ctx), "ports": MAIN_PORTS}}],
    # ---- L2 深度探测 ----
    "deep_fingerprint": lambda ctx: _host_calls(
        "deep_fingerprint", ctx, _ipv4_hosts(ctx)[:12],
        {"include_baseline": True}),
    "dir_enum": lambda ctx: _host_calls(
        "dir_enum", ctx, (_high_value_hosts(ctx, 10) or [_target(ctx)]),
        {"paths": SUB_PATHS, "max_paths": len(SUB_PATHS)}),
    # ---- L3 自适应低扰动 ----
    "dns_enum": lambda ctx: [{"tool": "dns_enum", "arguments": {
        "target": _target(ctx), "try_axfr": True, "permute": True}}],
    "alive_os_probe": lambda ctx: [{"tool": "alive_os_probe", "arguments": {
        "target": _target(ctx), "hosts": _ipv4_hosts(ctx)}}],
    "service_banner": lambda ctx: [
        {"tool": "service_banner", "arguments": {"target": h, "ports": _banner_ports(ctx, h)}}
        for h in _open_port_hosts(ctx, 5) if _banner_ports(ctx, h)],
    "vhost_scan": lambda ctx: [{"tool": "vhost_scan", "arguments": {
        "target": _target(ctx), "candidates": sorted(ctx.get("subdomains", []))[:20]}}],
    "origin_hunt": lambda ctx: [{"tool": "origin_hunt", "arguments": {"target": _target(ctx)}}],
    "reverse_dns": lambda ctx: (
        [{"tool": "reverse_dns", "arguments": {"target": _target(ctx), "ips": ips}}]
        if (ips := _reverse_dns_ips(ctx)) else []),
    "cloud_enum": lambda ctx: [{"tool": "cloud_enum", "arguments": {
        "target": _target(ctx), "subdomains": sorted(ctx.get("subdomains", []))[:20]}}],
    "topology_trace": lambda ctx: _host_calls("topology_trace", ctx,
                                              _open_port_hosts(ctx, 8)),
    "dir_enum_deep": lambda ctx: _host_calls("dir_enum_deep", ctx,
                                             _high_value_hosts(ctx), {"max_paths": 120}),
    "api_doc_probe": lambda ctx: _host_calls("api_doc_probe", ctx, _high_value_hosts(ctx)),
    "param_mining": lambda ctx: _host_calls("param_mining", ctx, _high_value_hosts(ctx)),
    "surface_check": lambda ctx: _host_calls("surface_check", ctx, _high_value_hosts(ctx)),
}

ORCHESTRATION_PRESETS: dict[str, list[str]] = {
    "asset_recon": ["subdomain_enum", "wayback_urls", "takeover_check",
                    "datasource_query", "nmap_scan", "fingerprint"],
    "deep_probe": ["deep_fingerprint", "dir_enum"],
    "l3_passive_active": ["dns_enum", "alive_os_probe", "service_banner", "vhost_scan",
                          "origin_hunt", "reverse_dns", "cloud_enum"],
}

# 预设模板中文名（随 /api/tools 下发给编排面板）
ORCHESTRATION_PRESET_LABELS: dict[str, str] = {
    "asset_recon": "资产测绘",
    "deep_probe": "深度探测",
    "l3_passive_active": "低扰动主动",
}

# 结果合并时按 data 形态分流（与 full_scan/coordinator 同口径）


class _CountingRegistry:
    """调用计数包装（口径与 full_scan 一致：成功/失败全计）。"""

    def __init__(self, inner):
        self._inner = inner
        self.calls = 0
        self.successes = 0

    async def execute(self, call):
        self.calls += 1
        result = await self._inner.execute(call)
        if result.success:
            self.successes += 1
        return result

    def __getattr__(self, name):
        return getattr(self._inner, name)


def merge_result(builder: ReportBuilder, name: str, host: str, result) -> None:
    """按 data 形态合并到 builder（口径对齐 full_scan 各阶段）。"""
    data = result.data or {}
    if not result.success:
        builder.add_note(f"编排 {name} {host} 失败: {str(result.error)[:160]}")
        return
    if name == "nmap_scan" and "open_ports" in data:
        builder.add_port_scan(host, result)
    elif name == "subdomain_enum" and "subdomains" in data:
        builder.add_subdomains(data.get("subdomains", []),
                               [a.get("host") for a in data.get("alive", [])])
    elif "tech" in data and data.get("host"):
        builder.add_tech_card(data)
    elif "found" in data:
        builder.add_dir_enum(host, result)
    else:
        builder.data.l3_results.append(
            {"tool": name, "host": host or str(data.get("target", "")), "data": data})
    if data.get("notes"):
        for note in data["notes"][:5]:
            builder.add_note(f"编排 {name}: {str(note)[:140]}")


def update_ctx(ctx: dict, name: str, host: str, result) -> None:
    """结果→上下文累积（后续工具的 recipe 依赖）。"""
    data = result.data or {}
    if name == "subdomain_enum":
        ctx["subdomains"] = list(data.get("subdomains", []))
        ctx["alive"] = [a.get("host") for a in data.get("alive", []) if a.get("host")]
    elif name == "nmap_scan":
        ports = data.get("open_ports", [])
        if ports:
            ctx.setdefault("port_map", {})[host] = ports
    elif name in ("fingerprint", "deep_fingerprint") and data.get("host"):
        ctx.setdefault("cards", []).append(data)
    elif name == "alive_os_probe":
        guesses = data.get("os_guesses") or {}
        if guesses:
            ctx["alive"] = list(dict.fromkeys(
                [*ctx.get("alive", []), *guesses.keys()]))
    elif name == "origin_hunt":
        ctx["origin_ips"] = list(dict.fromkeys(
            [*(data.get("current_ips") or []),
             *(data.get("candidate_origins_record_only") or [])]))
    elif "dns" in data and name in ("dns_query", "dns_enum"):
        pass


async def _unlock_level(gate: ScanGate, level: int, plan: str) -> tuple[bool, str]:
    """三级门控解锁（提示经 gate._ask → GateRelay → 浏览器逐字确认）。"""
    request = gate.request_level_2_step if level == 2 else gate.request_level_3_step
    for step in (1, 2, 3):
        granted, text = await request(step, plan=plan)
        if not granted:
            return False, f"第 {step}/3 步未通过（{text!r}）"
    return True, ""


async def run_custom_orchestration(
    *, target: str, tools: list[str], gate: ScanGate, registry,
    builder: ReportBuilder, settings: Settings, pool: int = 2,
    broadcast=None,
) -> tuple[int, dict]:
    """执行一次自定义编排扫描；返回 (exit_code, summary)。

    gate 由调用方按所选工具的最高级别构建（make_cascade_gate + prompt_fn）；
    未解锁级别的组在执行前逐组走三级门控，拒绝则跳过该组并记录。
    """
    section(f"Stage 编排 · 自定义工具编排（{len(tools)} 项｜agent 池 ×{pool}）")
    counting = _CountingRegistry(registry)
    ctx: dict[str, Any] = {"target": target}
    builder.data.target = target
    builder.data.port_scan_scope = f"MAIN_PORTS {len(MAIN_PORTS.split(','))} 端口（编排模式）"
    sem = asyncio.Semaphore(max(1, min(pool, settings.AGENT_POOL_HARD)))
    done: dict[str, dict] = {}
    skipped: list[str] = []
    seq = {"n": 0}

    registry.select_tools([t for t in tools])  # 延迟披露工具（api_recon 等）按需披露
    inventory = {t.name: t for t in
                 (registry.get(name) for name in tools) if t is not None}
    unknown = [name for name in tools if name not in inventory]
    if unknown:
        warn(f"编排跳过未注册工具: {', '.join(unknown)}")

    groups: dict[int, list[str]] = {}
    for name in tools:
        tool = inventory.get(name)
        if tool is None:
            continue
        groups.setdefault(tool.min_level, []).append(name)

    started = time.monotonic()
    for level in sorted(groups):
        names = groups[level]
        if gate.current_level() < level:
            plan = (f"编排扫描 {target}：执行 {', '.join(names)}"
                    f"（L{level} 工具组）")
            ok_unlock, reason = await _unlock_level(gate, level, plan)
            if not ok_unlock:
                warn(f"编排 L{level} 组解锁未通过（{reason}）→ 跳过: {', '.join(names)}")
                skipped.extend(names)
                continue
            ok(f"编排 L{level} 组已解锁（签名校验: {gate.verify_signature()}）")
        for name in names:
            recipe = ORCHESTRATION_RECIPES.get(name)
            tool = inventory[name]
            if recipe is None:
                warn(f"编排跳过（无参数配方）: {name}")
                skipped.append(name)
                continue
            calls = recipe(ctx)
            if not calls:
                info(f"[编排] {name} 无可执行目标（上下文未产生输入）→ 跳过")
                skipped.append(name)
                continue
            ok(f"[编排] L{level} {name}：{len(calls)} 次调用")

            async def _run_call(call: dict) -> None:
                async with sem:
                    seq["n"] += 1
                    host = str(call["arguments"].get("target", target))
                    result = await counting.execute(NormalizedToolCall(
                        id=f"orch-{seq['n']}-{call['tool']}",
                        name=call["tool"], arguments=call["arguments"]))
                    merge_result(builder, call["tool"], host, result)
                    update_ctx(ctx, call["tool"], host, result)
                    done[call["tool"]] = {"calls": done.get(call["tool"], {}).get("calls", 0) + 1,
                                          "ok": result.success}

            await asyncio.gather(*(_run_call(c) for c in calls))

    builder.data.scan_level = gate.current_level()
    builder.data.strategy_note = (f"自定义编排扫描（{len(tools)} 项工具｜L{gate.current_level()}"
                                  f"｜{time.monotonic() - started:.0f}s）")
    metrics = TaskMetrics()
    metrics.tool_calls = counting.calls
    metrics.tool_success = counting.successes
    metrics.scan_level_reached = gate.current_level()
    if skipped:
        builder.add_note("编排跳过项: " + ", ".join(sorted(set(skipped))))
    paths = builder.save(metrics)
    summary = {
        "target": target, "tools_requested": list(tools),
        "executed": done, "skipped": sorted(set(skipped)),
        "calls": counting.calls, "successes": counting.successes,
        "level_reached": gate.current_level(),
        "report": paths["markdown"].name,
    }
    ok(f"编排完成：{counting.successes}/{counting.calls} 成功 · 级别 L{gate.current_level()} "
       f"· 报告 {paths['markdown'].name}")
    return 0, summary
