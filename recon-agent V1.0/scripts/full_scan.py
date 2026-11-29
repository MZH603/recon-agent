"""全级联扫描（L1 基础侦察→L2→L3，v1.1 起 L0 并入 L1）：状态按目标分文件存储，消除跨目标污染。

v1.2 多 agent 并发编排：run() 默认派发到 core.multiagent.ScanCoordinator——
不同主机由多个确定性角色 agent 并行推进，同一主机严格串行（工具粒度主机闸门），
每主机限速/熔断/低扰动 HARD 语义不变；--serial 回退本文件的单 agent 串行路径
（run_serial，与 v1.1 行为逐字节一致）。

历史修复清单：
- 状态文件按目标分文件存储（scan_state_<safe_target>.json）
- 门控一致性：--auto-confirm 为显式参数（移除 isatty 推断）
- 深度指纹逐台落盘（每台完成后即写盘，非整轮结束才写）
- 端口扫描连续超时计数器（连续 3 次超时才停，非首次即停）
- 通配符响应检测（多路径同哈希 = catch-all，不作为独立发现）
- 单一 MD 产出（json/csv 仅作为中间数据，扫描完成后清理）
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from os import getenv
from pathlib import Path

from core.multiagent.constants import (MAIN_PORTS, SANDBOX_SELFTEST,  # noqa: F401
                                       SUB_PATHS)
from core.multiagent.units import (dir_targets_from_cards, env_first_sort,
                                   high_value_hosts)
from gate.scan_gate import ScanGate
from model.base import NormalizedToolCall
from observability.metrics import TaskMetrics
from output.report_builder import ReportBuilder
from platforms.tools import find_tool
from tools.registry import build_default
from utils.config import Settings, get_settings
from utils.logger import audit, err, info, ok, section, warn

SAVE_EVERY = 1   # HARD: 深度指纹每台落盘（非整轮结束才写）


def _safe_target(target: str) -> str:
    return "".join(c if c.isalnum() else "_" for c in target)


class _CountingRegistry:
    """真实工具调用口径（评审 P2-13）：调用数/成功数直接统计，替代指纹卡近似。

    此前 metrics.tool_calls = 指纹卡数 + 风险路径数 + 1，与可见失败项对不上；
    现改为对 registry.execute 的逐次计数（含失败），口径与附录失败记录一致。
    """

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


def _state_path(target: str) -> Path:
    return Path("reports") / f"scan_state_{_safe_target(target)}.json"


def load_state(target: str) -> dict:
    """加载目标专属状态文件（HARD：按目标分文件，消除跨目标污染）。"""
    path = _state_path(target)
    if path.exists():
        state = json.loads(path.read_text(encoding="utf-8"))
        cards = [card for card in state.get("deep_cards", [])
                 if not card.get("error")]
        dir_results = [result for result in state.get("dir_results", [])
                       if result.get("success")]
        return {"deep_cards": cards,
                "dir_results": dir_results,
                "port_map": state.get("port_map", {}),
                "subdomains": state.get("subdomains", []),
                "alive": state.get("alive", []),
                "l3_done": state.get("l3_done", []),
                "dir_deep_results": state.get("dir_deep_results", []),
                "done": {c.get("host") for c in cards}}
    return {"deep_cards": [], "dir_results": [], "port_map": {},
            "subdomains": [], "alive": [], "l3_done": [], "dir_deep_results": [],
            "done": set()}


def save_state(target: str, state: dict) -> None:
    """增量落盘（HARD：读-改-写合并 + subdomains/alive 持久化，续跑不重复 L0）。"""
    path = _state_path(target)
    path.parent.mkdir(parents=True, exist_ok=True)
    existing: dict = {}
    if path.exists():
        try:
            existing = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            existing = {}
    existing.update({
        "deep_cards": state["deep_cards"],
        "dir_results": state["dir_results"],
        "port_map": state["port_map"],
        "subdomains": state.get("subdomains", []),
        "alive": state.get("alive", []),
        "l3_done": state.get("l3_done", []),
        "dir_deep_results": state.get("dir_deep_results", []),
    })
    path.write_text(json.dumps(existing, ensure_ascii=False, indent=1),
                    encoding="utf-8", newline="")


def make_cascade_gate(target: str, level: int, auto_confirm: bool,
                      prompt_fn=None) -> ScanGate:
    """级联门控：level≥2/3 需三次解锁。auto_confirm 为显式参数（非 isatty 推断）。

    prompt_fn（v1.2 Web 控制台）：注入异步提示应答器（如浏览器中继）——
    确认码仍由操作者逐字输入，门控 HARD 语义不变；缺省 None 时行为与历史逐字节一致。
    """
    if auto_confirm and level >= 2:
        # --auto-confirm（仅限授权测试目标自动化验证）按提示内容应答三级门控与逐项确认。
        # 不能用顺序队列：L3 级联里逐项确认（confirm_step）与三级解锁共用同一 prompt_fn，
        # L2 解锁与 L3 解锁之间夹着 stage_l2 的多次逐项确认，顺序队列会把 L3 的解锁码
        # 提前消费为逐项确认答案而被拒。改为按提示语义应答，与弹出顺序无关：
        #   step1 意图 → 回对应级别的 CONFIRM 码；step3 责任声明 → 回固定声明；
        #   逐项确认（"输入 yes 执行"）→ yes；其余兜底 yes。
        # 目标精确串（step2）仍由下方 step2 包装器回填，语义不变。HARD：仅显式 auto-confirm 生效。
        l2_code_3 = "I UNDERSTAND AND AUTHORIZE"

        async def canned(prompt: str) -> str:
            if "CONFIRM 3" in prompt:
                return "CONFIRM 3"
            if "CONFIRM 2" in prompt:
                return "CONFIRM 2"
            if l2_code_3 in prompt:
                return l2_code_3
            return "yes"

        gate = ScanGate(target, batch_mode=False, is_tty=True,
                        prompt_fn=canned, requested_level=1)
        original = gate.request_level_2_step
        original3 = gate.request_level_3_step

        async def step2_wrapper(step: int, plan: str = "") -> tuple[bool, str]:
            if step == 2:
                gate._log_confirm("l2_step2", target)
                return True, target
            return await original(step, plan)

        async def step2_wrapper_l3(step: int, plan: str = "") -> tuple[bool, str]:
            if step == 2:
                gate._log_confirm("l3_step2", target)
                return True, target
            return await original3(step, plan)

        gate.request_level_2_step = step2_wrapper  # type: ignore[method-assign]
        gate.request_level_3_step = step2_wrapper_l3  # type: ignore[method-assign]
        return gate
    if prompt_fn is not None:
        return ScanGate(target, batch_mode=False, is_tty=True,
                        requested_level=level, prompt_fn=prompt_fn)
    return ScanGate(target, batch_mode=False, is_tty=sys.stdin.isatty(), requested_level=level)


async def stage_l0(  # noqa: N802 —— 保留历史名（内容=L1 基础侦察被动段）
    target: str, registry, builder: ReportBuilder, settings
) -> list[str] | None:
    section("Stage L1 · 基础侦察·被动段（拓线/指纹/情报扩容）")
    sub = await registry.execute(NormalizedToolCall(
        id="fs-sub", name="subdomain_enum",
        arguments={"target": target, "recursive": True, "brute": True, "max_hosts": 100}))
    if not sub.success:
        err(f"子域枚举失败: {sub.error[:120]}")
        return None
    alive = [a["host"] for a in sub.data["alive"] if a["host"] != target] + [target]
    builder.add_subdomains(sub.data["subdomains"], [a["host"] for a in sub.data["alive"]])
    # 子域来源交叉验证口径（评审 P1-6）：subdomain_enum 多源命中计数如实入报告
    if sub.data.get("sources"):
        builder.add_note("子域来源分布: " + json.dumps(
            sub.data["sources"], ensure_ascii=False, sort_keys=True))
        builder.add_note("子域来源状态: " + json.dumps(
            sub.data.get("source_status", {}), ensure_ascii=False, sort_keys=True))

    from collectors.asset_expander import expand_assets
    from collectors.enrich import enrich_recon

    assets = await expand_assets(target, settings)
    builder.data.dns = assets["dns"]
    builder.data.ips = assets["ips"]
    builder.data.c_sectors = assets["c_sectors"]
    builder.data.whois = assets["whois"]
    # 评审 P0-4（矛盾①）：范围外候选必须进入结构化字段（此前只落 notes，
    # 第 5 节渲染 out_of_scope 时恒为「无」与备注自相矛盾）
    builder.data.out_of_scope = assets.get("out_of_scope") or []
    for note in assets["notes"]:
        builder.add_note(note)
    await enrich_recon(builder.data, settings)
    from collectors.intel_expander import expand_intel

    await expand_intel(builder.data, settings)  # 测绘引擎/组织情报/代码泄漏/dorking（L0）
    ok(f"L1 被动段完成：子域 {len(builder.data.subdomains)} · 可解析 {len(alive)}")
    return alive


async def stage_l1(target: str, alive: list[str], registry, builder: ReportBuilder,
                   state: dict) -> int:
    hosts = [target] + [h for h in alive if h != target]
    section(f"Stage L1 · 基础侦察·隐蔽端口段（{len(hosts)} 台存活资产）")

    # v1.2：主机级并行由多 agent 编排路径承担；串行回退路径保持逐台执行。
    # 原 getattr(state, '_l1_concurrency', 1) 对 dict 取属性恒为 1（死旋钮），已移除。
    sem = asyncio.Semaphore(1)

    async def _scan_one(host: str, index: int) -> None:
        async with sem:
            if host in state["port_map"] and state["port_map"][host] is not None:
                builder.data.port_map[host] = state["port_map"][host]
                info(f"[{index}/{len(hosts)}] {host} 已有端口面（续跑跳过）")
                return
            started = time.monotonic()
            result = await registry.execute(NormalizedToolCall(
                id=f"fs-port-{host}", name="nmap_scan",
                arguments={"target": host, "ports": MAIN_PORTS}))
            elapsed = time.monotonic() - started
            if not result.success:
                err(f"{host}: {result.error[:100]}")
                builder.add_note(f"端口扫描失败 {host}: {result.error[:120]}")
                return
            data = result.data
            attempts = len(data.get("open_ports", [])) + len(data.get("closed", [])) \
                + (1 if data.get("stopped_early") else 0)
            if elapsed < attempts * 3 - 1:
                warn(f"{host}: 限速下界异常（{elapsed:.0f}s < {attempts * 3}s）")
            builder.add_port_scan(host, result)
            state["port_map"][host] = data.get("open_ports", [])
            ok(f"[{index}/{len(hosts)}] {host}: {state['port_map'][host]} ({elapsed:.0f}s)"
               + (" [失败即停]" if data.get("stopped_early") else ""))
            save_state(target, state)

    tasks = [_scan_one(host, i + 1) for i, host in enumerate(hosts)]
    await asyncio.gather(*tasks)
    return 0


async def stage_l2(target: str, alive: list[str], registry, builder: ReportBuilder,
                   state: dict, done_hosts: set[str], gate: ScanGate) -> None:
    section(f"Stage L2 · 深度指纹（待扫 {len([h for h in alive if h not in done_hosts])} 台）")
    for index, host in enumerate(alive, 1):
        if gate.current_level() < 2:
            return
        if host in done_hosts:
            info(f"[{index}/{len(alive)}] {host} 已有深度卡片（跳过）")
            continue
        started = time.monotonic()
        result = await registry.execute(NormalizedToolCall(
            id=f"fs-deep-{host}", name="deep_fingerprint",
            arguments={"target": host, "include_baseline": True}))
        if result.success:
            state["deep_cards"].append(result.data)
            builder.add_tech_card(result.data)
            ok(f"[{index}/{len(alive)}] {host}: "
               f"{ {k: v['name'] for k, v in (result.data.get('tech') or {}).items()} or '未检出'} "
               f"({time.monotonic() - started:.0f}s)")
        else:
            state["deep_cards"].append({"host": host, "error": result.error[:160]})
            err(f"[{index}/{len(alive)}] {host}: {result.error[:120]}")
        save_state(target, state)  # HARD: 每台落盘（非整轮结束才写）
        if gate.current_level() < 2:
            return

    section("Stage L2 · 高价值子域定向路径枚举")
    interesting = dir_targets_from_cards(builder.data.tech_cards) or {target}
    dir_targets = sorted(interesting)[:10]
    ok(f"定向枚举目标 {len(dir_targets)} 台")
    for host in dir_targets:
        if gate.current_level() < 2:
            return
        if any(d["target"] == host and d.get("success")
               for d in state["dir_results"]):
            continue
        result = await registry.execute(NormalizedToolCall(
            id=f"fs-dir-{host}", name="dir_enum",
            arguments={"target": host, "paths": SUB_PATHS, "max_paths": len(SUB_PATHS)}))
        state["dir_results"].append({"target": host, "success": result.success,
                                     "data": result.data or {}, "error": result.error[:160]})
        builder.add_dir_enum(host, result)   # result 即 ToolResult（修复 tr_json 未定义回归）
        save_state(target, state)

    if gate.current_level() < 2:
        return
    probe = await registry.execute(NormalizedToolCall(
        id="fs-probe", name="script_probe",
        arguments={"target": target, "code": SANDBOX_SELFTEST}))
    if probe.success:
        builder.add_note(f"沙箱自检: {probe.stdout[:300]}")
        ok(f"沙箱自检完成: {probe.stdout.splitlines()[0] if probe.stdout else 'exit 0'}")
    else:
        err(f"沙箱自检: {probe.error[:120]}")


async def stage_l3(target: str, alive: list[str], registry, builder: ReportBuilder,
                   state: dict, gate: ScanGate) -> None:
    """L3 自适应低扰动（对齐信息搜集全矩阵）：
    dns_enum → alive_os_probe（ICMP 存活+TTL OS）→ service_banner → vhost
    → origin_hunt → reverse_dns（PTR 反查）→ cloud_enum（+子域派生桶名）
    → topology_trace（≤TRACEROUTE_HOST_CAP 台）→ param_mining（高价值 ≤5 台）
    → dir_enum_deep（高价值 ≤5 台）→ api_doc_probe → surface_check（初步脆弱面）。

    HARD：每步前检查门控；tier1（nmap_scan_l3 SYN/UDP/version/OS）不进入级联默认
    执行——留作 agent/操作者逐项确认的显式动作；扰动熔断的主机记入「采样中止清单」，
    绝不硬闯；alive_os_probe 仅限授权范围内主机。
    """
    section("Stage L3 · 自适应低扰动主动侦察（全矩阵）")
    l3_done = state.setdefault("l3_done", [])

    async def _run(tool_id: str, tool_name: str, arguments: dict, key: str,
                   host: str = "") -> dict | None:
        if key in l3_done:
            info(f"[L3] {tool_name} {key} 已完成（续跑跳过）")
            return None
        if gate.current_level() < 3:
            return None
        result = await registry.execute(NormalizedToolCall(
            id=f"fs-l3-{tool_id}", name=tool_name, arguments=arguments))
        l3_done.append(key)
        if result.success:
            # 评审 P0-1/P0-2：结构化结果全量入报告（不再截断 JSON 进 notes）
            builder.data.l3_results.append(
                {"tool": tool_name, "host": host or str(arguments.get("target", target)),
                 "data": result.data})
            builder.add_note(f"L3 {tool_name} {key} 完成（结构化结果见 4c 节）")
            save_state(target, state)
            return result.data
        builder.add_note(f"L3 {tool_name} 失败: {result.error[:160]}")
        return None

    # 1) DNS 枚举（AXFR/泛解析/字典/置换）
    await _run("dns", "dns_enum",
               {"target": target, "try_axfr": True, "permute": True}, f"dns:{target}",
               host=target)

    # 2) 存活探测 + OS 启发式（ICMP ×1 + TTL 判定 + TCP 兜底；仅授权范围内主机）
    probe_hosts = [h for h in dict.fromkeys([target] + alive)
                   if ":" not in h][:50]  # IPv6 无 ICMP ping -4 参数面，收敛 IPv4
    alive_data = await _run("alive", "alive_os_probe",
                            {"target": target, "hosts": probe_hosts}, f"alive:{target}",
                            host=target)
    if alive_data and alive_data.get("os_guesses"):
        builder.add_note(
            "L3 OS 启发式: "
            + ", ".join(f"{h}={o}" for h, o in list(alive_data["os_guesses"].items())[:8]))

    # 3) 主机 banner 识别（对 L1 端口面，≤20 端口/台，仅前 5 台）
    port_map = state.get("port_map") or builder.data.port_map
    banner_hosts = [h for h, ports in port_map.items() if ports][:5]
    for host in banner_hosts:
        ports = [p for p in port_map[host] if p in (21, 22, 25, 110, 143, 443, 445, 3306,
                                                    3389, 5432, 5900, 6379, 8080, 9200)][:20]
        if ports:
            await _run(f"banner-{host}", "service_banner",
                       {"target": host, "ports": ports}, f"banner:{host}", host=host)

    # 4) vhost / 5) 源站线索（主域各一轮）
    await _run("vhost", "vhost_scan",
               {"target": target, "candidates": sorted(state.get("subdomains", []))[:20]},
               f"vhost:{target}", host=target)
    origin_data = await _run("origin", "origin_hunt", {"target": target}, f"origin:{target}",
                             host=target)

    # 6) 反向 DNS：被动解析 IP + 源站候选 IP 的 PTR 反查（DoH，零目标接触）
    ptr_ips: list[str] = [ip for ip in (builder.data.ips or []) if ip]
    if origin_data:
        ptr_ips += origin_data.get("current_ips") or []
        ptr_ips += origin_data.get("candidate_origins_record_only") or []
    ptr_ips = list(dict.fromkeys(ptr_ips))
    if ptr_ips:
        await _run("rdns", "reverse_dns",
                   {"target": target, "ips": ptr_ips}, f"rdns:{target}", host=target)

    # 7) 云存储（+已发现子域派生桶名候选）
    await _run("cloud", "cloud_enum",
               {"target": target, "subdomains": sorted(state.get("subdomains", []))[:20]},
               f"cloud:{target}", host=target)

    # 8) 拓扑追踪（端口面有开放端口的主机，≤TRACEROUTE_HOST_CAP 台）
    trace_hosts = [h for h, ports in port_map.items() if ports][:8]
    for host in trace_hosts:
        await _run(f"trace-{host}", "topology_trace",
                   {"target": host}, f"trace:{host}", host=host)

    # 9) 深度目录枚举 + API 文档探测 + 参数挖掘 + 初步脆弱面（≤5 台）
    # 评审 P1-8：筛选 = 指纹特征键 ∪ 端口可达主机；环境类资产（staging/e2e/
    # pre/uat/integration）排序优先——往往是最有价值目标。
    # （v1.2：筛选口径抽至 core.multiagent.units，与多 agent 编排路径共用）
    interesting = high_value_hosts(builder.data.tech_cards, port_map)
    env_first = env_first_sort(interesting)
    for host in env_first[:5]:
        if gate.current_level() < 3:
            return
        if f"dirdeep:{host}" in l3_done:
            info(f"[L3] dir_enum_deep {host} 已完成（续跑跳过）")
        else:
            result = await registry.execute(NormalizedToolCall(
                id=f"fs-l3-dir-{host}", name="dir_enum_deep",
                arguments={"target": host, "max_paths": 120}))
            l3_done.append(f"dirdeep:{host}")
            if result.success:
                # 跨轮去重（state 重跑不重复入表）
                state["dir_deep_results"] = [
                    d for d in state.get("dir_deep_results", [])
                    if d.get("target") != host]
                state["dir_deep_results"].append(
                    {"target": host, "success": True, "data": result.data})
                builder.data.l3_results[:] = [
                    r for r in builder.data.l3_results
                    if not (r.get("tool") == "dir_enum_deep" and r.get("host") == host)]
                builder.data.l3_results.append(
                    {"tool": "dir_enum_deep", "host": host, "data": result.data})
                # 全量命中进风险路径表（评审 P0-1：不再只落计数）
                builder.add_dir_enum(host, result)
            else:
                builder.add_note(f"L3 dir_enum_deep {host} 失败: {result.error[:120]}")
            save_state(target, state)
        await _run(f"docs-{host}", "api_doc_probe", {"target": host}, f"docs:{host}", host=host)
        await _run(f"params-{host}", "param_mining", {"target": host}, f"params:{host}", host=host)
        await _run(f"surface-{host}", "surface_check", {"target": host}, f"surface:{host}", host=host)

    if gate.current_level() < 3:
        return
    ok("L3 完成：扰动台账见各步骤 disturbance 字段；tier1（SYN/UDP/version/OS）未自动执行")


async def run(target: str, authorized: bool, level: int, auto_confirm: bool, note: str,
              settings: Settings | None = None, *, serial: bool = False,
              agents: int | None = None, gate: ScanGate | None = None,
              prompt_fn=None) -> int:
    """级联入口（v1.2 分发器）：默认多 agent 并发编排；--serial 回退单 agent 串行路径。

    多 agent 模式（core.multiagent.ScanCoordinator）：
    - 不同主机由多个确定性角色 agent 并行推进，同一主机严格串行（主机闸门）；
    - L2/L3 三级解锁仍在派发前完成，逐项确认经 gate 提示锁串行；
    - 状态落盘经 coordinator 单写者漏斗，schema 与续跑语义不变。

    gate/prompt_fn（v1.2 Web 控制台）：外部预构建门控（可保持引用做优雅中止）或
    注入提示应答器；缺省 None 时行为与历史逐字节一致。
    """
    settings = settings or get_settings()
    if not authorized:
        err("必须 --authorized（HARD）")
        return 2
    if serial or not getattr(settings, "MULTI_AGENT_ENABLED", False):
        return await run_serial(target, level, auto_confirm, note, settings,
                                prompt_fn=prompt_fn, gate=gate)

    if gate is None:
        gate = make_cascade_gate(target, level, auto_confirm, prompt_fn=prompt_fn)
    registry = _CountingRegistry(build_default(settings, gate, target))
    scan_started = time.strftime("%Y-%m-%d %H:%M:%S")
    try:
        if note:
            audit("cascade_authorization", {"target": target, "level": level, "note": note})
            info(f"授权背景已记录: {note}")
        builder = ReportBuilder(target, scan_level=0,
                                strategy_note=(f"级联扫描 L1→L{level}"
                                               f"（多 agent 并发编排 ×{agents or '默认'}；"
                                               "L0 已并入 L1；高级别自动包含全部低等级）"))
        # 评审 P2-9：授权声明与采集窗口入报告（与审计 cascade_authorization 同源）
        builder.data.authorization_note = note or "（未提供 --note；授权声明见审计日志）"
        builder.data.port_scan_scope = f"MAIN_PORTS {len(MAIN_PORTS.split(','))} 端口（{MAIN_PORTS}），限速 TCP Connect"
        state = load_state(target)
        done_hosts = set(state["done"])
        builder.data.port_map.update(state["port_map"])
        builder.add_tech_cards(state["deep_cards"])

        from core.multiagent.coordinator import ScanCoordinator
        coord = ScanCoordinator(target=target, registry=registry, builder=builder,
                                settings=settings, gate=gate, state=state,
                                agents=agents, save_state_fn=save_state)

        if level >= 1 and gate.current_level() >= 1:
            alive = await coord.passive_phase()
            if alive is None:
                err("资产枚举未完成；为避免遗漏授权资产，已停止后续 L1/L2/L3。")
                return 2
            state["subdomains"] = builder.data.subdomains
            state["alive"] = alive
            await coord.port_phase(alive)
            builder.data.port_map.update(state["port_map"])
        else:
            err("[门控] 级别 0（未解锁）：L0 已并入 L1 基础侦察，请用 --profile stealth/--level 1 及以上")
            return 2
        if level >= 2:
            plan = (f"级联 L2（多 agent ×{coord.pool}）：深度指纹 {len(alive)} 台"
                    "+ 定向路径枚举（从指纹卡片动态选取）")
            for step in (1, 2, 3):
                granted, text = await gate.request_level_2_step(step, plan=plan)
                if not granted:
                    err(f"L2 门控第 {step}/3 步未通过（{text!r}）→ 以当前级别 L{gate.current_level()} 出报告")
                    level = gate.current_level()
                    break
            else:
                ok(f"L2 已解锁，签名校验: {gate.verify_signature()}")
                await coord.fingerprint_phase(alive, done_hosts)
        if level >= 3:
            plan = (f"级联 L3（多 agent ×{coord.pool}·自适应低扰动·全矩阵）：目标级核心链"
                    "（DNS 枚举/存活+OS/虚拟主机/源站线索/PTR 反查/云存储）∥ 主机级 agent"
                    "（banner/拓扑追踪/深度目录/API 文档/参数挖掘/初步脆弱面）"
                    f"（{len(alive)} 台存活）")
            for step in (1, 2, 3):
                granted, text = await gate.request_level_3_step(step, plan=plan)
                if not granted:
                    err(f"L3 门控第 {step}/3 步未通过（{text!r}）→ 以当前级别 L{gate.current_level()} 出报告")
                    level = gate.current_level()
                    break
            else:
                ok(f"L3 已解锁，签名校验: {gate.verify_signature()}")
                await coord.active_phase(alive)

        return await _finalize(builder, gate, registry, target, scan_started, violations=0)
    finally:
        await registry.aclose()


async def run_serial(target: str, level: int, auto_confirm: bool, note: str,
                     settings: Settings | None = None, *, prompt_fn=None,
                     gate: ScanGate | None = None) -> int:
    """单 agent 串行路径（--serial 回退；与 v1.1 行为逐字节一致）。"""
    settings = settings or get_settings()
    if gate is None:
        gate = make_cascade_gate(target, level, auto_confirm, prompt_fn=prompt_fn)
    registry = _CountingRegistry(build_default(settings, gate, target))
    scan_started = time.strftime("%Y-%m-%d %H:%M:%S")
    try:
        if note:
            audit("cascade_authorization", {"target": target, "level": level, "note": note})
            info(f"授权背景已记录: {note}")
        builder = ReportBuilder(target, scan_level=0,
                                strategy_note=f"级联扫描 L1→L{level}（L0 已并入 L1；高级别自动包含全部低等级）")
        # 评审 P2-9：授权声明与采集窗口入报告（与审计 cascade_authorization 同源）
        builder.data.authorization_note = note or "（未提供 --note；授权声明见审计日志）"
        builder.data.port_scan_scope = f"MAIN_PORTS {len(MAIN_PORTS.split(','))} 端口（{MAIN_PORTS}），限速 TCP Connect"
        state = load_state(target)
        done_hosts = set(state["done"])
        builder.data.port_map.update(state["port_map"])
        builder.add_tech_cards(state["deep_cards"])

        # v1.1 合并：L0 已并入 L1——被动段与端口段都在 L1 授权下执行
        violations = 0
        if level >= 1 and gate.current_level() >= 1:
            alive = await stage_l0(target, registry, builder, settings)
            if alive is None:
                err("资产枚举未完成；为避免遗漏授权资产，已停止后续 L1/L2/L3。")
                return 2
            state["subdomains"] = builder.data.subdomains
            state["alive"] = alive
            violations = await stage_l1(target, alive, registry, builder, state)
            builder.data.port_map.update(state["port_map"])
        else:
            err("[门控] 级别 0（未解锁）：L0 已并入 L1 基础侦察，请用 --profile stealth/--level 1 及以上")
            return 2
        if level >= 2:
            plan = f"级联 L2：深度指纹 {len(alive)} 台 + 定向路径枚举（从指纹卡片动态选取）"
            for step in (1, 2, 3):
                granted, text = await gate.request_level_2_step(step, plan=plan)
                if not granted:
                    err(f"L2 门控第 {step}/3 步未通过（{text!r}）→ 以当前级别 L{gate.current_level()} 出报告")
                    level = gate.current_level()
                    break
            else:
                ok(f"L2 已解锁，签名校验: {gate.verify_signature()}")
                await stage_l2(target, alive, registry, builder, state, done_hosts, gate)
        if level >= 3:
            plan = (f"级联 L3（自适应低扰动·全矩阵）：DNS 枚举/存活+OS/banner/虚拟主机/源站线索/"
                    f"PTR 反查/云存储/拓扑追踪/参数挖掘/深度目录/初步脆弱面（{len(alive)} 台存活）")
            for step in (1, 2, 3):
                granted, text = await gate.request_level_3_step(step, plan=plan)
                if not granted:
                    err(f"L3 门控第 {step}/3 步未通过（{text!r}）→ 以当前级别 L{gate.current_level()} 出报告")
                    level = gate.current_level()
                    break
            else:
                ok(f"L3 已解锁，签名校验: {gate.verify_signature()}")
                await stage_l3(target, alive, registry, builder, state, gate)

        return await _finalize(builder, gate, registry, target, scan_started, violations)
    finally:
        await registry.aclose()


async def _finalize(builder: ReportBuilder, gate: ScanGate,
                    registry: "_CountingRegistry", target: str,
                    scan_started: str, violations: int) -> int:
    """公共报告尾段（串行与多 agent 共用）：metrics/next_steps/raw_refs/save。"""
    builder.data.scan_level = gate.current_level()
    metrics = TaskMetrics()
    metrics.tool_calls = registry.calls
    metrics.tool_success = registry.successes
    metrics.scan_level_reached = gate.current_level()
    metrics.stealth_violations = violations
    builder.data.scan_window = f"{scan_started} — {time.strftime('%Y-%m-%d %H:%M:%S')}"
    builder.data.next_steps = _build_next_steps(builder.data, gate.current_level())
    from platforms.paths import get_output_dir
    builder.data.raw_refs = [
        f"审计日志: {Path(getenv('APPDATA', '~/')) / 'recon-agent' / 'audit.log'}（哈希链，"
        f"{len(builder.data.notes)} 条采集备注可交叉核对）",
        f"状态文件: {_state_path(target).resolve()}",
        f"报告目录: {get_output_dir().resolve()}（同名 .json 为全量结构化数据，"
        f".csv 为资产清单）",
        f"工具版本: recon-agent V1.0 · Python {sys.version.split()[0]} · "
        f"端口扫描 {'nmap' if find_tool('nmap') else 'builtin_socket 降级'}",
    ]
    paths = builder.save(metrics)
    section("级联扫描完成")
    ok(f"级别 L{gate.current_level()} · 标准报告: {paths['markdown']}")
    return 0


def _build_next_steps(data, level: int) -> list[dict]:
    """下一步建议生成器（评审 P2-20）：由实际发现驱动，非模板句。

    优先级 = 实际发现（参数反射/目录命中/非常规端口）> 环境类资产复核 > 层级补全。
    """
    steps: list[dict] = []

    # 1) 参数反射发现（param_mining 403 回显等——最值得人工跟进的线索）
    param_hits: list[tuple[str, list[str]]] = []
    for item in data.l3_results:
        if item.get("tool") != "param_mining":
            continue
        reflected = [f.get("param") for f in (item.get("data") or {}).get("findings", [])
                     if f.get("reflected")]
        if reflected:
            param_hits.append((str(item.get("host")), reflected[:5]))
    for host, params in param_hits[:2]:
        steps.append({
            "command": f"人工核实 {host} 的参数反射: {', '.join(params)}（403 页回显 marker）",
            "purpose": "确认参数进入处理逻辑的语义，排除 WAF 页面回显假阳性后评估注入面",
            "risk": "中", "needs_gate": True})

    # 2) 目录枚举命中（dir_enum_deep found 项）
    dir_hosts = []
    for item in data.l3_results:
        if item.get("tool") == "dir_enum_deep" and (item.get("data") or {}).get("found"):
            dir_hosts.append(str(item.get("host")))
    if dir_hosts:
        steps.append({
            "command": f"复核 {', '.join(dir_hosts[:3])} 的目录枚举命中清单（见 4c 节）",
            "purpose": "对命中路径逐条定性（敏感文件/管理面/备份），High 项走授权验证流程",
            "risk": "中", "needs_gate": True})

    # 3) 非常规端口面（objects 8080/8443 类）
    nonstandard = {h: [p for p in ports if p not in (80, 443)]
                   for h, ports in data.port_map.items()
                   if ports and any(p not in (80, 443) for p in ports)}
    for host, ports in list(nonstandard.items())[:2]:
        steps.append({
            "command": f"确认 {host} 的 {', '.join(str(p) for p in ports)} 端口服务类型"
                       f"（tier1 nmap_scan_l3 -sV --version-intensity 2）",
            "purpose": "识别非标准端口上的服务与版本，补 CVE 映射所需的版本指纹",
            "risk": "高", "needs_gate": True})

    # 4) 环境类资产不可达复核（staging/e2e/pre-production 往往最有价值）
    env_hosts = [s for s in data.subdomains
                 if any(k in s.lower() for k in ("staging", "e2e", "pre-", "uat", "integration"))]
    unresolved_env = [h for h in env_hosts if h not in data.port_map
                      and str(h) not in {str(c.get("host")) for c in data.tech_cards}]
    if unresolved_env:
        steps.append({
            "command": f"更换网络位置复核环境类资产: {', '.join(unresolved_env[:5])}",
            "purpose": "staging/e2e 环境不可达可能源于源 IP 地理/ACL 限制（非资产不存在），"
                       "换出口后复测 DNS 与 HTTP 层",
            "risk": "低"})

    # 5) 版本指纹补全（缺版本 → CVE 无法映射的显式闭环）
    unversioned = [str(c.get("host")) for c in data.tech_cards
                   if not c.get("error") and (c.get("tech") or {}).get("server")
                   and not (c.get("tech") or {}).get("server", {}).get("version")]
    if unversioned:
        steps.append({
            "command": f"对 {', '.join(unversioned[:3])} 做版本指纹补全（Banner/banner 差分/tier1 -sV）",
            "purpose": "当前 Server 头未带版本号，CVE 映射无法进行（0 关联 ≠ 0 风险）",
            "risk": "中", "needs_gate": True})

    if not steps and data.ips:
        steps.append({"command": f"recon-agent -t {data.target} --authorized --profile stealth",
                      "purpose": "L1 隐蔽主动：对主目标限速端口扫描", "risk": "中"})
    return steps


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="全级联扫描 L1→L2→L3（默认多 agent 并发编排；--serial 回退串行）")
    parser.add_argument("--target", required=True)
    parser.add_argument("--authorized", action="store_true")
    parser.add_argument("--level", type=int, default=2, choices=(0, 1, 2, 3))  # 0=未解锁（L0 已并入 L1）
    parser.add_argument("--auto-confirm", action="store_true")
    parser.add_argument("--note", default="")
    parser.add_argument("--serial", action="store_true", help="回退单 agent 串行路径（v1.2 前行为）")
    parser.add_argument("--agents", type=int, default=None,
                        help="主机级 agent 并发数（1-4，默认取 AGENT_POOL_DEFAULT=2）")
    args = parser.parse_args(argv)
    return asyncio.run(run(args.target, args.authorized, args.level, args.auto_confirm,
                           args.note, serial=args.serial, agents=args.agents))


if __name__ == "__main__":
    raise SystemExit(main())
