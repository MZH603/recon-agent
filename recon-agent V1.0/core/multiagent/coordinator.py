"""多 Agent 并发编排器（v1.2）：确定性角色 agent 池 + 状态单写者漏斗。

角色划分（全部为确定性 asyncio worker，无 LLM 参与；工具调用口径与串行路径一致）：
- PassiveAgent     L1 被动段两波并行：波1 subdomain_enum ∥ expand_assets（互不依赖）；
                   波2 enrich_recon ∥ expand_intel（都只依赖波1产出，互不依赖）
- PortScanAgent    L1 隐蔽端口段：每主机一个任务，agent 池并发（不同主机并行）
- FingerprintAgent L2：deep_fingerprint 主机队列 × N worker；随后 dir_enum 高价值主机 × N
- HostAgent        L3 主战场：每台主机一个 worker 串行执行
                   banner → topology_trace → dir_enum_deep → api_doc_probe → param_mining
                   → surface_check（仅该主机有对应待办时）
- ActiveCoreAgent  L3 目标级单调用链：dns_enum → alive_os_probe → vhost_scan → origin_hunt
                   → reverse_dns（依赖 origin 产出）→ cloud_enum，与 HostAgent 并行重叠
- ReportAgent      收尾由 scripts/full_scan.run 公共尾段完成（next_steps/metrics/save）

安全语义（HARD，不放宽）：
- 状态单写者：scan_state 只经 ScanCoordinator._save() 落盘；builder 变更均为
  asyncio 单线程同步块（无 await 夹杂），合并字段与串行路径一致；
- 同一主机工具粒度串行由 tools/registry（security.shared_limits.host_gate）兜底，
  编排层也不对同一主机派发并发任务（双重保险）；
- L2/L3 三级解锁在派发前由 full_scan.run 完成；逐项确认经 gate._prompt_lock
  串行，提示不交错（worker 队列化等确认，语义与串行一致）。
"""
from __future__ import annotations

import asyncio
import json
import time

from core.multiagent.constants import MAIN_PORTS, SANDBOX_SELFTEST, SUB_PATHS
from core.multiagent.units import (dir_targets_from_cards, env_first_sort,
                                   high_value_hosts)
from model.base import NormalizedToolCall
from utils.logger import err, info, ok, section, warn

# L3 banner 白名单端口（与串行 stage_l3 同口径，≤20 端口/台）
_BANNER_PORTS = (21, 22, 25, 110, 143, 443, 445, 3306, 3389, 5432, 5900, 6379, 8080, 9200)


class ScanCoordinator:
    """多 agent 级联编排：passive → ports → fingerprint → active 四阶段角色池。

    状态与落盘：coordinator 是唯一写者（_save 漏斗）；worker 只改内存结构并上报。
    """

    def __init__(self, *, target: str, registry, builder, settings, gate,
                 state: dict, agents: int | None = None, save_state_fn=None) -> None:
        self.target = target
        self.registry = registry
        self.builder = builder
        self.settings = settings
        self.gate = gate
        self.state = state
        self._save_fn = save_state_fn
        self.pool = self._resolve_pool(agents)
        self._l3_done: list[str] = state.setdefault("l3_done", [])

    # ---------- 基础 ----------
    def _resolve_pool(self, agents: int | None) -> int:
        """agent 池大小（HARD：上限 AGENT_POOL_HARD=4；缺省 AGENT_POOL_DEFAULT=2）。"""
        raw = agents if agents and agents > 0 else self.settings.AGENT_POOL_DEFAULT
        return max(1, min(int(raw), self.settings.AGENT_POOL_HARD))

    def _save(self) -> None:
        """状态落盘漏斗（单写者）：所有 worker 的落盘请求都经此通过。"""
        if self._save_fn is not None:
            self._save_fn(self.target, self.state)

    # ---------- L1 被动段（PassiveAgent） ----------
    async def passive_phase(self) -> list[str] | None:
        """L1 被动段（两波并行）。返回 alive；失败返回 None（调用方终止后续阶段）。"""
        from collectors.asset_expander import expand_assets
        from collectors.enrich import enrich_recon
        from collectors.intel_expander import expand_intel

        section("Stage L1 · 基础侦察·被动段（拓线/指纹/情报扩容｜多 agent 波并行）")
        b = self.builder
        # 波1：子域枚举 ∥ 资产拓线（互相独立，均只需主目标）
        sub_task = asyncio.create_task(self.registry.execute(NormalizedToolCall(
            id="fs-sub", name="subdomain_enum",
            arguments={"target": self.target, "recursive": True, "brute": True,
                       "max_hosts": 100})))
        assets_task = asyncio.create_task(expand_assets(self.target, self.settings))
        sub = await sub_task
        assets = await assets_task
        if not sub.success:
            err(f"子域枚举失败: {sub.error[:120]}")
            return None
        alive = [a["host"] for a in sub.data["alive"] if a["host"] != self.target] + [self.target]
        b.add_subdomains(sub.data["subdomains"], [a["host"] for a in sub.data["alive"]])
        # 子域来源交叉验证口径（评审 P1-6）：多源命中计数如实入报告
        if sub.data.get("sources"):
            b.add_note("子域来源分布: " + json.dumps(
                sub.data["sources"], ensure_ascii=False, sort_keys=True))
            b.add_note("子域来源状态: " + json.dumps(
                sub.data.get("source_status", {}), ensure_ascii=False, sort_keys=True))
        b.data.dns = assets["dns"]
        b.data.ips = assets["ips"]
        b.data.c_sectors = assets["c_sectors"]
        b.data.whois = assets["whois"]
        # 评审 P0-4：范围外候选必须进入结构化字段
        b.data.out_of_scope = assets.get("out_of_scope") or []
        for note in assets["notes"]:
            b.add_note(note)
        # 波2：enrich ∥ intel（均只依赖波1产出；写各自字段，无交叉依赖）
        await asyncio.gather(
            enrich_recon(b.data, self.settings),
            expand_intel(b.data, self.settings))
        ok(f"L1 被动段完成：子域 {len(b.data.subdomains)} · 可解析 {len(alive)}")
        return alive

    # ---------- L1 端口段（PortScanAgent） ----------
    async def port_phase(self, alive: list[str]) -> None:
        """L1 隐蔽端口段：每主机一个任务，agent 池并发（同主机由 registry 主机闸门兜底串行）。"""
        hosts = [self.target] + [h for h in alive if h != self.target]
        section(f"Stage L1 · 基础侦察·隐蔽端口段（{len(hosts)} 台存活资产｜agent 池 ×{self.pool}）")
        state = self.state
        sem = asyncio.Semaphore(self.pool)

        async def _scan_one(host: str, index: int) -> None:
            tag = f"[A{(index - 1) % self.pool + 1}]"
            async with sem:
                if state["port_map"].get(host) is not None:
                    self.builder.data.port_map[host] = state["port_map"][host]
                    info(f"{tag}[{index}/{len(hosts)}] {host} 已有端口面（续跑跳过）")
                    return
                started = time.monotonic()
                result = await self.registry.execute(NormalizedToolCall(
                    id=f"fs-port-{host}", name="nmap_scan",
                    arguments={"target": host, "ports": MAIN_PORTS}))
                elapsed = time.monotonic() - started
                if not result.success:
                    err(f"{tag}{host}: {result.error[:100]}")
                    self.builder.add_note(f"端口扫描失败 {host}: {result.error[:120]}")
                    return
                data = result.data
                attempts = len(data.get("open_ports", [])) + len(data.get("closed", [])) \
                    + (1 if data.get("stopped_early") else 0)
                if elapsed < attempts * 3 - 1:
                    warn(f"{tag}{host}: 限速下界异常（{elapsed:.0f}s < {attempts * 3}s）")
                self.builder.add_port_scan(host, result)
                state["port_map"][host] = data.get("open_ports", [])
                ok(f"{tag}[{index}/{len(hosts)}] {host}: {state['port_map'][host]} ({elapsed:.0f}s)"
                   + (" [失败即停]" if data.get("stopped_early") else ""))
                self._save()

        await asyncio.gather(*(_scan_one(h, i + 1) for i, h in enumerate(hosts)))

    # ---------- L2（FingerprintAgent） ----------
    async def fingerprint_phase(self, alive: list[str], done_hosts: set[str]) -> None:
        """L2 深度指纹 + 定向路径枚举：主机队列 × N worker（不同主机并行）。"""
        state = self.state
        sem = asyncio.Semaphore(self.pool)
        queue = [h for h in alive if h not in done_hosts]
        section(f"Stage L2 · 深度指纹（待扫 {len(queue)} 台｜agent 池 ×{self.pool}）")

        async def _fp_one(host: str, index: int) -> None:
            tag = f"[A{(index - 1) % self.pool + 1}]"
            async with sem:
                if self.gate.current_level() < 2:
                    return
                started = time.monotonic()
                result = await self.registry.execute(NormalizedToolCall(
                    id=f"fs-deep-{host}", name="deep_fingerprint",
                    arguments={"target": host, "include_baseline": True}))
                if result.success:
                    state["deep_cards"].append(result.data)
                    self.builder.add_tech_card(result.data)
                    ok(f"{tag}[{index}/{len(queue)}] {host}: "
                       f"{ {k: v['name'] for k, v in (result.data.get('tech') or {}).items()} or '未检出'} "
                       f"({time.monotonic() - started:.0f}s)")
                else:
                    state["deep_cards"].append({"host": host, "error": result.error[:160]})
                    err(f"{tag}[{index}/{len(queue)}] {host}: {result.error[:120]}")
                self._save()  # HARD: 每台落盘（非整轮结束才写）

        await asyncio.gather(*(_fp_one(h, i + 1) for i, h in enumerate(queue)))
        if self.gate.current_level() < 2:
            return

        section("Stage L2 · 高价值子域定向路径枚举（agent 池 ×%d）" % self.pool)
        interesting = dir_targets_from_cards(self.builder.data.tech_cards) or {self.target}
        dir_targets = sorted(interesting)[:10]
        ok(f"定向枚举目标 {len(dir_targets)} 台")

        async def _dir_one(host: str, index: int) -> None:
            tag = f"[A{(index - 1) % self.pool + 1}]"
            async with sem:
                if self.gate.current_level() < 2:
                    return
                if any(d["target"] == host and d.get("success")
                       for d in state["dir_results"]):
                    return
                result = await self.registry.execute(NormalizedToolCall(
                    id=f"fs-dir-{host}", name="dir_enum",
                    arguments={"target": host, "paths": SUB_PATHS,
                               "max_paths": len(SUB_PATHS)}))
                state["dir_results"].append({"target": host, "success": result.success,
                                             "data": result.data or {},
                                             "error": result.error[:160]})
                self.builder.add_dir_enum(host, result)
                self._save()

        await asyncio.gather(*(_dir_one(h, i + 1) for i, h in enumerate(dir_targets)))
        if self.gate.current_level() < 2:
            return
        probe = await self.registry.execute(NormalizedToolCall(
            id="fs-probe", name="script_probe",
            arguments={"target": self.target, "code": SANDBOX_SELFTEST}))
        if probe.success:
            self.builder.add_note(f"沙箱自检: {probe.stdout[:300]}")
            ok(f"沙箱自检完成: {probe.stdout.splitlines()[0] if probe.stdout else 'exit 0'}")
        else:
            err(f"沙箱自检: {probe.error[:120]}")

    # ---------- L3（ActiveCoreAgent ∥ HostAgent 池） ----------
    async def active_phase(self, alive: list[str]) -> None:
        """L3 自适应低扰动全矩阵（多 agent）：目标级核心链 ∥ 主机级 agent 池并行。"""
        section("Stage L3 · 自适应低扰动主动侦察（全矩阵｜多 agent 并行）")
        state = self.state
        port_map = state.get("port_map") or self.builder.data.port_map

        # 主机级工作负载（与串行口径一致）：banner ≤5 台 / trace ≤8 台 / dirdeep 链 ≤5 台
        open_port_hosts = [h for h, ports in port_map.items() if ports]
        banner_hosts = {h: [p for p in port_map[h] if p in _BANNER_PORTS][:20]
                        for h in open_port_hosts[:5]}
        banner_hosts = {h: ports for h, ports in banner_hosts.items() if ports}
        trace_hosts = open_port_hosts[:8]
        interesting = high_value_hosts(self.builder.data.tech_cards, port_map)
        dirdeep_hosts = env_first_sort(interesting)[:5]

        workload: dict[str, dict] = {}
        for h in dict.fromkeys([*banner_hosts, *trace_hosts, *dirdeep_hosts]):
            workload[h] = {
                "banner_ports": banner_hosts.get(h, []),
                "trace": h in trace_hosts,
                "deep": h in dirdeep_hosts,
            }
        queue = list(workload)
        ok(f"L3 主机级 agent：{len(queue)} 台 × {min(self.pool, max(1, len(queue)))} 并行"
           f"（banner {len(banner_hosts)} · 拓扑 {len(trace_hosts)} · 深度链 {len(dirdeep_hosts)}）")

        core_task = asyncio.create_task(self._l3_core(alive))
        host_tasks = [asyncio.create_task(self._host_agent(i + 1, queue, workload))
                      for i in range(min(self.pool, max(1, len(queue))))]
        await asyncio.gather(core_task, *host_tasks)
        if self.gate.current_level() < 3:
            return
        ok("L3 完成：扰动台账见各步骤 disturbance 字段；tier1（SYN/UDP/version/OS）未自动执行")

    async def _l3_core(self, alive: list[str]) -> None:
        """ActiveCoreAgent：目标级单调用链（dns → alive → vhost → origin → rdns → cloud）。"""
        tag = "[CORE]"
        # 1) DNS 枚举（AXFR/泛解析/字典/置换）
        await self._l3_step(tag, "dns", "dns_enum",
                            {"target": self.target, "try_axfr": True, "permute": True},
                            f"dns:{self.target}", host=self.target)
        # 2) 存活探测 + OS 启发式（仅授权范围内主机；IPv4 收敛）
        probe_hosts = [h for h in dict.fromkeys([self.target] + alive)
                       if ":" not in h][:50]
        alive_data = await self._l3_step(tag, "alive", "alive_os_probe",
                                         {"target": self.target, "hosts": probe_hosts},
                                         f"alive:{self.target}", host=self.target)
        if alive_data and alive_data.get("os_guesses"):
            self.builder.add_note(
                "L3 OS 启发式: "
                + ", ".join(f"{h}={o}" for h, o in
                            list(alive_data["os_guesses"].items())[:8]))
        # 3) vhost（候选 = 已发现子域前 20）
        await self._l3_step(tag, "vhost", "vhost_scan",
                            {"target": self.target,
                             "candidates": sorted(self.state.get("subdomains", []))[:20]},
                            f"vhost:{self.target}", host=self.target)
        # 4) 源站线索 → 5) PTR 反查（依赖 origin 产出，零目标接触走豁免闸门）
        origin_data = await self._l3_step(tag, "origin", "origin_hunt",
                                          {"target": self.target},
                                          f"origin:{self.target}", host=self.target)
        ptr_ips: list[str] = [ip for ip in (self.builder.data.ips or []) if ip]
        if origin_data:
            ptr_ips += origin_data.get("current_ips") or []
            ptr_ips += origin_data.get("candidate_origins_record_only") or []
        ptr_ips = list(dict.fromkeys(ptr_ips))
        if ptr_ips:
            await self._l3_step(tag, "rdns", "reverse_dns",
                                {"target": self.target, "ips": ptr_ips},
                                f"rdns:{self.target}", host=self.target)
        # 6) 云存储（+子域派生桶名候选）
        await self._l3_step(tag, "cloud", "cloud_enum",
                            {"target": self.target,
                             "subdomains": sorted(self.state.get("subdomains", []))[:20]},
                            f"cloud:{self.target}", host=self.target)

    async def _host_agent(self, agent_no: int, queue: list[str],
                          workload: dict[str, dict]) -> None:
        """一个 HostAgent：从共享队列取主机，串行执行该主机全部 L3 步骤。"""
        tag = f"[A{agent_no}]"
        while True:
            if not queue or self.gate.current_level() < 3:
                return
            host = queue.pop(0)  # asyncio 单线程同步 pop，无竞态
            item = workload.get(host) or {}
            # banner 识别（对 L1 端口面，≤20 端口/台）
            ports = item.get("banner_ports") or []
            if ports:
                await self._l3_step(tag, f"banner-{host}", "service_banner",
                                    {"target": host, "ports": ports},
                                    f"banner:{host}", host=host)
            # 拓扑追踪
            if item.get("trace"):
                await self._l3_step(tag, f"trace-{host}", "topology_trace",
                                    {"target": host}, f"trace:{host}", host=host)
            # 深度链：dir_enum_deep → api_doc_probe → param_mining → surface_check
            if item.get("deep"):
                await self._l3_dirdeep(tag, host)
                await self._l3_step(tag, f"docs-{host}", "api_doc_probe",
                                    {"target": host}, f"docs:{host}", host=host)
                await self._l3_step(tag, f"params-{host}", "param_mining",
                                    {"target": host}, f"params:{host}", host=host)
                await self._l3_step(tag, f"surface-{host}", "surface_check",
                                    {"target": host}, f"surface:{host}", host=host)

    async def _l3_step(self, tag: str, tool_id: str, tool_name: str, arguments: dict,
                       key: str, host: str = "") -> dict | None:
        """通用 L3 步骤（与串行 _run 同语义）：续跑跳过 → 门控检查 → 执行 → 合并 → 落盘。"""
        if key in self._l3_done:
            info(f"{tag}[L3] {tool_name} {key} 已完成（续跑跳过）")
            return None
        if self.gate.current_level() < 3:
            return None
        result = await self.registry.execute(NormalizedToolCall(
            id=f"fs-l3-{tool_id}", name=tool_name, arguments=arguments))
        self._l3_done.append(key)
        if result.success:
            # 评审 P0-1/P0-2：结构化结果全量入报告
            self.builder.data.l3_results.append(
                {"tool": tool_name, "host": host or str(arguments.get("target", self.target)),
                 "data": result.data})
            self.builder.add_note(f"L3 {tool_name} {key} 完成（结构化结果见 4c 节）")
            self._save()
            return result.data
        self.builder.add_note(f"L3 {tool_name} 失败: {result.error[:160]}")
        return None

    async def _l3_dirdeep(self, tag: str, host: str) -> None:
        """dir_enum_deep 特殊合并（跨轮去重替换；与串行 stage_l3 同语义）。"""
        if f"dirdeep:{host}" in self._l3_done:
            info(f"{tag}[L3] dir_enum_deep {host} 已完成（续跑跳过）")
            return
        if self.gate.current_level() < 3:
            return
        result = await self.registry.execute(NormalizedToolCall(
            id=f"fs-l3-dir-{host}", name="dir_enum_deep",
            arguments={"target": host, "max_paths": 120}))
        self._l3_done.append(f"dirdeep:{host}")
        if result.success:
            self.state["dir_deep_results"] = [
                d for d in self.state.get("dir_deep_results", [])
                if d.get("target") != host]
            self.state["dir_deep_results"].append(
                {"target": host, "success": True, "data": result.data})
            self.builder.data.l3_results[:] = [
                r for r in self.builder.data.l3_results
                if not (r.get("tool") == "dir_enum_deep" and r.get("host") == host)]
            self.builder.data.l3_results.append(
                {"tool": "dir_enum_deep", "host": host, "data": result.data})
            # 全量命中进风险路径表（评审 P0-1：不再只落计数）
            self.builder.add_dir_enum(host, result)
        else:
            self.builder.add_note(f"L3 dir_enum_deep {host} 失败: {result.error[:120]}")
        self._save()
