"""多 agent 编排器测试：agent 池边界 / 各阶段合并语义 / 续跑跳过 / 目标筛选口径 / 提示串行化。"""
import asyncio

from core.multiagent.coordinator import ScanCoordinator
from core.multiagent.units import (dir_targets_from_cards, env_first_sort,
                                   high_value_hosts)
from gate.scan_gate import ScanGate
from output.report_builder import ReportBuilder
from tools.base import ToolResult
from utils.config import Settings


# ---------- 桩件 ----------
class FakeGate:
    """最小门控桩：current_level 可控。"""

    def __init__(self, level: int = 3) -> None:
        self.level = level

    def current_level(self) -> int:
        return self.level


class FakeRegistry:
    """脚本化工具桩：按工具名回放 ToolResult（同步或协程处理器），并记录调用参数。"""

    def __init__(self, responses: dict) -> None:
        self.responses = responses
        self.calls: list[tuple[str, dict]] = []

    async def execute(self, call):
        from model.base import NormalizedToolCall

        assert isinstance(call, NormalizedToolCall)
        self.calls.append((call.name, dict(call.arguments)))
        handler = self.responses.get(call.name)
        if handler is None:
            return ToolResult.err(call.name, f"no script for {call.name}")
        result = handler(call)
        if asyncio.iscoroutine(result) or asyncio.isfuture(result):
            result = await result
        assert isinstance(result, ToolResult)
        return result


def _empty_state(**overrides) -> dict:
    state = {"deep_cards": [], "dir_results": [], "port_map": {}, "subdomains": [],
             "alive": [], "l3_done": [], "dir_deep_results": [], "done": set()}
    state.update(overrides)
    return state


def _make_coord(state=None, gate=None, settings=None, registry=None, agents=None,
                target="example.com") -> tuple[ScanCoordinator, list]:
    saved: list[dict] = []
    coord = ScanCoordinator(
        target=target,
        registry=registry or FakeRegistry({}),
        builder=ReportBuilder(target, scan_level=1),
        settings=settings or Settings(),
        gate=gate or FakeGate(3),
        state=state if state is not None else _empty_state(),
        agents=agents,
        save_state_fn=lambda _t, s: saved.append(dict(s)),
    )
    return coord, saved


# ---------- agent 池 ----------
def test_resolve_pool_bounds():
    """池边界（HARD）：默认 2、显式生效、上限 4、0/None 走默认。"""
    coord, _ = _make_coord()
    assert coord.pool == Settings().AGENT_POOL_DEFAULT == 2
    assert _make_coord(agents=1)[0].pool == 1
    assert _make_coord(agents=99)[0].pool == Settings().AGENT_POOL_HARD == 4
    assert _make_coord(agents=0)[0].pool == 2


# ---------- L1 端口段 ----------
def test_port_phase_concurrent_hosts_and_state_merge():
    """不同主机并行执行（闸内并发≥2）；port_map 合并与落盘经单写者漏斗。"""
    entered = {"n": 0, "max": 0}
    all_in = asyncio.Event()

    def nmap_ok(call):
        async def run():
            entered["n"] += 1
            entered["max"] = max(entered["max"], entered["n"])
            if entered["n"] >= 2:
                all_in.set()
            await asyncio.wait_for(all_in.wait(), timeout=2)  # 两台必须同时在飞
            entered["n"] -= 1
            return ToolResult(name="nmap_scan", success=True,
                              data={"open_ports": [80, 443], "closed": []})
        return run()

    registry = FakeRegistry({"nmap_scan": nmap_ok})
    coord, saved = _make_coord(state=_empty_state(), registry=registry, agents=2)
    # 与串行 stage_l1 同口径：主目标始终在端口段主机列表内
    asyncio.run(coord.port_phase(["a.example.com", "b.example.com"]))

    assert entered["max"] >= 2, "多台主机应并行（主机级并行收益）"
    assert coord.state["port_map"] == {"example.com": [80, 443],
                                       "a.example.com": [80, 443],
                                       "b.example.com": [80, 443]}
    assert coord.builder.data.port_map["a.example.com"] == [80, 443]
    assert len(saved) == 3, "每台落盘一次（增量落盘语义保持）"


def test_port_phase_resume_skips_known_hosts():
    """续跑跳过：port_map 已有端口面的主机不再扫描，直接回填 builder。"""
    registry = FakeRegistry({"nmap_scan": lambda call: ToolResult.err("nmap_scan", "should not run")})
    coord, saved = _make_coord(
        state=_empty_state(port_map={"a.example.com": [443], "example.com": [80]}),
        registry=registry)
    asyncio.run(coord.port_phase(["a.example.com"]))

    assert registry.calls == [], "已有端口面的主机必须跳过（续跑语义）"
    assert coord.builder.data.port_map["a.example.com"] == [443]
    assert coord.builder.data.port_map["example.com"] == [80]
    assert saved == []


# ---------- L2 指纹段 ----------
def test_fingerprint_phase_merges_cards_and_dirs():
    """deep_fingerprint → dir_enum 结果合并入 state 与 builder；每台落盘。"""
    card = {"host": "a.example.com", "tech": {"server": {"name": "nginx"}}, "deep": True}
    registry = FakeRegistry({
        "deep_fingerprint": lambda call: ToolResult(name="deep_fingerprint", success=True, data=card),
        "dir_enum": lambda call: ToolResult(name="dir_enum", success=True,
                                            data={"found": [{"path": "/admin", "status": 200,
                                                             "severity": "High", "note": "x"}],
                                                  "high_count": 1}),
    })
    coord, saved = _make_coord(state=_empty_state(), registry=registry)
    gate = FakeGate(2)
    coord.gate = gate
    asyncio.run(coord.fingerprint_phase(["a.example.com"], done_hosts=set()))

    assert coord.state["deep_cards"] == [card]
    assert len(coord.builder.data.tech_cards) == 1
    assert any(d["target"] == "a.example.com" for d in coord.state["dir_results"])
    assert any(rp["path"] == "/admin" for rp in coord.builder.data.risk_paths)
    assert len(saved) >= 2, "指纹与路径枚举各至少落盘一次"


def test_fingerprint_phase_resume_skips_done_hosts():
    """续跑：done_hosts（已有卡片）跳过指纹；已成功的 dir 结果跳过。"""
    calls = FakeRegistry({})

    def unexpected(call):
        raise AssertionError(f"不应调用 {call.name}")

    calls.responses = {"deep_fingerprint": unexpected, "dir_enum": unexpected}
    coord, _ = _make_coord(
        state=_empty_state(dir_results=[{"target": "a.example.com", "success": True, "data": {}}]),
        registry=calls)
    coord.gate = FakeGate(2)
    coord.builder.data.tech_cards = [{"host": "a.example.com", "tech": {"server": {"name": "nginx"}}}]
    asyncio.run(coord.fingerprint_phase(["a.example.com"], done_hosts={"a.example.com"}))

    called = {name for name, _args in calls.calls}
    assert not called & {"deep_fingerprint", "dir_enum"}, \
        "指纹与已成功的路径枚举都必须续跑跳过"


# ---------- L3 活动段 ----------
def _l3_registry():
    """L3 全矩阵脚本桩（全部成功）。"""
    return FakeRegistry({name: (lambda name_: (lambda call: ToolResult(name=name_, success=True,
                                                                       data={})))(
        name) for name in (
        "dns_enum", "alive_os_probe", "vhost_scan", "origin_hunt", "reverse_dns",
        "cloud_enum", "service_banner", "topology_trace", "dir_enum_deep",
        "api_doc_probe", "param_mining", "surface_check")})


def test_active_phase_core_chain_and_host_chains():
    """核心链（目标级）与主机链（banner/trace/dirdeep/docs/params/surface）全部执行并合并。"""
    registry = _l3_registry()
    # origin 产出源站候选 IP → rdns 必须收到（核心链内部依赖保持）
    registry.responses["origin_hunt"] = lambda call: ToolResult(
        name="origin_hunt", success=True, data={"current_ips": ["5.6.7.8"]})
    state = _empty_state(port_map={"a.example.com": [80, 443]},
                         subdomains=["s1.example.com"])
    coord, saved = _make_coord(state=state, registry=registry, agents=2)
    coord.builder.data.ips = ["1.2.3.4"]
    asyncio.run(coord.active_phase(["a.example.com"]))

    done = set(state["l3_done"])
    assert {f"dns:{coord.target}", f"alive:{coord.target}", f"vhost:{coord.target}",
            f"origin:{coord.target}", f"rdns:{coord.target}", f"cloud:{coord.target}",
            "banner:a.example.com", "trace:a.example.com", "dirdeep:a.example.com",
            "docs:a.example.com", "params:a.example.com", "surface:a.example.com"} <= done
    tools_run = {name for name, _args in registry.calls}
    assert tools_run == {"dns_enum", "alive_os_probe", "vhost_scan", "origin_hunt",
                         "reverse_dns", "cloud_enum", "service_banner", "topology_trace",
                         "dir_enum_deep", "api_doc_probe", "param_mining", "surface_check"}
    rdns_args = next(args for name, args in registry.calls if name == "reverse_dns")
    assert "5.6.7.8" in rdns_args["ips"], "rdns 必须包含 origin 产出的源站候选 IP"
    assert len(coord.builder.data.l3_results) == 12
    assert saved, "L3 各步骤经单写者漏斗落盘"


def test_active_phase_resume_skips_done_keys():
    """续跑：l3_done 已记录的键全部跳过（不重复执行任何工具）。"""
    registry = _l3_registry()
    state = _empty_state(
        port_map={"a.example.com": [80, 443]},
        l3_done=[f"dns:example.com", f"alive:example.com", f"vhost:example.com",
                 f"origin:example.com", f"rdns:example.com", f"cloud:example.com",
                 "banner:a.example.com", "trace:a.example.com", "dirdeep:a.example.com",
                 "docs:a.example.com", "params:a.example.com", "surface:a.example.com"])
    coord, _ = _make_coord(state=state, registry=registry)
    asyncio.run(coord.active_phase(["a.example.com"]))
    assert registry.calls == [], "全部键已完成时不得发出任何工具调用"


# ---------- 目标筛选口径（与串行路径共用） ----------
def test_dir_targets_from_cards_predicate():
    """L2 定向枚举目标：system/middleware/server 特征键；error 卡片排除。"""
    cards = [
        {"host": "sys.example.com", "tech": {"system": {"name": "金智"}}},
        {"host": "mw.example.com", "tech": {"middleware": {"name": "tomcat"}}},
        {"host": "bad.example.com", "error": "timeout", "tech": {"server": {"name": "nginx"}}},
        {"host": "only-frontend.example.com", "tech": {"frontend": {"name": "vue"}}},
    ]
    assert dir_targets_from_cards(cards) == {"sys.example.com", "mw.example.com"}


def test_high_value_hosts_and_env_first():
    """L3 高价值主机 = 指纹特征键 ∪ 端口可达；环境类资产排序优先。"""
    cards = [{"host": "app.example.com", "tech": {"frontend": {"name": "vue"}}}]
    port_map = {"uat.example.com": [80], "stg.example.com": [443], "closed.example.com": []}
    hosts = high_value_hosts(cards, port_map)
    assert hosts == {"app.example.com", "uat.example.com", "stg.example.com"}
    ordered = env_first_sort(hosts)
    assert ordered[0] in ("stg.example.com", "uat.example.com"), "环境类资产必须排最前"


# ---------- 交互确认串行化（多 agent 提示锁） ----------
def test_gate_confirm_prompts_do_not_interleave():
    """并发 worker 的逐项确认经 gate 提示锁串行：任意时刻至多一个提示在等输入。"""
    entered = {"n": 0, "max": 0}

    async def slow_prompt(prompt: str) -> str:
        entered["n"] += 1
        entered["max"] = max(entered["max"], entered["n"])
        await asyncio.sleep(0.01)
        entered["n"] -= 1
        return "yes"

    gate = ScanGate("example.com", batch_mode=False, is_tty=True,
                    prompt_fn=slow_prompt, requested_level=1)

    async def main():
        await asyncio.gather(
            gate.confirm_step(action="t1", command="t1 example.com", risk="低", level=2),
            gate.confirm_step(action="t2", command="t2 example.com", risk="低", level=2),
        )

    asyncio.run(main())
    assert entered["max"] == 1, "确认提示不得交错（多 agent 交互语义）"
