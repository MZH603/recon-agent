"""原子工作单元与目标筛选助手（v1.2 多 agent 编排，与串行路径共用同一口径）。"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable

from model.base import NormalizedToolCall

# 环境类资产关键词（评审 P1-8：staging/e2e 往往是最有价值目标）
_ENV_KEYS = ("staging", "e2e", "pre-", "uat", "integration")


@dataclass
class UnitResult:
    """通用工作单元产出（key 与 scan_state 的 resume key 对齐）。"""
    unit: str
    key: str
    host: str
    ok: bool
    data: dict = field(default_factory=dict)
    error: str = ""


async def run_tool_unit(registry, *, tool: str, call_id: str, arguments: dict,
                        unit: str, key: str, host: str = "") -> UnitResult:
    """一次 registry.execute → UnitResult（失败保留截断错误信息）。"""
    result = await registry.execute(
        NormalizedToolCall(id=call_id, name=tool, arguments=arguments))
    if result.success:
        return UnitResult(unit=unit, key=key, host=host, ok=True, data=result.data or {})
    return UnitResult(unit=unit, key=key, host=host, ok=False,
                      error=(result.error or "")[:160])


def dir_targets_from_cards(cards: list[dict]) -> set[str]:
    """L2 定向路径枚举目标（指纹 system/middleware/server 特征键；与串行 stage_l2 同口径）。"""
    out: set[str] = set()
    for card in cards:
        host = str(card.get("host", ""))
        tech = card.get("tech") or {}
        if host and not card.get("error") and (
                tech.get("system") or tech.get("middleware") or tech.get("server")):
            out.add(host)
    return out


def high_value_hosts(cards: list[dict], port_map: dict) -> set[str]:
    """L3 高价值主机（指纹特征键 ∪ 端口可达；与串行 stage_l3 同口径）。"""
    interesting: set[str] = set()
    for card in cards:
        host = str(card.get("host", ""))
        tech = card.get("tech") or {}
        if host and not card.get("error") and (
                tech.get("server") or tech.get("frontend") or tech.get("system")
                or tech.get("middleware") or tech.get("framework")):
            interesting.add(host)
    interesting |= {h for h, ports in port_map.items() if ports}
    return interesting


def env_first_sort(hosts: Iterable[str]) -> list[str]:
    """环境类资产（staging/e2e/pre-/uat/integration）排序优先。"""
    return sorted(hosts, key=lambda h: (
        0 if any(k in h.lower() for k in _ENV_KEYS) else 1, h))
