"""多 Agent 并发共享限流层（v1.2 编排架构的安全底座，HARD 语义不放宽）。

背景：StealthRateLimiter / DisturbanceController 此前为每实例、每次工具运行新建——
单 agent 串行语义下正确；多 agent 并发后两个旧问题暴露：
- 两个工具同时触碰同一主机 → 目标侧合并速率翻倍（违反"每主机严格串行"HARD）；
- agent A 触发的熔断/退避/冷却对 agent B 不可见（"熔断即停"失效）。

本模块提供进程内共享原语（按事件循环隔离，pytest 多 loop / 多次 asyncio.run 互不串扰）：
- host_gate(host)：每主机一把工具粒度闸门（ToolRegistry.execute 持有）——
  任意时刻同一主机至多一个工具调用在执行；不同主机并行、同主机严格串行；
- get_shared_controller(host, settings)：每主机共享 DisturbanceController——
  熔断/退避/冷却状态跨工具、跨 agent 全局可见；
- THIRD_PARTY_ONLY_TOOLS：零目标接触工具豁免清单（只访问第三方 API/公共解析器，
  不占目标主机闸门）。

每主机请求槽信号量见 security.stealth.host_request_semaphore（StealthRateLimiter
多 agent 模式使用），避免实例级信号量把不同主机的调用错误串行化。
"""
from __future__ import annotations

import asyncio
import weakref

from security.disturbance import DisturbanceController
from security.stealth import normalize_host

# 零目标接触工具（HARD 豁免清单：只打第三方 API/公共解析器，对目标基础设施零请求）。
# 语义审核：takeover_check/dns_enum/fingerprint 类虽含第三方成分，但对范围内主机
# 有直接 HTTP/DNS 接触，不在豁免之列（宁可串行，不可多路并发打同一主机）。
THIRD_PARTY_ONLY_TOOLS = frozenset({
    "reverse_dns",        # DoH 公共解析器 PTR 反查
    "cloud_enum",         # 云厂商对象存储 API（OSS/S3/COS/…）
    "dork_search",        # 搜索引擎 dorking
    "org_intel",          # 企业信息/ICP/ASN API
    "code_leak_search",   # GitHub/Gitee 代码搜索
    "datasource_query",   # 威胁情报平台聚合查询
    "wayback_urls",       # web.archive.org 历史端点
    "passive_dns",        # 被动 DNS 记录 API
})

# 注册表按事件循环对象隔离（弱引用：loop 结束即自动清理，且避免 id 复用串档）。
# 生产语义：同一扫描（同一 loop）内所有 agent 共享；新扫描新 loop 全新起算
# （对齐 DisturbanceController「suspended 仅可由新会话重置」契约）。
_host_gates: "weakref.WeakKeyDictionary" = weakref.WeakKeyDictionary()
_controllers: "weakref.WeakKeyDictionary" = weakref.WeakKeyDictionary()


def _loop_store(registry: "weakref.WeakKeyDictionary") -> dict:
    """当前事件循环的共享注册表分片（asyncio 单线程下无竞态）。"""
    loop = asyncio.get_running_loop()
    try:
        return registry[loop]
    except KeyError:
        store: dict = {}
        registry[loop] = store
        return store


def _host_key(host: str) -> str:
    return normalize_host(host).lower().rstrip(".")


def host_gate(host: str) -> asyncio.Lock:
    """每主机一把工具粒度串行闸门（同一事件循环内所有 agent 共享）。

    ToolRegistry.execute 在执行任一非豁免工具前持锁——两个 agent 永远不会
    同时对同一主机执行工具调用（HARD：目标侧合并速率 = 单 agent 速率）。
    """
    return _loop_store(_host_gates).setdefault(_host_key(host), asyncio.Lock())


def get_shared_controller(host: str, settings) -> DisturbanceController:
    """每主机共享扰动控制器（熔断/退避/冷却状态跨工具跨 agent 可见）。

    首次调用以传入 settings 构建实例，后续同主机调用返回同一实例
    （首次配置生效；多 agent 共享同一目标的耐受度画像）。
    """
    store = _loop_store(_controllers)
    key = _host_key(host)
    ctrl = store.get(key)
    if ctrl is None:
        ctrl = DisturbanceController(key, settings)
        store[key] = ctrl
    return ctrl


def reset_shared_limits() -> None:
    """清空全部共享注册表（测试隔离用；生产运行期不得调用）。"""
    _host_gates.clear()
    _controllers.clear()
