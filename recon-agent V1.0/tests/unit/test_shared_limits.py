"""多 agent 共享限流层测试：主机闸门序列化 / 共享熔断可见性 / 请求槽 / 豁免清单。

HARD 语义验证：同一主机任意时刻至多一个闸门持有者（目标侧合并速率不翻倍），
不同主机互不阻塞（主机级并行）。
"""
import asyncio

from security.shared_limits import (THIRD_PARTY_ONLY_TOOLS, get_shared_controller,
                                    host_gate)
from security.stealth import host_request_semaphore
from utils.config import Settings


def test_host_gate_normalizes_target_and_shares_lock():
    """同主机不同写法（scheme/端口/大小写）共享同一把闸门；异主机不同闸门。"""

    async def main():
        a = host_gate("https://Target.Example.com:443/")
        b = host_gate("target.example.com")
        c = host_gate("other.example.com")
        assert a is b
        assert a is not c

    asyncio.run(main())


def test_host_gate_serializes_same_host_only():
    """同一主机串行（并发持闸者=1）；不同主机并行（并发持闸者=任务数）。"""

    async def main():
        stats = {"n": 0, "max": 0}

        async def touch(host: str) -> None:
            async with host_gate(host):
                stats["n"] += 1
                stats["max"] = max(stats["max"], stats["n"])
                await asyncio.sleep(0.01)
                stats["n"] -= 1

        await asyncio.gather(*(touch("same.example.com") for _ in range(3)))
        assert stats["max"] == 1, "同一主机必须严格串行（HARD）"

        stats.update(n=0, max=0)
        await asyncio.gather(*(touch(f"h{i}.example.com") for i in range(3)))
        assert stats["max"] == 3, "不同主机应并行（主机级并行收益）"

    asyncio.run(main())


def test_shared_controller_visible_across_tools():
    """共享扰动控制器：同主机单实例；熔断状态跨工具/跨 agent 可见。"""

    async def main():
        s = Settings()
        c1 = get_shared_controller("example.com", s)
        c2 = get_shared_controller("EXAMPLE.com.", s)  # 归一化同键 → 同实例
        assert c1 is c2
        c1.observe(503, elapsed_ms=10.0)  # 阻断信号 → 非 calm 状态
        assert c2.state != "calm"
        assert c2.requests == 1
        # 连续阻断达阈值 → 熔断对所有获取者可见
        for _ in range(Settings().L3_BLOCK_SUSPEND_THRESHOLD):
            c1.observe(503, elapsed_ms=10.0)
        assert c2.is_suspended()

    asyncio.run(main())


def test_registry_isolated_per_event_loop():
    """注册表按事件循环隔离（pytest 多测试互不串扰；生产单扫描单 loop 共享）。"""
    keep: list = []

    async def grab() -> None:
        keep.append(get_shared_controller("iso.example.com", Settings()))

    asyncio.run(grab())
    asyncio.run(grab())
    assert keep[0] is not keep[1], "不同事件循环必须各起一套注册表（隔离）"


def test_host_request_semaphore_scopes_per_host():
    """每主机请求槽：同主机共享（并发上限保持），异主机互不耦合。"""

    async def main():
        s1 = host_request_semaphore("a.example.com", 2)
        s2 = host_request_semaphore("A.example.com", 1)  # 归一化同键
        s3 = host_request_semaphore("b.example.com", 1)
        assert s1 is s2 and s1 is not s3
        assert s1._value == 2  # 首次构建的并发上限生效

    asyncio.run(main())


def test_third_party_only_tools_exemption_list():
    """豁免清单语义审核：仅零目标接触工具在列；任何触碰目标主机的工具不得豁免。"""
    assert "reverse_dns" in THIRD_PARTY_ONLY_TOOLS      # DoH 公共解析器
    assert "cloud_enum" in THIRD_PARTY_ONLY_TOOLS       # 云厂商 API
    assert "wayback_urls" in THIRD_PARTY_ONLY_TOOLS     # web.archive.org
    # 触碰目标的工具不得豁免（宁可串行，不可多路并发打同一主机）
    for must_gate in ("deep_fingerprint", "dir_enum", "dir_enum_deep", "nmap_scan",
                      "service_banner", "vhost_scan", "surface_check", "param_mining",
                      "takeover_check", "dns_enum"):
        assert must_gate not in THIRD_PARTY_ONLY_TOOLS
