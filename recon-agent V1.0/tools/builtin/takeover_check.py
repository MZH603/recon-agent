"""子域名接管检测（L1 只读：CNAME 悬空 + 第三方托管"未部署"特征页匹配）。"""
from __future__ import annotations

import asyncio
from platforms.sync_worker import run_sync
import re

from pydantic import BaseModel, Field

from security.stealth import StealthRateLimiter, random_user_agent
from tools.base import BaseTool, ToolResult
from tools.builtin.dns_query import DNSParams, DNSQueryTool
from utils.config import Settings, get_settings

# (第三方托管后缀, "未部署"特征正则, 提供商)——全部为公开常识特征页
TAKEOVER_SIGNATURES: tuple[tuple[str, str, str], ...] = (
    ("github.io", r"there isn'?t a github pages site here", "GitHub Pages"),
    ("herokuapp.com", r"no such app", "Heroku"),
    ("s3.amazonaws.com", r"the specified bucket does not exist|nosuchbucket", "AWS S3"),
    ("cloudfront.net", r"the request could not be satisfied", "CloudFront"),
    ("azurewebsites.net", r"404 web site not found", "Azure Web Apps"),
    ("bitbucket.io", r"repository not found", "Bitbucket"),
    ("ghost.io", r"the thing you were looking for is no longer here", "Ghost(Pro)"),
    ("wordpress.com", r"do you want to register", "WordPress.com"),
    ("netlify.app", r"not found - request id", "Netlify"),
    ("vercel.app", r"the deployment could not be found|deploy_not_found", "Vercel"),
    ("readme.io", r"project doesnt exist… yet|dont exist", "Readme.io"),
)


def match_takeover(body: str) -> str | None:
    """纯函数：响应体匹配接管特征，返回提供商名或 None（便于离线测试）。"""
    for _, marker, provider in TAKEOVER_SIGNATURES:
        if re.search(marker, body, re.I):
            return provider
    return None


_IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def cname_targets(records: list[dict]) -> list[str]:
    """从 CNAME 查询应答中取别名目标（纯函数，便于离线测试）。

    DoH 应答会连同别名目标的 A/AAAA 记录一并返回：只认 CNAME（type=5）；
    应答缺少类型字段时排除 IPv4 字面量，防止把地址当成别名。
    """
    typed = [
        str(r.get("data", "")).rstrip(".").lower() for r in records
        if r.get("data") and r.get("type") in (5, "5", "CNAME")
    ]
    if typed:
        return typed
    return [
        str(r.get("data", "")).rstrip(".").lower() for r in records
        if r.get("data") and not _IPV4_RE.match(str(r.get("data")))
    ]


class TakeoverParams(BaseModel):
    """接管检测参数（单主机）。"""

    target: str = Field(..., pattern=r"^[\w\.\-]+$")


class TakeoverCheckTool(BaseTool):
    """悬空 CNAME 接管检测（L1）：DNS 查询 + 单次只读 GET，无利用行为。"""

    name = "takeover_check"
    description = "子域名接管候选检测：CNAME 悬空 + 托管商特征页（只读，L1；CNAME 未能查询时标未验证）"
    risk_level = "低"
    min_level = 1  # v1.1: L0 已并入 L1（基础侦察）
    params_model = TakeoverParams

    def __init__(self, settings: Settings | None = None, delay_range: tuple[float, float] | None = None) -> None:
        self._settings = settings or get_settings()
        self._limiter = StealthRateLimiter(
            delay_range or self._settings.PASSIVE_DELAY_RANGE, self._settings.MAX_CONCURRENCY
        )

    async def run(self, params: BaseModel) -> ToolResult:
        """CNAME → 第三方托管后缀 → 特征页匹配；确实查到「无 CNAME」才是无接管面。

        HARD（规则 4：结论必须来自工具真实返回）：CNAME 查询失败（域名未解析等）
        或应答并非 CNAME 类型时，CNAME 实际未被查询，返回「未验证」而非阴性——
        未解析死域正是悬挂 CNAME 接管的高发场景。
        """
        assert isinstance(params, TakeoverParams)
        dns = DNSQueryTool(self._settings)
        result = await dns.run(DNSParams(target=params.target, rtype="CNAME"))
        data = result.data or {}
        if not (result.success and data.get("rtype") == "CNAME"):
            return self._unverified(params.target, result)
        # 降级查询（经备用解析器）的结论同样有效，但置信度随之下调
        certain = 0.6 if result.degraded else 0.9
        cnames = cname_targets(data.get("records", []))
        if not cnames:
            return ToolResult(
                name=self.name, success=True, degraded=result.degraded,
                data={"host": params.target, "vulnerable": False, "note": "无 CNAME 记录，无接管面"},
                evidence=[f"DNS CNAME 查询: {params.target} 无别名"], confidence=certain,
            )
        third_party = [
            c for c in cnames
            if any(c.endswith(suffix) for suffix, _, _ in TAKEOVER_SIGNATURES)
        ]
        if not third_party:
            return ToolResult(
                name=self.name, success=True, degraded=result.degraded,
                data={"host": params.target, "vulnerable": False, "cname": cnames[0],
                      "note": f"CNAME 指向自管/未识别主机: {', '.join(cnames[:3])}"},
                evidence=[f"CNAME: {', '.join(cnames[:3])}"],
                confidence=0.6 if result.degraded else 0.8,
            )
        cname = third_party[0]
        provider, body_hit = await self._probe(cname)
        vulnerable = provider is not None
        return ToolResult(
            name=self.name,
            success=True,
            degraded=result.degraded,
            data={"host": params.target, "cname": cname, "provider": provider or "未知",
                  "vulnerable": vulnerable,
                  "note": "悬空接管候选：CNAME 指向可认领的第三方托管" if vulnerable
                          else "CNAME 指向第三方托管但页面未匹配未部署特征"},
            evidence=[f"CNAME {params.target} → {cname}（{provider or '第三方'}）",
                      f"特征页匹配: {'命中' if body_hit else '未命中'}"],
            confidence=0.8 if vulnerable else 0.6,
        )

    @staticmethod
    def _unverified(host: str, result: ToolResult) -> ToolResult:
        """CNAME 未能查询：接管面未验证，不下阴性结论。

        只有解析器明确返回 NXDOMAIN（error_code=dns_nxdomain）才称「未解析死域」；
        解析器不可达或应答非 CNAME 类型时域名本身可能完全正常，不得误称死域。
        """
        dead = result.error_code == "dns_nxdomain"
        reason = (result.error if dead else
                  result.error or str((result.data or {}).get("note") or ""))[:160]
        return ToolResult(
            name="takeover_check", success=True, degraded=True,
            data={"host": host, "vulnerable": None,
                  "note": ("域名未解析（死域）：CNAME 无从查询，悬挂接管风险未验证，"
                           "需查历史 CNAME 后人工复核" if dead else
                           "CNAME 未确认：DNS 查询失败（解析器不可用）或应答非 CNAME 类型，接管面未验证"),
                  "reason": reason},
            evidence=[f"DNS CNAME 查询: {host} 未取得有效应答"
                      + ("（域名未解析）" if dead else "（查询失败/应答非 CNAME）")],
            confidence=0.2,
        )

    async def _probe(self, cname: str) -> tuple[str | None, bool]:
        """对 CNAME 目标各做一次只读 GET（https→http 兜底），匹配特征页。"""
        for scheme in ("https", "http"):
            async with self._limiter.slot():
                try:
                    body = await run_sync(self._get, f"{scheme}://{cname}/")
                except (OSError, ValueError):
                    body = ""
                if body:
                    return match_takeover(body), True
        return None, False

    @staticmethod
    def _get(url: str) -> str:
        return http_get_text(url, get_settings().CONNECT_TIMEOUT, max_bytes=50_000)
