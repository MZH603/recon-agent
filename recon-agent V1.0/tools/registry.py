"""工具注册表 + 执行守卫（HARD：Schema 校验→合规→范围→门控→隐蔽修正，五道检查全在代码层）。

v1.2 多 agent：execute 尾段增加并发收口——全局 inflight 槽 + 每主机工具粒度闸门
（security.shared_limits）。并发只来自"不同主机并行"；同一主机任意两个工具调用
不重叠，目标侧合并速率与单 agent 串行一致。零目标接触工具不占主机闸门。
"""
from __future__ import annotations

import asyncio

from pydantic import ValidationError

from gate.scan_gate import ScanGate
from model.base import NormalizedToolCall
from security.shared_limits import THIRD_PARTY_ONLY_TOOLS, host_gate
from security.stealth import allowed_target, is_in_scope
from tools.base import BaseTool, ToolResult
from tools.builtin.dns_query import DNSQueryTool
from tools.builtin.fingerprint import FingerprintTool
from tools.builtin.port_scan import BuiltinPortScan
from tools.builtin.deep_fingerprint import DeepFingerprintTool
from tools.builtin.dir_enum import DirEnumTool
from tools.builtin.httpx_tool import HttpxProbeTool
from tools.builtin.nmap_tool import NmapTool
from tools.builtin.script_probe import ScriptProbeTool
from tools.builtin.subdomain_enum import SubdomainEnumTool
from tools.builtin.system_scan import SystemScanTool
from tools.builtin.takeover_check import TakeoverCheckTool
from tools.builtin.wayback_urls import WaybackTool
from tools.builtin.datasource_query import DataSourceQueryTool
from tools.builtin.web_crawler import WebCrawlerTool
from utils.config import Settings
from utils.logger import audit


class ToolRegistry:
    """工具注册与统一执行入口：Agent/CLI 只经此调用工具，保证约束不可绕过。"""

    def __init__(self, settings: Settings, gate: ScanGate, main_target: str) -> None:
        self._settings = settings
        self._gate = gate
        self.main_target = main_target
        self._tools: dict[str, BaseTool] = {}
        self._selected: set[str] = set()
        self._closed = False
        self._inflight = asyncio.Semaphore(
            max(1, int(getattr(settings, "MULTI_AGENT_MAX_INFLIGHT", 4))))
        from tools.runtime.execution_wait import ToolWaiter
        self.waiter = ToolWaiter(settings)

    def register(self, tool: BaseTool, *, replace: bool = True) -> None:
        """注册工具（同名覆盖，便于测试注入替身）。"""
        reserved = {'ask_user', 'update_plan', 'finish_task', 'recon_safety_policy'}
        if not replace and (tool.name in self._tools or tool.name in reserved):
            raise ValueError(f"Tool name collision: {tool.name}")
        self._tools[tool.name] = tool

    def get(self, name: str) -> BaseTool | None:
        return self._tools.get(name)

    def names(self) -> list[str]:
        return list(self._tools)

    def bind_session(self, session_id: str) -> None:
        """Bind only native workspace stores before their first operation."""
        from tools.runtime.workspace import WorkspaceTool
        for tool in self._tools.values():
            if isinstance(tool, WorkspaceTool):
                if tool.store.used and tool.store.session_id != session_id:
                    raise ValueError('Workspace registry already belongs to another session')
                tool.store.session_id = session_id

    def briefs(self) -> list[str]:
        """渐进式披露：先只给一行简介。"""
        return [t.brief() for t in self._tools.values()]

    def specs(self, *, include_deferred: bool = False) -> list[dict]:
        """Expose selected schemas; visibility never grants execution permission."""
        return [t.to_openai_spec() for t in self._tools.values()
                if include_deferred or not getattr(t, 'deferred', False) or t.name in self._selected]

    @property
    def selected_tool_names(self) -> list[str]:
        return sorted(self._selected)

    def select_tools(self, names: list[str]) -> None:
        self._selected = {name for name in names if name in self._tools
                          and getattr(self._tools[name], 'deferred', False)}

    async def aclose(self) -> None:
        """Close connector owners once, including during cancellation/failure."""
        if self._closed:
            return
        self._closed = True
        await self.waiter.close()
        import asyncio
        closing = set()
        for tool in self._tools.values():
            close = getattr(tool, 'aclose', None)
            if close is not None:
                closing.add(asyncio.create_task(close()))
        errors = []
        if closing:
            done, pending = await asyncio.wait(closing, timeout=self._settings.TOOL_CLEANUP_SECONDS)
            for task in done:
                if not task.cancelled() and task.exception(): errors.append(task.exception())
            for task in pending:
                task.cancel()
                self.waiter._retain(task, 'connector-cleanup', None, self.main_target)
        if errors:
            raise errors[0]

    async def execute(self, call: NormalizedToolCall, *, on_progress=None, execution_id=None) -> ToolResult:
        """执行一次工具调用的完整守卫链（HARD：任一检查失败立即返回错误结果）。"""
        tool = self._tools.get(call.name)
        if tool is None:
            return ToolResult.err(call.name, f"未知工具 {call.name}，可用: {', '.join(self._tools)}")
        clean_args = {k: v for k, v in call.arguments.items() if not k.startswith("_")}
        try:
            params = tool.params_model.model_validate(clean_args)
        except ValidationError as exc:
            # HARD: Schema 校验失败回填具体字段错误，由上层 LLM 修正重试
            return ToolResult.err(tool.name, f"参数校验失败: {exc.errors()[:3]}")

        ok, reason = allowed_target(params.target, self._settings)
        if not ok:
            audit("compliance_reject", {"tool": tool.name, "target": params.target, "reason": reason})
            return ToolResult.err(tool.name, f"[合规拦截] {reason}")

        if not is_in_scope(params.target, self.main_target):
            audit("scope_reject", {"tool": tool.name, "target": params.target})
            # HARD: 范围硬拦截——关联资产仅记录，任何级别都不得主动扫描
            return ToolResult.err(tool.name, "[范围拦截] 目标超出授权范围，仅可记录为范围外候选，禁止扫描")

        # local_only（本地会话工具，零目标/零外部接触）：未解锁时仍可用；
        # 其余工具 HARD：min_level > 当前级别 → 请求门控升级
        if not getattr(tool, "local_only", False) \
                and tool.min_level > self._gate.current_level():
            granted = await self._request_upgrade(tool)
            if not granted:
                return ToolResult.err(
                    tool.name,
                    f"[门控] 当前级别 L{self._gate.current_level()} 不足（需 L{tool.min_level}），保持被动模式",
                )

        if tool.min_level in (2, 3) and self._settings.GATE_PER_STEP_CONFIRM:
            confirmed = await self._gate.confirm_step(
                action=tool.name,
                command=f"{tool.name} {params.target}",
                risk=tool.risk_level,
                level=tool.min_level,
                tier=getattr(params, "tier1", 0) or getattr(params, "scan_tier", 0),
            )
            if not confirmed:
                return ToolResult.err(tool.name, "[门控] 用户未确认该动作，已跳过")

        try:
            if tool.name in THIRD_PARTY_ONLY_TOOLS:
                # 零目标接触工具（第三方 API/公共解析器）：不占目标主机闸门，仅占全局 inflight
                async with self._inflight:
                    result = await self.waiter.run(tool, params, execution_id or call.id, on_progress)
            else:
                # HARD：每主机工具粒度串行——不同主机并行；同一主机任意两个工具调用不重叠
                async with host_gate(params.target):
                    async with self._inflight:
                        result = await self.waiter.run(tool, params, execution_id or call.id, on_progress)
            from tools.runtime.result_payload import ResultPayloads
            return ToolResult.model_validate(ResultPayloads(self._settings).prepare(result.model_dump(mode='json'), params.target))
        except Exception as exc:  # noqa: BLE001 —— 任何异常收敛为显式失败（HARD）
            audit("tool_exception", {"tool": tool.name, "error": str(exc)[:300]})
            return ToolResult.err(tool.name, f"工具执行异常: {exc}")

    async def _request_upgrade(self, tool: BaseTool) -> bool:
        """按工具最低级别请求门控升级（L1 一次确认；L2/L3 交由三级门控流程）。"""
        if tool.min_level in (2, 3):
            return self._gate.current_level() >= tool.min_level  # HARD: 必须先走三级门控解锁
        purpose = f"运行 {tool.name}（{tool.description}）"
        return await self._gate.request_level_1(purpose)


def build_default(settings: Settings, gate: ScanGate, main_target: str, *, session_id=None) -> ToolRegistry:
    """构建内置工具及用户显式配置启用的集成工具。"""
    registry = ToolRegistry(settings, gate, main_target)
    registry.register(DNSQueryTool(settings))
    registry.register(SubdomainEnumTool(settings))  # L1：子域枚举+递归拓线
    registry.register(FingerprintTool(settings))
    registry.register(HttpxProbeTool(settings))
    registry.register(NmapTool(settings))
    registry.register(BuiltinPortScan(settings))
    registry.register(DirEnumTool(settings))      # L2：三级门控 + 逐项确认
    registry.register(ScriptProbeTool(settings))  # L2：三层沙箱
    registry.register(DeepFingerprintTool(settings))  # L2：WhatWeb 式深度指纹
    registry.register(TakeoverCheckTool(settings))  # L1：子域接管候选
    registry.register(WaybackTool(settings))        # L1：历史端点
    registry.register(SystemScanTool(settings))     # L2：系统安全工具网关
    registry.register(DataSourceQueryTool(settings))  # L1：外部威胁情报数据源聚合查询
    registry.register(WebCrawlerTool(settings))     # L2：Headless Chrome 爬虫
    # ---- 情报扩容（L1 被动段：第三方平台，零目标基础设施接触）----
    from tools.builtin.code_leak_search import CodeLeakSearchTool
    from tools.builtin.org_intel import OrgIntelTool
    from tools.builtin.dork_search import DorkSearchTool
    registry.register(CodeLeakSearchTool(settings))  # L1：GitHub/Gitee 代码泄漏（脱敏）
    registry.register(OrgIntelTool(settings))        # L1：邮箱/ICP/ASN/企业关联
    registry.register(DorkSearchTool(settings))      # L1：搜索引擎 dorking
    # ---- L3：自适应低扰动主动侦察（min_level=3，三级门控 + 逐项确认）----
    from tools.builtin.nmap_tool import NmapL3Tool
    from tools.builtin.dns_enum import DnsEnumTool
    from tools.builtin.service_banner import ServiceBannerTool
    from tools.builtin.vhost_scan import VhostScanTool
    from tools.builtin.origin_hunt import OriginHuntTool
    from tools.builtin.cloud_enum import CloudEnumTool
    from tools.builtin.dir_enum_deep import DirEnumDeepTool
    from tools.builtin.api_doc_probe import ApiDocProbeTool
    from tools.builtin.reverse_dns import ReverseDnsTool
    from tools.builtin.alive_os_probe import AliveOsProbeTool
    from tools.builtin.topology_trace import TopologyTraceTool
    from tools.builtin.param_mining import ParamMiningTool
    from tools.builtin.surface_check import SurfaceCheckTool
    registry.register(NmapL3Tool(settings))         # L3 tier1：SYN/UDP/version/OS（低强度白名单）
    registry.register(DnsEnumTool(settings))        # L3：AXFR/泛解析/字典/置换
    registry.register(ServiceBannerTool(settings))  # L3 tier0：banner 服务识别
    registry.register(VhostScanTool(settings))      # L3：Host 轮换差分
    registry.register(OriginHuntTool(settings))     # L3：CDN 判定/源站候选（只记录）
    registry.register(CloudEnumTool(settings))      # L3：云存储 bucket 分类（OSS/S3/COS/Azure/GCS/OBS）
    registry.register(DirEnumDeepTool(settings))    # L3：软404基线/403绕过/递归/sitemap 收割
    registry.register(ApiDocProbeTool(settings))    # L3：swagger/knife4j/druid 未授权面
    registry.register(ReverseDnsTool(settings))     # L3：PTR 反查（DoH 公共解析器，零目标接触）
    registry.register(AliveOsProbeTool(settings))   # L3：ICMP 存活 + TTL OS 启发式（仅授权主机）
    registry.register(TopologyTraceTool(settings))  # L3：路由追踪（tracert/traceroute/tracepath）
    registry.register(ParamMiningTool(settings))    # L3：arjun 式参数挖掘（反射+差分）
    registry.register(SurfaceCheckTool(settings))   # L3：初步脆弱面（安全头/TLS/CORS，单请求级）
    # ---- L2：模板化验证（v1.2 补齐 docs/architecture.md 宣称的模板验证引擎）----
    from tools.builtin.template_verify import TemplateVerifyTool
    registry.register(TemplateVerifyTool(settings))  # L2：单请求只读模板匹配（status/word/regex）
    from tools.builtin.api_recon import ApiReconTool
    from tools.adapters.custom import build_custom_tools
    from tools.adapters.mcp_tools import build_mcp_tools
    from tools.adapters.scanners import build_scanner_tools
    from tools.adapters.search import build_search_tools
    from tools.adapters.proxy import build_proxy_tools
    from tools.runtime.evidence_tools import build_evidence_tools
    from tools.runtime.catalog import ToolCatalogTool
    from tools.runtime.knowledge import build_knowledge_tools
    from tools.runtime.workspace import build_workspace_tools

    registry.register(ApiReconTool(settings), replace=False)
    registry.register(ToolCatalogTool(registry), replace=False)
    integrations = [
        *build_evidence_tools(settings),
        *build_custom_tools(settings),
        *build_mcp_tools(settings, main_target),
        *build_scanner_tools(settings),
        *build_search_tools(settings),
        *build_proxy_tools(settings),
        *build_knowledge_tools(settings),
        *build_workspace_tools(settings, session_id),
    ]
    for tool in integrations:
        registry.register(tool, replace=False)
    return registry
