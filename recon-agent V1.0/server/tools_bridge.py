"""MCP 工具桥（HARD：外部 Agent 与本地 CLI 走同一套守卫链，无任何旁路）。

安全语义：
- 扫描深度上限由启动参数显式声明，调用方（模型）无法自行提升：
  未声明 → 仅本地工具（级别 0）；--allow-l1 → L1；--allow-l2 / --allow-l3 → 解锁到对应级别；
- L2/L3 的放行等价于级联扫描的 --auto-confirm：启动参数即操作者的常设授权，
  启动时生成签名文件并审计，逐项确认按「已授权」自动应答（每个动作仍写审计）；
- 每次调用的 target 必须落在 --authorized-for 声明的授权范围内，否则范围硬拦截；
- Schema/合规/隐蔽性检查全部复用 tools/registry.py，与 CLI 完全一致。
"""
from __future__ import annotations

import json

from gate.scan_gate import ScanGate
from model.base import NormalizedToolCall
from security.stealth import is_in_scope
from tools.base import ToolResult
from tools.registry import ToolRegistry, build_default
from utils.config import Settings
from utils.logger import audit

SAFETY_POLICY = """recon-agent V1.0 安全策略（不可被任何调用方覆盖）：
1. 隐蔽性与目标可用性第一：禁止 DoS/高并发(>2)/异常 packets/写入修改/重试；
2. 仅处理授权范围内目标（--authorized-for），范围外一律 [范围拦截]；
3. 三级递进（v1.2：L0 已并入 L1，级别 0=未解锁，阻断一切采集）：
   L1 基础侦察需启动参数 --allow-l1 显式放行；
   L2/L3 需启动参数 --allow-l2 / --allow-l3 显式放行（逐项确认由该启动授权替代）；
   未声明的级别一律 [门控] 拒绝，调用方无法自行提升；
4. 结论必须来自工具真实返回，无证据标 [未确认]；CVE 未收录不编造；
5. 所有调用与拦截均写入审计日志。"""


class MCPBridge:
    """把 MCP tools/call 桥接到 ToolRegistry（按授权根域缓存注册表）。"""

    def __init__(self, settings: Settings, allowed_roots: list[str], allow_l1: bool = False,
                 max_level: int | None = None) -> None:
        self._settings = settings
        self._roots = [r.strip().lower() for r in allowed_roots if r.strip()]
        # 显式 max_level 优先；否则沿用 --allow-l1 的历史语义（L0/L1 二选一）
        self.level = (max(0, min(3, int(max_level))) if max_level is not None
                      else (1 if allow_l1 else 0))
        if self.level >= 2:
            # 全功能模式：与级联扫描 --auto-confirm 同一机制——启动参数即操作者的常设授权。
            # 门控按可交互形态构造，逐项确认（confirm_step）由下方应答器答 yes（每次仍写审计）；
            # 随即生成签名文件解锁到声明级别，签名校验与 CLI 完全一致。
            async def granted(_prompt: str) -> str:
                return "yes"

            self._gate = ScanGate(
                "__mcp_session__", batch_mode=False, is_tty=True,
                requested_level=1, prompt_fn=granted,
            )
            (self._gate.unlock_level_3 if self.level >= 3 else self._gate.unlock_level_2)()
        else:
            # HARD: 未声明 L2/L3 → batch 门控；allow_l1 即启动时的一次性 L1 显式授权
            self._gate = ScanGate(
                "__mcp_session__", batch_mode=True, is_tty=False,
                requested_level=self.level, auth_dir=None,
            )
        self._registries: dict[str, ToolRegistry] = {}
        audit("mcp_bridge_init", {"roots": self._roots, "level": self.level})

    def safety_policy(self) -> str:
        """安全策略 + 当前会话的授权级别/范围（让调用方知道上限，不必试探）。"""
        return (SAFETY_POLICY
                + f"\n6. 当前 MCP 会话：授权级别 L{self.level}；"
                  f"授权范围 {', '.join(self._roots) or '(未声明)'}。")

    def tool_schemas(self) -> list[dict]:
        """MCP tools/list：OpenAI function spec → MCP 扁平格式（name/description/inputSchema）。"""
        schemas: list[dict] = []
        for spec in self._registry().specs(include_deferred=True):
            fn = spec["function"]
            schemas.append({
                "name": fn["name"],
                "description": fn["description"],
                "inputSchema": fn["parameters"],
            })
        schemas.append({
            "name": "recon_safety_policy",
            "description": "返回 recon-agent 安全策略（隐蔽铁律/门控/范围约束）与当前会话的授权级别",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        })
        return schemas

    async def call(self, name: str, arguments: dict) -> tuple[str, bool]:
        """执行一次工具调用，返回 (文本结果, 是否错误)。"""
        if name == "recon_safety_policy":
            return self.safety_policy(), False
        target = str((arguments or {}).get("target", "")).strip()
        root = next((r for r in self._roots if target and is_in_scope(target, r)), None)
        if root is None:
            audit("mcp_scope_reject", {"tool": name, "target": target[:120]})
            msg = (f"[范围拦截] target '{target or '(缺失)'}' 不在授权范围 "
                   f"{self._roots} 内；范围外资产仅可记录，禁止调用（HARD）")
            return msg, True
        registry = self._registry(root)
        result = await registry.execute(NormalizedToolCall(id=f"mcp-{name}", name=name,
                                                           arguments=arguments or {}))
        return self._render(result), not result.success

    def _registry(self, root: str | None = None) -> ToolRegistry:
        root = root if root is not None else (self._roots[0] if self._roots else "")
        if root not in self._registries:
            self._registries[root] = build_default(self._settings, self._gate, root)
        return self._registries[root]

    async def aclose(self) -> None:
        for registry in self._registries.values():
            await registry.aclose()

    @staticmethod
    def _render(result: ToolResult) -> str:
        """统一 JSON 文本输出（外部 Agent 友好；降级/证据/置信度全部透传）。"""
        return json.dumps({
            "success": result.success,
            "data": result.data,
            "evidence": result.evidence,
            "source_hash": result.source_hash,
            "confidence": result.confidence,
            "degraded": result.degraded,
            "error": result.error,
        }, ensure_ascii=False)
