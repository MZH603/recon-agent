"""模板化验证引擎（v1.2：Goby/Nuclei 式单请求只读匹配，补齐 docs/architecture.md 宣称能力）。

HARD 约束（与项目红线对齐）：
- 仅 GET/HEAD；每模板对每目标至多 2 次请求（https 连接层失败允许 1 次 http 回退）；
- 零 payload 注入、零爆破、零登录尝试；匹配器只读判定（status/word/regex）；
- 模板仅接受白名单目录 tools/data/templates/*.yaml（不接受任意路径/上传模板）；
- 全部匹配器命中才判 candidate；结果是"待复核候选"，定级与利用交人工或
  vuln-verify（与 surface_check 同语义）；
- L2 门控 + 逐项确认；扰动控制器按主机共享（熔断即停）。
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field, field_validator

from security.disturbance import DisturbanceSuspendedError
from security.shared_limits import get_shared_controller
from tools.base import BaseTool, ToolResult
from tools.builtin.webfetch import http_get
from platforms.sync_worker import run_sync
from utils.config import Settings, get_settings

TEMPLATE_DIR = Path(__file__).resolve().parent.parent / "data" / "templates"
_SEVERITIES = ("info", "low", "medium", "high")


class MatcherSpec(BaseModel):
    """单条匹配器（status/word/regex；多条匹配器之间 AND）。"""
    type: Literal["status", "word", "regex"]
    status: int | None = Field(None, ge=100, le=599)
    part: Literal["body", "headers"] = "body"
    words: list[str] = Field(default_factory=list)
    condition: Literal["and", "or"] = "and"
    pattern: str = ""

    @field_validator("words")
    @classmethod
    def _cap_words(cls, v):
        return [w[:120] for w in v[:8]]


class TemplateSpec(BaseModel):
    """验证模板（严格结构：id/name/severity/method/path/matchers）。"""
    id: str = Field(..., pattern=r"^[a-z0-9][a-z0-9\-_]{1,63}$")
    name: str
    severity: Literal["info", "low", "medium", "high"]
    method: Literal["GET", "HEAD"] = "GET"
    path: str = Field(..., pattern=r"^/[\w\./\-\{\}%~]*$")
    matchers: list[MatcherSpec] = Field(..., min_length=1, max_length=5)
    description: str = ""

    @field_validator("path")
    @classmethod
    def _no_query(cls, v):
        # HARD：模板路径不允许查询串/锚点（防模板夹带参数注入面）
        if "?" in v or "#" in v:
            raise ValueError("模板 path 不允许包含 ? 或 #（单请求只读匹配）")
        return v


class TemplateVerifyParams(BaseModel):
    """模板验证参数：目标 + 模板 id（或模板文件名去后缀）。"""
    target: str = Field(..., pattern=r"^[\w\.\-/:]+$")
    template: str = Field(..., min_length=2, max_length=64,
                          pattern=r"^[a-z0-9][a-z0-9\-_]*$")
    follow_redirects: bool = False


def load_templates(directory: Path = TEMPLATE_DIR) -> tuple[dict[str, TemplateSpec], dict[str, str]]:
    """加载白名单目录全部模板（结构校验失败的文件显式跳过并记录原因）。"""
    templates: dict[str, TemplateSpec] = {}
    errors: dict[str, str] = {}
    if not directory.exists():
        return templates, errors
    for path in sorted(directory.glob("*.yaml")):
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            spec = TemplateSpec.model_validate(data)
            templates[spec.id] = spec
        except Exception as exc:  # noqa: BLE001 —— 结构非法的模板显式跳过
            errors[path.name] = str(exc)[:160]
    return templates, errors


def evaluate_matchers(matchers: list[MatcherSpec], status: int,
                      body: str, headers_text: str) -> tuple[bool, list[str]]:
    """纯函数：全部匹配器 AND 判定；返回 (是否命中, 命中说明列表)。

    连接层失败（status=0）一律不命中——失败不是发现（HARD：不把失败解释为漏洞）。
    """
    if status == 0:
        return False, []
    hits: list[str] = []
    for m in matchers:
        if m.type == "status":
            if status != (m.status or 200):
                return False, hits
            hits.append(f"status={status}")
            continue
        haystack = body if m.part == "body" else headers_text
        if m.type == "word":
            found = [w for w in m.words if w.lower() in haystack.lower()]
            ok = bool(found) if m.condition == "or" else len(found) == len(m.words)
            if not ok:
                return False, hits
            hits.append(f"word{':all' if m.condition == 'and' else ':any'}={found}")
            continue
        if m.type == "regex":
            if not m.pattern or not re.search(m.pattern, haystack[:200_000]):
                return False, hits
            hits.append(f"regex={m.pattern[:40]}")
    return True, hits


class TemplateVerifyTool(BaseTool):
    """L2 模板化验证（单请求只读匹配；结果是待复核候选，非已验证漏洞）。"""

    name = "template_verify"
    description = ("模板化验证：按白名单目录 YAML 模板做单请求 GET/HEAD 只读匹配"
                   "（status/word/regex 全命中判 candidate；无 payload，L2 逐项确认）")
    risk_level = "中"
    min_level = 2
    params_model = TemplateVerifyParams

    def __init__(self, settings: Settings | None = None) -> None:
        self._settings = settings or get_settings()
        self._disturb = None

    async def run(self, params: BaseModel) -> ToolResult:
        assert isinstance(params, TemplateVerifyParams)
        templates, errors = load_templates()
        if params.template not in templates:
            available = ", ".join(sorted(templates)) or "（目录为空）"
            bad = "; ".join(f"{k}: {v}" for k, v in list(errors.items())[:3])
            return ToolResult.err(self.name,
                                  f"模板 {params.template} 不存在或结构非法；可用: {available}"
                                  + (f"；非法模板: {bad}" if bad else ""))
        tpl = templates[params.template]
        from tools.builtin.dir_enum import split_target  # 复用同一 host:port 拆分语义
        from security.stealth import normalize_host

        host, port, _ = split_target(params.target)
        host = normalize_host(params.target)  # 剥离 scheme/端口，扰动控制按主机键共享
        netloc = f"{host}:{port}" if port else host
        self._disturb = get_shared_controller(host, self._settings)

        evidence: list[str] = [f"template={tpl.id} severity={tpl.severity} "
                               f"method={tpl.method} path={tpl.path}"]
        last_status, body, headers_text = 0, "", ""
        scheme = "https"
        try:
            for attempt_scheme in ("https", "http"):  # HARD：连接层回退仅 1 次（≤2 请求/模板）
                url = f"{attempt_scheme}://{netloc}{tpl.path}"
                async with self._disturb.slot():
                    try:
                        last_status, headers, raw_body = await run_sync(
                            http_get, url, self._settings.CONNECT_TIMEOUT,
                            params.follow_redirects, 100_000)
                    except (OSError, ValueError):
                        last_status = 0
                    body = raw_body if isinstance(raw_body, str) else str(raw_body or "")
                    headers_text = "\n".join(f"{k}: {v}" for k, v in (headers or {}).items())
                scheme = attempt_scheme
                if last_status:
                    break
        except DisturbanceSuspendedError as exc:
            return ToolResult.err(self.name, f"[扰动熔断] {exc} — 验证中止（绝不硬闯）")
        self._disturb.observe(last_status)
        evidence.append(f"url={scheme}://{netloc}{tpl.path} status={last_status}")

        if last_status == 0:
            return ToolResult.err(self.name,
                                  f"无法连接 {netloc}（https/http 各一次后放弃，失败不重试 HARD）")
        matched, hits = evaluate_matchers(tpl.matchers, last_status, body, headers_text)
        evidence.extend(f"match: {h}" for h in hits)
        snippet = body[:200].replace("\n", " ")
        data = {
            "template_id": tpl.id, "template_name": tpl.name, "severity": tpl.severity,
            "target": params.target, "url": f"{scheme}://{netloc}{tpl.path}",
            "method": tpl.method, "status": last_status, "matched": matched,
            "matched_by": hits,
            "note": ("待复核候选：全部匹配器命中；定级与利用交人工/vuln-verify（未验证）"
                     if matched else "未命中（阴性证据：模板条件未满足 ≠ 无风险）"),
            "response_snippet": snippet,
        }
        return ToolResult(
            name=self.name, success=True, data=data,
            evidence=evidence,
            source_hash=hashlib.sha256(
                (tpl.id + str(last_status) + body[:1000]).encode()).hexdigest()[:64],
            confidence=0.6 if matched else 0.5,
        )
