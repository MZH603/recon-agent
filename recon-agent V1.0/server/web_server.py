"""本地 Web 控制台（v1.2：极简科技风，覆盖项目全部功能）。

HARD 安全边界：
- 仅绑定 127.0.0.1（不提供任何对外监听选项）；
- 直接访问模式：无访问令牌，打开地址即进入控制台；
- 拒绝跨站借道：仅接受 Host 为 127.0.0.1/localhost/::1 的请求，且 Origin 头
  （浏览器跨站请求必带）必须与本机同源，否则 403/拒连——防 DNS rebinding 与
  本机网页 CSRF（见 LoopbackGuardMiddleware）；
- 门控语义不变：L2/L3 三级确认码由操作者在浏览器弹窗逐字输入（GateRelay）；
- 任何 API 响应中密钥一律脱敏（***）。
"""
from __future__ import annotations

import asyncio
import contextlib
import hashlib
import io
import json
import re
import time
from pathlib import Path

import utils.logger as logger
from utils.config import Settings, get_settings
from utils.logger import audit, err, ok, section, warn

_WEB_SENSITIVE_NAMES = {"api_key", "api_secret", "password", "tor_control_password",
                        "token", "access_token", "secret", "client_secret"}
# 环路主机白名单：Web 控制台只接受本机地址访问（Host/Origin 校验共用）
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


class WebContext:
    """Web 控制台共享上下文（startup 事件中完成事件循环绑定）。"""

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        self.started_at = time.time()
        self.tap = None
        self.relay = None
        self.scans = None
        self.sessions = None
        self.console = None
        self.monitors = None

    def setup(self) -> None:
        """startup（事件循环运行中）调用：创建运行时组件。"""
        from server.web_monitors import MonitorManager
        from server.web_runtime import (ConsoleManager, GateRelay, LogTap,
                                        ScanManager, SessionManager)

        loop = asyncio.get_running_loop()
        self.tap = LogTap(loop)
        self.relay = GateRelay(self._broadcast)
        self.scans = ScanManager(self._broadcast, self.relay, self.settings)
        self.sessions = SessionManager(self._broadcast)
        self.console = ConsoleManager(self._broadcast, self.relay, self.settings)
        self.monitors = MonitorManager(self._broadcast, self.settings)
        self.monitors.start_all(self.settings)

    def teardown(self) -> None:
        if self.tap is not None:
            self.tap.close()

    def _broadcast(self, message: dict) -> None:
        if self.tap is not None:
            self.tap._broadcast(message)


# ---------- 环路同源校验（替代访问令牌） ----------
_AUTHORITY_RE = re.compile(r"^(?:\[(?P<v6>[0-9A-Fa-f:.]+)\]|(?P<name>[^:\[\]]+))"
                           r"(?::(?P<port>[0-9]{1,5}))?$")


def _split_authority(value: str | None) -> tuple[str, str | None] | None:
    """`host[:port]` / `[::1]:port` → (小写主机名, 端口字符串)；格式非法返回 None。"""
    match = _AUTHORITY_RE.match((value or "").strip())
    if match is None:
        return None
    host = (match["v6"] or match["name"] or "").strip().lower()
    if not host:
        return None
    port = match["port"]
    if port is not None and int(port) > 65535:
        return None
    return host, port


def _is_loopback_authority(value: str | None) -> bool:
    parts = _split_authority(value)
    return parts is not None and parts[0] in _LOOPBACK_HOSTS


def _same_loopback_origin(origin: str, host: str | None, scheme: str) -> bool:
    """Origin 与本机请求是否同源（协议 + 环路主机 + 端口逐一相同）。

    WebSocket 的 scope["scheme"] 是 ws/wss，而浏览器握手 Origin 用 http/https，
    两者必须先归一到同一传输家族再比较，否则正常本机 WS 会被自己拒掉。
    """
    from urllib.parse import urlsplit

    host_parts = _split_authority(host)
    if host_parts is None:
        return False
    try:
        parts = urlsplit(origin.strip())
        origin_port = parts.port
    except ValueError:  # 端口非法（urlsplit 惰性抛出）
        return False
    expected = {"http": "http", "https": "https", "ws": "http", "wss": "https"}.get(scheme)
    if expected is None or parts.scheme != expected:
        return False
    if (parts.hostname or "").lower() not in _LOOPBACK_HOSTS:
        return False
    default_port = 443 if expected == "https" else 80
    request_port = int(host_parts[1]) if host_parts[1] else default_port
    return (origin_port if origin_port is not None else default_port) == request_port


class LoopbackGuardMiddleware:
    """ASGI 中间件：只放行本机环路同源访问（直接访问模式的唯一边界）。

    替代访问令牌：浏览器打开地址即进入控制台，但本机网页/脚本不能借道调用 API。
    - Host 必须是 127.0.0.1 / localhost / ::1（带端口亦可），否则 400，WS 拒连；
    - `Sec-Fetch-Site: cross-site` 直接拒绝（浏览器跨站请求必带该头）；
    - 带 Origin 头时（浏览器跨站请求必带）必须与本机同源，否则 403，WS 拒连；
    - 无 Origin 头放行：地址栏直接导航、curl、同源 GET 都不发送 Origin——
      这是「打开即用」成立的前提。
    挡住的攻击面：恶意网页 fetch/表单/`<img>` 访问 127.0.0.1（CSRF）与
    把自有域名解析到 127.0.0.1 的 DNS rebinding（Host 校验）。
    """

    def __init__(self, app) -> None:
        self.app = app

    @staticmethod
    def _reject_reason(scope) -> tuple[int, str] | None:
        headers = {key.decode("latin-1").lower(): value.decode("latin-1")
                   for key, value in scope.get("headers") or []}
        host = headers.get("host", "")
        if not _is_loopback_authority(host):
            return 400, "拒绝非本机地址访问：Host 必须是 127.0.0.1 / localhost"
        if headers.get("sec-fetch-site", "").strip().lower() == "cross-site":
            return 403, "拒绝跨站请求（Sec-Fetch-Site: cross-site）"
        origin = headers.get("origin")
        if origin and not _same_loopback_origin(origin, host, scope.get("scheme", "http")):
            return 403, "拒绝跨站请求：Origin 与本机控制台不同源"
        return None

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return
        reason = self._reject_reason(scope)
        if reason is None:
            await self.app(scope, receive, send)
            return
        status, message = reason
        if scope["type"] == "websocket":
            # 握手阶段未 accept：直接关闭，浏览器侧表现为连接失败
            await send({"type": "websocket.close", "code": 1008})
            return
        with contextlib.suppress(Exception):  # 客户端可能已断开
            await _json_response({"ok": False, "error": message}, status=status)(scope, receive, send)


# ---------- 序列化辅助 ----------
def _is_secret_key(key: str) -> bool:
    """键名是否为需要脱敏的凭据本身（*_env / *_env_name 只是变量名引用，不脱敏）。"""
    kl = str(key).lower()
    if kl.endswith("_env") or kl.endswith("_env_name"):
        return False
    return (kl in _WEB_SENSITIVE_NAMES or kl.endswith("_api_key")
            or kl.endswith("_api_secret") or kl.endswith("_token")
            or kl.endswith("_secret") or kl.endswith("_password"))


def _mask(obj):
    """递归脱敏：*_API_KEY/_API_SECRET/api_key/api_secret/password 一律 ***。

    url 字段里可能内嵌代理凭据（socks5://user:pass@host），复用 _mask_url 打码。
    """
    if isinstance(obj, dict):
        out = {}
        for key, value in obj.items():
            kl = str(key).lower()
            if kl == "url" and isinstance(value, str) and "@" in value:
                out[key] = _mask_url(value)
            elif _is_secret_key(key) and value:
                out[key] = "***"
            else:
                out[key] = _mask(value)
        return out
    if isinstance(obj, list):
        return [_mask(v) for v in obj]
    return obj


def settings_summary(settings: Settings) -> dict:
    """总览/配置面板使用的摘要（HARD 阈值只读展示）。"""
    return {
        "multi_agent_enabled": settings.MULTI_AGENT_ENABLED,
        "agent_pool_default": settings.AGENT_POOL_DEFAULT,
        "agent_pool_hard": settings.AGENT_POOL_HARD,
        "multi_agent_max_inflight": settings.MULTI_AGENT_MAX_INFLIGHT,
        "max_concurrency": settings.MAX_CONCURRENCY,
        "max_concurrency_hard": settings.MAX_CONCURRENCY_HARD,
        "request_delay_range": list(settings.REQUEST_DELAY_RANGE),
        "l3_concurrency": settings.L3_CONCURRENCY,
        "l3_concurrency_hard": settings.L3_CONCURRENCY_HARD,
        "lab_mode": settings.LAB_MODE,
        "model_name": settings.model.name,
        "model_provider": settings.model.provider,
        "max_cost_per_task": settings.MAX_COST_PER_TASK,
    }


def _json(request_body: bytes | None, error: str = "请求体不是合法 JSON"):
    if request_body is None:
        return {}
    try:
        data = json.loads(request_body)
        return data if isinstance(data, dict) else {"_raw": data}
    except json.JSONDecodeError:
        raise ValueError(error)


async def _body(request) -> dict:
    raw = await request.body()
    if not raw:
        return {}
    return _json(raw)


def _err(exc: Exception, status: int = 400):
    from starlette.responses import JSONResponse

    return JSONResponse({"ok": False, "error": str(exc)[:300]}, status_code=status)


# ---------- 路由处理器 ----------
async def api_state(request):
    ctx: WebContext = request.app.state.ctx
    from security.anonymity.egress import is_anonymity_enabled
    from utils.logger import verify_audit_chain

    ok_chain, count, msg = verify_audit_chain()
    reports = _list_reports()
    return _json_response({
        "ok": True,
        "version": "1.0.0", "web": True,
        "uptime_s": int(time.time() - ctx.started_at),
        "settings_summary": settings_summary(ctx.settings),
        "audit_chain": {"ok": ok_chain, "count": count, "message": msg},
        "reports_count": len(reports),
        "active_scans": [s for s in ctx.scans.list_scans() if s["status"] == "running"],
        "sessions": ctx.sessions.list_sessions(),
        "anonymity_enabled": bool(is_anonymity_enabled()),
        "stats": _dashboard_stats(),
        "monitors": ctx.monitors.list() if ctx.monitors else [],
    })


def _dashboard_stats() -> dict:
    """仪表盘统计（v1.2 C8）：报告资产趋势 / 任务成功率 / 级别分布。"""
    from collections import Counter
    from platforms.paths import get_output_dir

    out = get_output_dir()
    trend: list[dict] = []
    level_dist: Counter = Counter()
    if out.exists():
        report_files = sorted(out.glob("recon_*.json"), key=lambda p: p.stat().st_mtime,
                              reverse=True)[:10]
        for path in reversed(report_files):  # 时间正序（左旧右新）
            try:
                report = json.loads(path.read_text(encoding="utf-8")).get("report", {})
                trend.append({
                    "name": path.stem.replace("recon_", ""),
                    "subdomains": len(report.get("subdomains", [])),
                    "ports": sum(len(v) for v in (report.get("port_map") or {}).values()),
                    "tech_cards": len(report.get("tech_cards", [])),
                    "risk_paths": len(report.get("risk_paths", [])),
                    "level": report.get("scan_level", 0),
                })
                level_dist[report.get("scan_level", 0)] += 1
            except (OSError, json.JSONDecodeError):
                continue
    return {"trend": trend, "level_distribution": dict(level_dist)}


# ---------- 模型接入（C1） ----------
async def api_model_get(request):
    ctx: WebContext = request.app.state.ctx
    from server.web_model import model_info

    return _json_response({"ok": True, "model": model_info(ctx.settings)})


async def api_model_save(request):
    ctx: WebContext = request.app.state.ctx
    from server.web_model import save_model_form

    body = await _body(request)
    result = save_model_form(ctx.settings, body)
    return _json_response(result, status=200 if result.get("ok") else 400)


async def api_model_test(request):
    ctx: WebContext = request.app.state.ctx
    from server.web_model import test_connection

    body = await _body(request)
    result = await test_connection(ctx.settings, body)
    return _json_response(result)


# ---------- 工具调用台（C2） ----------
async def api_console_state(request):
    ctx: WebContext = request.app.state.ctx
    return _json_response({"ok": True, "console": ctx.console.state()})


async def api_console_target(request):
    ctx: WebContext = request.app.state.ctx
    body = await _body(request)
    result = await ctx.console.set_target(str(body.get("target", "")).strip(),
                                          settings=ctx.settings)
    return _json_response(result, status=200 if result.get("ok") else 400)


async def api_console_unlock(request):
    ctx: WebContext = request.app.state.ctx
    body = await _body(request)
    result = await ctx.console.unlock(int(body.get("level", 2)))
    return _json_response(result)


async def api_tools_call(request):
    ctx: WebContext = request.app.state.ctx
    body = await _body(request)
    result = await ctx.console.call_tool(str(body.get("name", "")),
                                         body.get("arguments") or {})
    return _json_response(result)


async def _tool_catalog(settings: Settings) -> tuple[list[dict], dict]:
    """工具目录（含 inputSchema/编排可用标志 + 外部接入检测，供前端动态表单）。"""
    from gate.scan_gate import ScanGate
    from platforms.tools import find_tool
    from server.web_orchestration import ORCHESTRATION_RECIPES
    from tools.adapters.offline_status import tool_inventory
    from tools.registry import build_default

    registry = build_default(settings, ScanGate("__catalog__", batch_mode=True,
                                                is_tty=False), "__catalog__")
    try:
        items = tool_inventory(settings, registry)
    finally:
        await registry.aclose()
    schemas = {}
    for spec in registry.specs(include_deferred=True):
        schemas[spec["function"]["name"]] = spec["function"]["parameters"]
    externals = {name: bool(find_tool(name)) for name in
                 ("nmap", "httpx", "bandit", "docker", "subfinder", "ffuf",
                  "nuclei", "katana", "naabu")}
    for item in items:
        item["input_schema"] = schemas.get(item["name"], {})
        item["orchestratable"] = item["name"] in ORCHESTRATION_RECIPES
    return items, externals


async def api_tools(request):
    from server.web_orchestration import ORCHESTRATION_PRESET_LABELS, ORCHESTRATION_PRESETS

    items, externals = await asyncio.to_thread(_sync_tool_catalog)
    # 编排预设模板随工具目录下发（单一事实来源；前端不再手抄成员表）
    presets = [{"id": key, "label": ORCHESTRATION_PRESET_LABELS.get(key, key),
                "tools": list(tools)} for key, tools in ORCHESTRATION_PRESETS.items()]
    return _json_response({"ok": True, "tools": items, "externals": externals,
                           "presets": presets,
                           "integrations_doc": "docs/tool-extensions.md"})


def _sync_tool_catalog():
    """同步构建工具目录（asyncio.run 于工作线程内，无运行循环冲突）。"""
    import asyncio as _asyncio

    return _asyncio.run(_tool_catalog(Settings()))


# ---------- 资产库聚合（C4） ----------
def _aggregate_assets(q: str = "", limit: int = 50) -> dict:
    from platforms.paths import get_output_dir

    out = get_output_dir()
    buckets: dict[str, dict] = {"subdomains": {}, "ports": {}, "tech": {},
                                "risk_paths": {}, "api_endpoints": {}}
    if not out.exists():
        return {"subdomains": [], "ports": [], "tech": [], "risk_paths": [],
                "api_endpoints": [], "sources": 0}
    report_files = sorted(out.glob("recon_*.json"), key=lambda p: p.stat().st_mtime,
                          reverse=True)[:limit]
    for path in report_files:
        try:
            report = json.loads(path.read_text(encoding="utf-8")).get("report", {})
        except (OSError, json.JSONDecodeError):
            continue
        seen = time.strftime("%Y-%m-%d", time.localtime(path.stat().st_mtime))
        for sub in report.get("subdomains", []):
            e = buckets["subdomains"].setdefault(str(sub), {"asset": str(sub), "first": seen, "last": seen, "count": 0})
            e["last"] = seen
            e["count"] += 1
        for host, ports in (report.get("port_map") or {}).items():
            for p in ports:
                key = f"{host}:{p}"
                e = buckets["ports"].setdefault(key, {"asset": key, "host": str(host), "port": p, "first": seen, "last": seen})
                e["last"] = seen
        for card in report.get("tech_cards", []):
            if card.get("error"):
                continue
            techs = ";".join(f"{k}={v.get('name', '')}" for k, v in (card.get("tech") or {}).items())
            if not techs:
                continue
            key = f"{card.get('host', '')}|{techs}"
            e = buckets["tech"].setdefault(key, {"asset": str(card.get("host", "")), "tech": techs, "first": seen, "last": seen, "count": 0})
            e["last"] = seen
            e["count"] += 1
        for rp in report.get("risk_paths", []):
            key = f"{rp.get('target', '')}{rp.get('path', '')}"
            e = buckets["risk_paths"].setdefault(key, {
                "asset": key, "target": str(rp.get("target", "")), "path": str(rp.get("path", "")),
                "status": rp.get("status"), "severity": rp.get("severity", "—"),
                "first": seen, "last": seen, "count": 0})
            e["last"] = seen
            e["count"] += 1
        for ep in report.get("api_endpoints", []):
            key = str(ep.get("path", ""))
            e = buckets["api_endpoints"].setdefault(key, {"asset": key, "first": seen, "last": seen, "count": 0})
            e["last"] = seen
            e["count"] += 1

    def _filt(rows: list[dict]) -> list[dict]:
        if not q:
            return rows
        return [r for r in rows if q.lower() in json.dumps(r, ensure_ascii=False).lower()]

    return {
        "sources": len(report_files),
        "subdomains": _filt(sorted(buckets["subdomains"].values(), key=lambda x: x["asset"])),
        "ports": _filt(sorted(buckets["ports"].values(), key=lambda x: x["asset"])),
        "tech": _filt(sorted(buckets["tech"].values(), key=lambda x: -x["count"])),
        "risk_paths": _filt(sorted(buckets["risk_paths"].values(),
                                   key=lambda x: ({"High": 0, "Medium": 1}.get(x["severity"], 9), x["asset"]))),
        "api_endpoints": _filt(sorted(buckets["api_endpoints"].values(), key=lambda x: x["asset"])),
    }


async def api_assets(request):
    q = request.query_params.get("q", "")
    return _json_response({"ok": True, "q": q, **_aggregate_assets(q)})


async def api_assets_export(request):
    from starlette.responses import Response

    data = _aggregate_assets()
    lines = ["type,asset,detail"]
    for sub in data["subdomains"]:
        lines.append(f"subdomain,{sub['asset']},first={sub['first']}")
    for p in data["ports"]:
        lines.append(f"port,{p['asset']},")
    for t in data["tech"]:
        lines.append(f"tech,{t['asset']},{t['tech']}")
    for r in data["risk_paths"]:
        lines.append(f"risk_path,{r['asset']},{r['severity']} {r['status']}")
    for e in data["api_endpoints"]:
        lines.append(f"api_endpoint,{e['asset']},")
    return Response("\n".join(lines), media_type="text/csv",
                    headers={"Content-Disposition": "attachment; filename=assets.csv"})


# ---------- 监控任务（C5） ----------
async def api_monitors(request):
    ctx: WebContext = request.app.state.ctx
    return _json_response({"ok": True, "monitors": ctx.monitors.list()})


async def api_monitor_add(request):
    ctx: WebContext = request.app.state.ctx
    body = await _body(request)
    result = ctx.monitors.add(target=str(body.get("target", "")).strip(),
                              interval_h=int(body.get("interval_h", 24)),
                              settings=ctx.settings)
    return _json_response(result, status=200 if result.get("ok") else 400)


async def api_monitor_toggle(request):
    ctx: WebContext = request.app.state.ctx
    body = await _body(request)
    result = ctx.monitors.set_enabled(request.path_params["mid"],
                                      bool(body.get("enabled")))
    return _json_response(result)


async def api_monitor_delete(request):
    ctx: WebContext = request.app.state.ctx
    return _json_response(ctx.monitors.remove(request.path_params["mid"]))


# ---------- AI 报告解读（C6） ----------
async def api_report_analyze(request):
    ctx: WebContext = request.app.state.ctx
    from server.web_runtime import find_report_path

    path = find_report_path(request.path_params["name"])
    if path is None or path.suffix != ".json":
        return _err(ValueError("仅支持对报告 JSON 生成 AI 解读"), 404)
    try:
        report = json.loads(path.read_text(encoding="utf-8")).get("report", {})
    except (OSError, json.JSONDecodeError) as exc:
        return _err(exc, 500)

    from model.base import ModelUnavailable
    from model.service import LLMService
    from efficiency.budget_guard import BudgetGuard

    def _brief(data: dict) -> str:
        import json as _json

        keep = {k: data.get(k) for k in (
            "target", "scan_level", "subdomains", "alive_hosts", "port_map",
            "tech_cards", "risk_paths", "l3_results", "doubts", "degraded",
            "next_steps") if data.get(k)}
        return _json.dumps(keep, ensure_ascii=False, default=str)[:12000]

    svc = LLMService(ctx.settings, guard=BudgetGuard(max_tokens=0,
                                                     max_cost=ctx.settings.MAX_COST_PER_TASK))
    prompt = (
        "你是授权渗透测试的信息搜集分析助手。基于以下结构化侦察数据（JSON），"
        "输出 Markdown：①攻击面概览 ②值得人工复核的优先级清单（Top 5，附依据）"
        "③建议的下一步动作。只基于数据，不编造；不确定处标注[未确认]。\n\n"
        f"目标侦察数据：\n{_brief(report)}")
    try:
        resp = await svc.complete([{"role": "user", "content": prompt}])
    except (ModelUnavailable, Exception) as exc:  # noqa: BLE001 —— 显式失败
        return _err(ValueError(f"AI 解读失败（检查「模型接入」面板配置）: {exc}"[:300]), 502)
    return _json_response({
        "ok": True, "name": request.path_params["name"],
        "model": resp.model, "usage": resp.token_usage,
        "markdown": f"> ⚠ 未验证分析（模型生成，仅作线索提示；定级与结论以实测为准）\n\n"
                    f"{resp.content}",
    })


# ---------- 情报源状态（C7） ----------
def _sync_intel_status() -> dict:
    channels = []
    key_fields = [
        ("FOFA", "FOFA_API_KEY", "FOFA_API_SECRET"),
        ("Quake", "QUAKE_API_KEY", "QUAKE_API_SECRET"),
        ("ZoomEye", "ZOOMEYE_API_KEY", "ZOOMEYE_API_SECRET"),
        ("微步在线", "WEIBU_API_KEY", "WEIBU_API_SECRET"),
        ("ThreatBook", "THREATBOOK_API_KEY", "THREATBOOK_API_SECRET"),
        ("Shodan", "SHODAN_API_KEY", "SHODAN_API_SECRET"),
        ("Censys", "CENSYS_API_KEY", "CENSYS_API_SECRET"),
        ("BinaryEdge", "BINARYEDGE_API_KEY", "BINARYEDGE_API_SECRET"),
        ("Hunter 鹰图", "HUNTER_API_KEY", "HUNTER_API_SECRET"),
        ("Netlas", "NETLAS_API_KEY", "NETLAS_API_SECRET"),
        ("VirusTotal", "VIRUSTOTAL_API_KEY", "VIRUSTOTAL_API_SECRET"),
        ("SecurityTrails", "SECURITYTRAILS_API_KEY", "SECURITYTRAILS_API_SECRET"),
        ("GitHub 代码泄漏", "GITHUB_API_KEY", None),
        ("Gitee 代码泄漏", "GITEE_API_KEY", None),
        ("ICP 备案查询", "ICP_API_URL", "ICP_API_KEY"),
        ("企业信息 ORG", "ORG_API_BASE", "ORG_API_KEY"),
    ]
    settings = Settings()
    for label, primary, secondary in key_fields:
        has_primary = bool(getattr(settings, primary, ""))
        has_secondary = bool(getattr(settings, secondary, "")) if secondary else True
        channels.append({"channel": label, "primary_field": primary,
                         "configured": has_primary and has_secondary})
    return {"channels": channels, "webhook_url": bool(settings.NOTIFY_WEBHOOK_URL)}


async def api_intel(request):
    return _json_response({"ok": True, **await asyncio.to_thread(_sync_intel_status)})


# ---------- 审计导出（C8） ----------
async def api_audit_export(request):
    from starlette.responses import Response

    path = logger.audit_path()
    if not path.exists():
        return _err(ValueError("审计文件不存在"), 404)
    content = path.read_text(encoding="utf-8")
    return Response(content, media_type="text/plain",
                    headers={"Content-Disposition": "attachment; filename=audit_export.log"})


def _list_reports() -> list[dict]:
    from platforms.paths import get_output_dir

    out = get_output_dir()
    if not out.exists():
        return []
    groups: dict[str, dict] = {}
    for path in sorted(out.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True):
        name = path.name
        if not path.is_file():
            continue
        if name.startswith("recon_") and path.suffix in (".md", ".json", ".csv"):
            base = path.stem
            groups.setdefault(base, {"base": name, "formats": {}, "mtime": path.stat().st_mtime})
            groups[base]["formats"][path.suffix.lstrip(".")] = name
        elif name.startswith("scan_state_") and path.suffix == ".json":
            groups.setdefault(name, {"base": name, "formats": {"state": name},
                                     "mtime": path.stat().st_mtime})
    return [{"name": g["base"], "formats": g["formats"],
             "mtime": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(g["mtime"]))}
            for g in list(groups.values())[:200]]


async def api_reports(request):
    return _json_response({"ok": True, "reports": _list_reports()})


async def api_report(request):
    from server.web_runtime import find_report_path

    name = request.path_params["name"]
    path = find_report_path(name)
    if path is None:
        return _err(ValueError("报告不存在或名称不合法"), 404)
    suffix = path.suffix
    if suffix == ".json":
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return _err(exc, 500)
        return _json_response({"ok": True, "name": name, "kind": "json", "data": data})
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        return _err(exc, 500)
    kind = "markdown" if suffix == ".md" else "csv"
    return _json_response({"ok": True, "name": name, "kind": kind, "text": text})


async def api_report_diff(request):
    from output.diff import diff_reports
    from output.report import ReconData
    from server.web_runtime import find_report_path

    body = await _body(request)
    old_path = find_report_path(str(body.get("old", "")))
    new_path = find_report_path(str(body.get("new", "")))
    if old_path is None or new_path is None:
        return _err(ValueError("old/new 必须是 reports/ 下的报告 JSON 文件名"))
    try:
        old = json.loads(old_path.read_text(encoding="utf-8"))["report"]
        new_raw = json.loads(new_path.read_text(encoding="utf-8"))["report"]
        diff_md = diff_reports(old, ReconData(**new_raw))
    except (OSError, json.JSONDecodeError, KeyError, TypeError) as exc:
        return _err(ValueError(f"对比失败: {exc}"))
    return _json_response({"ok": True, "markdown": diff_md})


async def api_scan_start(request):
    """扫描启动入口：mode → cascade / pipeline / custom（编排必须携带 tools）。

    custom 的工具清单原样传给 ScanManager（未传则编排退化为级联，且任务不会出现在
    编排列表——v1.3 修复）；agents 缺省为配置默认值，显式给出时必须是 1..4。
    """
    ctx: WebContext = request.app.state.ctx
    body = await _body(request)
    mode = str(body.get("mode") or "cascade")
    if mode not in ("cascade", "pipeline", "custom"):
        return _err(ValueError(f"未知扫描模式: {mode}"))
    raw_tools = body.get("tools")
    if raw_tools is not None and not isinstance(raw_tools, list):
        return _err(ValueError("tools 必须是工具名数组"))
    tools = [str(t).strip() for t in (raw_tools or []) if str(t).strip()]
    agents = body.get("agents")
    if agents not in (None, ""):
        try:
            agents = int(agents)
        except (TypeError, ValueError):
            return _err(ValueError("agents 必须是 1..4 的整数"))
        if not 1 <= agents <= 4:
            return _err(ValueError("agents 必须是 1..4 的整数"))
    else:
        agents = None
    result = await ctx.scans.start(
        target=str(body.get("target", "")).strip(),
        kind=mode,
        level=int(body.get("level", 1)),
        authorized=bool(body.get("authorized")),
        auto_confirm=bool(body.get("auto_confirm")),
        serial=bool(body.get("serial")),
        agents=agents,
        note=str(body.get("note", "")),
        output_format=str(body.get("output_format", "markdown")),
        diff_path=body.get("diff_path"),
        tools=tools,
        settings=ctx.settings,
    )
    return _json_response(result, status=200 if result.get("ok") else 400)


async def api_scan_abort(request):
    ctx: WebContext = request.app.state.ctx
    return _json_response(ctx.scans.abort_graceful(request.path_params["sid"]))


async def api_scan_cancel(request):
    ctx: WebContext = request.app.state.ctx
    return _json_response(ctx.scans.cancel(request.path_params["sid"]))


async def api_scans(request):
    ctx: WebContext = request.app.state.ctx
    return _json_response({"ok": True, "scans": ctx.scans.list_scans()})


async def api_audit_tail(request):
    path = logger.audit_path()
    n = int(request.query_params.get("n", 100))
    n = max(1, min(n, 1000))
    if not path.exists():
        return _json_response({"ok": True, "records": [], "path": str(path)})
    try:
        lines = path.read_text(encoding="utf-8").strip().splitlines()
    except OSError as exc:
        return _err(exc, 500)
    records = []
    for line in lines[-n:]:
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
            rec.pop("hash", None)
            records.append(rec)
        except json.JSONDecodeError:
            records.append({"raw": line[:200]})
    return _json_response({"ok": True, "path": str(path), "records": records})


async def api_audit_verify(request):
    from utils.logger import verify_audit_chain

    ok_chain, count, msg = verify_audit_chain()
    return _json_response({"ok": True, "valid": ok_chain, "count": count, "message": msg})


async def api_doctor(request):
    ctx: WebContext = request.app.state.ctx
    text = await asyncio.to_thread(_run_doctor_captured)
    return _json_response({"ok": True, "output": text})


def _run_doctor_captured() -> str:
    """线程内运行 doctor：临时替换 console 捕获 Rich 表格输出（完成后还原）。"""
    from cli.doctor import run_doctor
    from rich.console import Console

    buf = io.StringIO()
    old_console = logger._console
    logger._console = Console(file=buf, force_terminal=False, no_color=True,
                              highlight=False, width=110, soft_wrap=False)
    try:
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            run_doctor()
    finally:
        logger._console = old_console
    return buf.getvalue()


async def api_cleanup_preview(request):
    from security.anonymity.trace_cleanup import dry_run

    scope = str(request.query_params.get("scope", "session"))
    target = request.query_params.get("target") or None
    try:
        paths = dry_run(scope, target)
    except ValueError as exc:
        return _err(exc)
    return _json_response({"ok": True, "scope": scope, "paths": paths[:200],
                           "total": len(paths)})


async def api_cleanup_run(request):
    from security.anonymity.trace_cleanup import cleanup

    body = await _body(request)
    scope = str(body.get("scope", "session"))
    target = body.get("target") or None
    if scope in ("artifacts", "all") and not body.get("confirm_second"):
        return _err(ValueError("artifacts/all 为破坏性清理，需要二次确认（confirm_second=true）"))
    try:
        result = cleanup(scope, target)
    except ValueError as exc:
        return _err(exc)
    logger.audit("web_cleanup", {"scope": scope, "target": target, **result})
    return _json_response({"ok": True, "result": result})


async def api_cleanup_dns(request):
    from security.anonymity.trace_cleanup import flush_local_dns_cache

    return _json_response({"ok": True, "flushed": bool(flush_local_dns_cache())})


_SECRET_LINE_RE = re.compile(r"(?i)(api_key|api_secret|password|token|secret)")


def _mask_raw_text(text: str) -> str:
    """config.yaml 原文脱敏：敏感键的值与 URL 内嵌凭据一律 ***，保持行数/缩进不变。

    编辑器据此展示与编辑；保存时由 _restore_raw_secrets 用磁盘原值回填。
    """
    out = []
    for line in text.splitlines(keepends=True):
        body = line.rstrip("\r\n")
        eol = line[len(body):]
        if body.lstrip().startswith("#"):
            out.append(line)
            continue
        key, sep, val = body.partition(":")
        if not sep:
            out.append(line)
            continue
        if "@" in val and "://" in val:
            out.append(key + sep + _mask_url(val) + eol)
            continue
        if val.strip() and _SECRET_LINE_RE.search(key) and not key.strip().lower().endswith(("_env", "_env_name")):
            quote = val.strip()[0] if val.strip()[0] in "\"'" else ""
            masked = f"{quote}***{quote}" if quote else "***"
            out.append(f"{key}{sep} {masked}{eol}")
            continue
        out.append(line)
    return "".join(out)


def _secret_pairs(text: str) -> list[tuple[str, str]]:
    """提取原文中的 (脱敏行, 原始行) 对，供保存时回填。"""
    pairs: list[tuple[str, str]] = []
    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            continue
        key, sep, val = line.partition(":")
        if not sep or not val.strip():
            continue
        masked = _mask_raw_text(line)
        if masked != line:
            pairs.append((masked, line))
    return pairs


def _restore_raw_secrets(content: str, original: str) -> str:
    """把编辑器提交内容中仍是 *** 的敏感行，换回磁盘上的原始行。"""
    if "***" not in content or not original:
        return content
    lookup: dict[str, str] = {}
    for masked, orig in _secret_pairs(original):
        lookup[masked.strip()] = orig
    out = []
    for line in content.splitlines(keepends=True):
        body = line.rstrip("\r\n")
        eol = line[len(body):]
        orig = lookup.get(body.strip())
        out.append(orig + eol if orig else line)
    return "".join(out)


async def api_config_get(request):
    ctx: WebContext = request.app.state.ctx
    from platforms.paths import get_config_dir

    project_yaml = Path("config.yaml")
    path = project_yaml if project_yaml.exists() else get_config_dir() / "config.yaml"
    raw = path.read_text(encoding="utf-8") if path.exists() else ""
    return _json_response({
        "ok": True,
        "path": str(path.resolve()),
        "raw": _mask_raw_text(raw),
        "masked": _mask(ctx.settings.model_dump(mode="json")),
        "summary": settings_summary(ctx.settings),
    })


async def api_config_save(request):
    import yaml

    body = await _body(request)
    content = str(body.get("content", ""))
    if not content.strip():
        return _err(ValueError("配置内容为空"))
    path = Path("config.yaml")
    original = path.read_text(encoding="utf-8") if path.exists() else ""
    content = _restore_raw_secrets(content, original)
    try:
        data = yaml.safe_load(content) or {}
        model_data = data.pop("model", {})
        Settings(**data)
        if model_data:
            from utils.config import ModelConfig

            ModelConfig(**model_data)
    except Exception as exc:  # noqa: BLE001 —— 校验失败拒绝写盘
        return _err(ValueError(f"配置校验失败（未保存）: {exc}"))
    try:
        path.write_text(content, encoding="utf-8", newline="")
    except OSError as exc:
        return _err(exc, 500)
    logger.audit("web_config_save", {"path": str(path.resolve())})
    return _json_response({"ok": True, "path": str(path.resolve()),
                           "message": "已保存；点「重载配置」后对后续扫描生效"})


async def api_config_reload(request):
    ctx: WebContext = request.app.state.ctx
    get_settings.cache_clear()
    ctx.settings = get_settings()
    if ctx.scans is not None:
        ctx.scans.settings = ctx.settings
    return _json_response({"ok": True, "summary": settings_summary(ctx.settings)})


async def api_anonymity(request):
    from security.anonymity.egress import (get_anonymity_config, is_anonymity_enabled,
                                           resolve_endpoints)

    config = get_anonymity_config()
    endpoints = [{"tag": ep.tag, "region": getattr(ep, "region", ""),
                  "url_masked": _mask_url(ep.url)} for ep in resolve_endpoints(config)]
    return _json_response({
        "ok": True,
        "enabled": bool(is_anonymity_enabled()),
        "mode": config.mode, "rotation": config.rotation,
        "kill_switch": config.kill_switch,
        "endpoints": endpoints,
    })


def _mask_url(url: str) -> str:
    """出口 URL 脱敏：保留 scheme 与主机，凭据段打码。"""
    if "@" in url:
        scheme, _, rest = url.partition("://")
        _, _, host = rest.partition("@")
        return f"{scheme}://***@{host}"
    return url


async def api_anonymity_probe(request):
    from security.anonymity.egress import (get_anonymity_config, resolve_endpoints)
    from security.anonymity.pool import probe_endpoint

    config = get_anonymity_config()
    endpoints = resolve_endpoints(config)

    async def _probe(ep):
        healthy, latency = await asyncio.to_thread(probe_endpoint, ep)
        return {"tag": ep.tag, "healthy": bool(healthy), "latency_ms": round(latency, 1)}

    results = await asyncio.gather(*(_probe(ep) for ep in endpoints[:4]))
    return _json_response({"ok": True, "results": results})


async def api_mcp(request):
    from server.mcp_server import PROTOCOL_VERSIONS, SERVER_INFO
    from server.tools_bridge import SAFETY_POLICY

    schemas = await asyncio.to_thread(_mcp_tool_schemas)
    return _json_response({
        "ok": True,
        "server_info": SERVER_INFO,
        "protocol_versions": sorted(PROTOCOL_VERSIONS),
        "safety_policy": SAFETY_POLICY,
        "tool_schemas": schemas,
        "launch_hint": "recon-agent --mcp --authorized-for <域名列表> [--allow-l1]"
                       "（stdio 模式，供 Claude/ZCode 等外部 Agent 接入；L2 永久禁止）",
    })


def _mcp_tool_schemas() -> list[dict]:
    """离线构建工具 Schema（MCP 扁平格式；不触网，与 list-tools 同口径）。"""
    from gate.scan_gate import ScanGate
    from tools.registry import build_default

    registry = build_default(Settings(), ScanGate("__mcp_catalog__", batch_mode=True,
                                                  is_tty=False), "__mcp_catalog__")
    schemas = []
    for spec in registry.specs(include_deferred=True):
        fn = spec["function"]
        schemas.append({"name": fn["name"], "description": fn["description"],
                        "inputSchema": fn["parameters"]})
    return schemas


async def api_session_start(request):
    ctx: WebContext = request.app.state.ctx
    body = await _body(request)
    try:
        result = await ctx.sessions.start(
            target=str(body.get("target", "")).strip(),
            settings=ctx.settings,
            model_override=body.get("model") or None,
            resume_id=body.get("resume_id") or None,
        )
    except Exception as exc:  # noqa: BLE001 —— 恢复失败/会话冲突显式报错
        return _err(exc)
    return _json_response(result, status=200 if result.get("ok") else 400)


async def api_session_say(request):
    ctx: WebContext = request.app.state.ctx
    body = await _body(request)
    result = await ctx.sessions.say(request.path_params["sid"], str(body.get("text", "")))
    return _json_response(result, status=200 if result.get("ok") else 400)


async def api_session_state(request):
    ctx: WebContext = request.app.state.ctx
    return _json_response(await ctx.sessions.state(request.path_params["sid"]))


async def api_session_stop(request):
    ctx: WebContext = request.app.state.ctx
    body = await _body(request)
    return _json_response(await ctx.sessions.stop(request.path_params["sid"],
                                                  abort=bool(body.get("abort"))))


async def api_session_command(request):
    ctx: WebContext = request.app.state.ctx
    body = await _body(request)
    result = await ctx.sessions.command(request.path_params["sid"],
                                        str(body.get("text", "")))
    return _json_response(result, status=200 if result.get("ok") else 400)


async def api_session_report(request):
    ctx: WebContext = request.app.state.ctx
    body = await _body(request)
    return _json_response(await ctx.sessions.report(
        request.path_params["sid"], str(body.get("format", "markdown")),
        body.get("output_dir")))


async def api_session_close(request):
    ctx: WebContext = request.app.state.ctx
    return _json_response(await ctx.sessions.close(request.path_params["sid"]))


def _json_response(payload: dict, status: int = 200):
    from starlette.responses import JSONResponse

    return JSONResponse(payload, status_code=status)


# ---------- WebSocket ----------
async def ws_endpoint(websocket):
    ctx: WebContext = request_ctx(websocket)
    if ctx is None:   # 未经过 lifespan 初始化：无法提供日志/门控中继
        await websocket.close(code=1008)
        return
    from starlette.websockets import WebSocketDisconnect

    await websocket.accept()
    queue: asyncio.Queue = asyncio.Queue(maxsize=512)
    ctx.tap.attach(queue)
    try:
        for entry in ctx.tap.tail(200):
            await websocket.send_json({"type": "log", **entry})
        # 握手帧在日志重放之后发送（保持「订阅后首帧即日志」的既有契约）：
        # started_at 供前端识别服务进程重启 → 重置日志 seq 去重基线
        await websocket.send_json({"type": "hello", "started_at": ctx.started_at})
        for prompt in ctx.relay.pending_prompts():
            await websocket.send_json(prompt)
        receiver = asyncio.create_task(_ws_receive(websocket, ctx))
        sender = asyncio.create_task(_ws_sender(websocket, queue))
        done, _pending = await asyncio.wait({receiver, sender},
                                            return_when=asyncio.FIRST_COMPLETED)
        for task in (receiver, sender):
            if task not in done:
                task.cancel()
    except WebSocketDisconnect:
        pass
    finally:
        ctx.tap.detach(queue)


async def _ws_receive(websocket, ctx: WebContext) -> None:
    from starlette.websockets import WebSocketDisconnect

    while True:
        raw = await websocket.receive_text()
        try:
            message = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if not isinstance(message, dict):
            continue
        kind = message.get("type")
        if kind == "gate_answer":
            ctx.relay.answer(str(message.get("request_id", "")),
                             str(message.get("value", "")))
        elif kind == "ping":
            with contextlib.suppress(Exception):
                await websocket.send_json({"type": "pong"})


async def _ws_sender(websocket, queue: asyncio.Queue) -> None:
    from starlette.websockets import WebSocketDisconnect

    while True:
        message = await queue.get()
        await websocket.send_json(message)


# ---------- 应用组装 ----------
def request_ctx(connection):
    """Starlette Request 或 WebSocket → app.state.ctx。"""
    app = getattr(connection, "app", None)
    return getattr(app, "state", None) and getattr(app.state, "ctx", None)


def build_app(ctx: WebContext):
    """组装 Starlette 应用（无令牌直连；全部路由经环路同源中间件拦截）。"""
    from starlette.applications import Starlette
    from starlette.middleware import Middleware
    from starlette.responses import FileResponse
    from starlette.routing import Mount, Route, WebSocketRoute
    from starlette.staticfiles import StaticFiles

    static_dir = Path(__file__).resolve().parent / "web_static"

    class _StaticFiles(StaticFiles):
        """静态资源带 Cache-Control: no-cache：每次经 ETag 协商。

        前端由十余个 ES 模块组成；若浏览器按启发式缓存命中旧模块，升级后会新旧混用而出错。
        本地服务每次协商的代价可忽略。
        """

        def file_response(self, *args, **kwargs):
            response = super().file_response(*args, **kwargs)
            response.headers["Cache-Control"] = "no-cache"
            return response

    async def index(request):
        return FileResponse(static_dir / "index.html", headers={"Cache-Control": "no-cache"})

    async def startup():
        ctx.setup()

    async def shutdown():
        for sid in list(getattr(ctx.sessions, "_sessions", {}) or {}):
            with contextlib.suppress(Exception):
                await ctx.sessions.close(sid)
        if ctx.monitors is not None:
            with contextlib.suppress(Exception):
                await ctx.monitors.shutdown()
        ctx.teardown()

    @contextlib.asynccontextmanager
    async def lifespan(_app):
        # starlette 1.x：on_startup/on_shutdown 已移除，统一 lifespan
        await startup()
        try:
            yield
        finally:
            await shutdown()

    def guarded(handler):
        """统一错误信封（直接访问模式：不做鉴权）。"""
        async def wrapper(request):
            try:
                return await handler(request)
            except ValueError as exc:
                return _err(exc)
            except Exception as exc:  # noqa: BLE001 —— 统一 500 显式错误
                return _err(exc, 500)

        return wrapper

    routes = [
        Route("/", index),
        WebSocketRoute("/ws", ws_endpoint),  # HARD：WebSocket scope 必须用 WebSocketRoute
        Route("/api/state", guarded(api_state)),
        Route("/api/scans", guarded(api_scans)),
        Route("/api/scan/start", guarded(api_scan_start), methods=["POST"]),
        Route("/api/scan/{sid}/abort", guarded(api_scan_abort), methods=["POST"]),
        Route("/api/scan/{sid}/cancel", guarded(api_scan_cancel), methods=["POST"]),
        Route("/api/pipeline/start", guarded(api_scan_start), methods=["POST"]),
        Route("/api/reports", guarded(api_reports)),
        Route("/api/report/{name}", guarded(api_report)),
        Route("/api/report/{name}/analyze", guarded(api_report_analyze), methods=["POST"]),
        Route("/api/reports/diff", guarded(api_report_diff), methods=["POST"]),
        Route("/api/tools", guarded(api_tools)),
        Route("/api/tools/call", guarded(api_tools_call), methods=["POST"]),
        Route("/api/console/state", guarded(api_console_state)),
        Route("/api/console/target", guarded(api_console_target), methods=["POST"]),
        Route("/api/console/unlock", guarded(api_console_unlock), methods=["POST"]),
        Route("/api/model", guarded(api_model_get)),
        Route("/api/model/save", guarded(api_model_save), methods=["POST"]),
        Route("/api/model/test", guarded(api_model_test), methods=["POST"]),
        Route("/api/assets", guarded(api_assets)),
        Route("/api/assets/export.csv", guarded(api_assets_export)),
        Route("/api/monitors", guarded(api_monitors)),
        Route("/api/monitors/add", guarded(api_monitor_add), methods=["POST"]),
        Route("/api/monitors/{mid}/toggle", guarded(api_monitor_toggle), methods=["POST"]),
        Route("/api/monitors/{mid}/delete", guarded(api_monitor_delete), methods=["POST"]),
        Route("/api/intel", guarded(api_intel)),
        Route("/api/audit/export", guarded(api_audit_export)),
        Route("/api/audit/tail", guarded(api_audit_tail)),
        Route("/api/audit/verify", guarded(api_audit_verify), methods=["POST"]),
        Route("/api/doctor", guarded(api_doctor), methods=["POST"]),
        Route("/api/cleanup/preview", guarded(api_cleanup_preview)),
        Route("/api/cleanup/run", guarded(api_cleanup_run), methods=["POST"]),
        Route("/api/cleanup/dns-flush", guarded(api_cleanup_dns), methods=["POST"]),
        Route("/api/config", guarded(api_config_get)),
        Route("/api/config/save", guarded(api_config_save), methods=["POST"]),
        Route("/api/config/reload", guarded(api_config_reload), methods=["POST"]),
        Route("/api/anonymity", guarded(api_anonymity)),
        Route("/api/anonymity/probe", guarded(api_anonymity_probe), methods=["POST"]),
        Route("/api/mcp", guarded(api_mcp)),
        Route("/api/session/start", guarded(api_session_start), methods=["POST"]),
        Route("/api/session/{sid}/state", guarded(api_session_state)),
        Route("/api/session/{sid}/say", guarded(api_session_say), methods=["POST"]),
        Route("/api/session/{sid}/stop", guarded(api_session_stop), methods=["POST"]),
        Route("/api/session/{sid}/command", guarded(api_session_command), methods=["POST"]),
        Route("/api/session/{sid}/report", guarded(api_session_report), methods=["POST"]),
        Route("/api/session/{sid}/close", guarded(api_session_close), methods=["POST"]),
        Mount("/static", _StaticFiles(directory=str(static_dir)), name="static"),
    ]
    app = Starlette(routes=routes, lifespan=lifespan,
                    middleware=[Middleware(LoopbackGuardMiddleware)])
    app.state.ctx = ctx
    return app


async def serve_web(port: int = 8600, settings: Settings | None = None,
                    open_browser: bool = True) -> int:
    """Web 控制台入口（HARD：仅 127.0.0.1）。"""
    try:
        import uvicorn
        from starlette.applications import Starlette  # noqa: F401 依赖探测
    except ImportError as exc:
        err(f"Web 依赖缺失（{exc}）；请安装: pip install 'recon-agent[web]'"
            "（或 uvicorn+starlette）")
        return 2

    # 端口占用预检（connect 探测，不占端口）：占用时显式报错而非静默退出
    import socket

    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.settimeout(0.5)
    occupied = probe.connect_ex(("127.0.0.1", int(port))) == 0
    probe.close()
    if occupied:
        err(f"端口 {port} 已被占用：请换 --web-port <其他端口>，或结束占用进程后重试")
        return 2

    ctx = WebContext(settings=settings)
    app = build_app(ctx)
    url = f"http://127.0.0.1:{int(port)}/"
    section("Web 控制台 · 极简科技风")
    ok("访问地址（直接在浏览器打开，无需令牌）:")
    print(url)
    warn("HARD：仅绑定 127.0.0.1 并只接受本机同源访问；L2/L3 确认码需在浏览器逐字输入")
    audit("web_server_start", {"port": int(port)})
    if open_browser:
        import threading
        import webbrowser

        threading.Timer(1.5, lambda: webbrowser.open(url)).start()
    config = uvicorn.Config(app, host="127.0.0.1", port=int(port), log_level="warning")
    server = uvicorn.Server(config)
    await server.serve()
    if not getattr(server, "started", False):
        err("Web 服务未能启动（检查上方日志；端口冲突时请换 --web-port）")
        return 2
    return 0
