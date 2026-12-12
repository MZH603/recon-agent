"""MCP 服务器测试（协议 / 守卫链一致性 / stdio 端到端握手）。"""
import asyncio
import io
import json

from server.mcp_server import MCPProtocol
from server.tools_bridge import MCPBridge
from utils.config import get_settings


def make_protocol(roots=("example.com",), allow_l1=False) -> MCPProtocol:
    return MCPProtocol(MCPBridge(get_settings(), list(roots), allow_l1))


def test_initialize_negotiates_protocol_version():
    protocol = make_protocol()
    resp = asyncio.run(protocol.handle({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-03-26", "capabilities": {},
                   "clientInfo": {"name": "claude", "version": "1"}}}))
    assert resp["result"]["protocolVersion"] == "2025-03-26"
    assert resp["result"]["serverInfo"]["name"] == "recon-agent"
    assert "tools" in resp["result"]["capabilities"]


def test_tools_list_exposes_schemas_and_policy():
    protocol = make_protocol()
    resp = asyncio.run(protocol.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))
    names = {t["name"] for t in resp["result"]["tools"]}
    assert {"dns_query", "fingerprint", "httpx_probe", "nmap_scan",
            "recon_safety_policy"} <= names
    for tool in resp["result"]["tools"]:
        assert "inputSchema" in tool and "description" in tool


def test_notifications_return_none():
    protocol = make_protocol()
    assert asyncio.run(protocol.handle(
        {"jsonrpc": "2.0", "method": "notifications/initialized"})) is None


def test_unknown_method_returns_32601():
    protocol = make_protocol()
    resp = asyncio.run(protocol.handle({"jsonrpc": "2.0", "id": 9, "method": "resources/list"}))
    assert resp["error"]["code"] == -32601


def test_ping():
    protocol = make_protocol()
    resp = asyncio.run(protocol.handle({"jsonrpc": "2.0", "id": 3, "method": "ping"}))
    assert resp["result"] == {}


def test_call_scope_reject_outside_roots():
    # HARD: 外部 Agent 调用同样受范围硬拦截
    protocol = make_protocol(roots=("example.com",))
    resp = asyncio.run(protocol.handle({
        "jsonrpc": "2.0", "id": 4, "method": "tools/call",
        "params": {"name": "dns_query", "arguments": {"target": "evil.com"}}}))
    assert resp["result"]["isError"] is True
    assert "[范围拦截]" in resp["result"]["content"][0]["text"]


def test_call_gate_denies_l1_without_allow_l1():
    # HARD: MCP 未放行 L1 → nmap_scan 被门控拒绝
    protocol = make_protocol(roots=("example.com",), allow_l1=False)
    resp = asyncio.run(protocol.handle({
        "jsonrpc": "2.0", "id": 5, "method": "tools/call",
        "params": {"name": "nmap_scan",
                   "arguments": {"target": "sub.example.com", "ports": "80,443"}}}))
    assert resp["result"]["isError"] is True
    assert "[门控]" in resp["result"]["content"][0]["text"]


def test_call_schema_error_is_explicit():
    # Schema 校验失败显式回填（不猜测），错误可读
    protocol = make_protocol(roots=("example.com",))
    resp = asyncio.run(protocol.handle({
        "jsonrpc": "2.0", "id": 6, "method": "tools/call",
        "params": {"name": "dns_query", "arguments": {"target": "example.com", "rtype": "AXFR"}}}))
    assert resp["result"]["isError"] is True
    assert "参数校验失败" in resp["result"]["content"][0]["text"]


def test_policy_tool_returns_text():
    protocol = make_protocol()
    resp = asyncio.run(protocol.handle({
        "jsonrpc": "2.0", "id": 7, "method": "tools/call",
        "params": {"name": "recon_safety_policy", "arguments": {}}}))
    assert resp["result"]["isError"] is False
    assert "安全策略" in resp["result"]["content"][0]["text"]


def test_stdio_end_to_end_handshake(monkeypatch, capsys):
    # 端到端：initialize → tools/list，经真实 serve() 循环（EOF 退出）
    from server import mcp_server

    frames = "\n".join([
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {"protocolVersion": "2024-11-05"}}),
        json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        "",
    ])
    monkeypatch.setattr(mcp_server.sys, "stdin", io.StringIO(frames))
    ret = asyncio.run(mcp_server.serve(["example.com"], allow_l1=False))
    assert ret == 0
    out = capsys.readouterr().out.strip().splitlines()
    assert len(out) == 2  # 通知不回应（HARD：协议帧纯净）
    hello = json.loads(out[0])
    assert hello["result"]["serverInfo"]["version"] == "1.0.0"
    tools = json.loads(out[1])
    assert any(t["name"] == "dns_query" for t in tools["result"]["tools"])


# ---------- 全功能模式：扫描深度由启动参数显式声明，调用方无法自行提升 ----------

def _bridge(tmp_path, monkeypatch, **kw) -> MCPBridge:
    """签名文件隔离到临时目录（unlock 会写 auth/<hash>.sig）。"""
    import gate.scan_gate as gate_mod

    monkeypatch.setattr(gate_mod, "get_auth_dir", lambda: tmp_path)
    return MCPBridge(get_settings(), ["example.com"], **kw)


def _call(bridge: MCPBridge, name: str, arguments: dict) -> dict:
    resp = asyncio.run(MCPProtocol(bridge).handle({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": name, "arguments": arguments}}))
    return resp["result"]


def _stub_run(monkeypatch, tool, ran: list) -> None:
    """桩掉工具本体（零网络）：只记录被调用的工具与目标。"""
    from tools.base import ToolResult

    async def fake_run(self, params):
        ran.append((self.name, params.target))
        return ToolResult(name=self.name, success=True, data={"stub": True})

    monkeypatch.setattr(type(tool), "run", fake_run)


def _text(result: dict) -> str:
    return result["content"][0]["text"]


def test_allow_l3_unlocks_full_matrix_with_signature(tmp_path, monkeypatch):
    bridge = _bridge(tmp_path, monkeypatch, max_level=3)
    assert bridge.level == 3 and bridge._gate.verify_signature()
    sig = json.loads(next(tmp_path.glob("*.sig")).read_text(encoding="utf-8"))
    assert sig["level"] == 3 and sig["target"] == "__mcp_session__"
    calls = [("dns_query", {"target": "example.com"}),                     # L1
             ("dir_enum", {"target": "example.com"}),                      # L2
             ("service_banner", {"target": "example.com", "ports": [443]}),  # L3
             ("api_doc_probe", {"target": "example.com"})]                 # L3
    ran = []
    for name, arguments in calls:
        tool = bridge._registry().get(name)
        assert tool is not None, name
        _stub_run(monkeypatch, tool, ran)
        result = _call(bridge, name, arguments)
        assert result["isError"] is False, (name, _text(result))
    assert ran == [(name, "example.com") for name, _ in calls], "全矩阵按声明级别放行"
    asyncio.run(bridge.aclose())


def test_allow_l2_unlocks_l2_but_keeps_l3_gated(tmp_path, monkeypatch):
    bridge = _bridge(tmp_path, monkeypatch, max_level=2)
    ran = []
    for name in ("dir_enum", "api_doc_probe"):
        _stub_run(monkeypatch, bridge._registry().get(name), ran)
    assert _call(bridge, "dir_enum", {"target": "example.com"})["isError"] is False
    denied = _call(bridge, "api_doc_probe", {"target": "example.com"})
    assert denied["isError"] is True and "[门控]" in _text(denied) and "L3" in _text(denied)
    assert [n for n, _ in ran] == ["dir_enum"], "超出声明级别的工具不执行"
    asyncio.run(bridge.aclose())


def test_allow_l1_cannot_reach_l2(tmp_path, monkeypatch):
    bridge = _bridge(tmp_path, monkeypatch, allow_l1=True)
    assert bridge.level == 1
    ran = []
    _stub_run(monkeypatch, bridge._registry().get("dir_enum"), ran)
    denied = _call(bridge, "dir_enum", {"target": "example.com"})
    assert denied["isError"] is True and "L1 不足（需 L2）" in _text(denied)
    assert ran == []
    asyncio.run(bridge.aclose())


def test_policy_reports_session_level_and_scope(tmp_path, monkeypatch):
    full = _bridge(tmp_path, monkeypatch, max_level=3)
    text = _text(_call(full, "recon_safety_policy", {}))
    assert "授权级别 L3" in text and "example.com" in text and "--allow-l3" in text
    none = _bridge(tmp_path, monkeypatch)
    assert "授权级别 L0" in _text(_call(none, "recon_safety_policy", {}))
    asyncio.run(full.aclose())
    asyncio.run(none.aclose())


def test_cli_flags_declare_the_level_ceiling(monkeypatch):
    from server import mcp_server

    captured = {}

    async def fake_serve(roots, allow_l1=False, settings=None, *, max_level=None):
        captured.update(roots=roots, allow_l1=allow_l1, max_level=max_level)
        return 0

    monkeypatch.setattr(mcp_server, "serve", fake_serve)
    assert mcp_server.main(["--authorized-for", "a.com,b.com", "--allow-l1", "--allow-l3"]) == 0
    assert captured == {"roots": ["a.com", "b.com"], "allow_l1": True, "max_level": 3}, "最高者生效"
    assert mcp_server.main(["--authorized-for", "a.com"]) == 0
    assert captured["max_level"] == 0 and captured["allow_l1"] is False, "未声明 → 仅本地工具"
    assert mcp_server.main(["--allow-l2"]) == 0 and captured["max_level"] == 2
    assert mcp_server.main(["--bogus"]) == 2
