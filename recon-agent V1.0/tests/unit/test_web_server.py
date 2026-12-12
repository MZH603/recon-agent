"""Web 控制台测试：鉴权 / 扫描校验与同目标互斥 / 密钥脱敏 / 路径白名单 / 门控中继 / WS 流。"""
import asyncio
import contextlib
import json
import time

import pytest
from starlette.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

import utils.logger as logger
from server.web_runtime import GateRelay, ScanManager, find_report_path
from server.web_server import WebContext, build_app
from utils.config import Settings

def _settings():
    return Settings(LAB_MODE=True, FOFA_API_KEY="topsecret-abc")


@pytest.fixture()
def client(monkeypatch, tmp_path):
    monkeypatch.setattr("platforms.paths.get_config_dir", lambda: tmp_path / "cfg")
    monkeypatch.setattr("platforms.paths.get_output_dir", lambda: tmp_path / "reports")
    ctx = WebContext(settings=_settings())
    app = build_app(ctx)
    # 直接访问模式：Host 必须是环路地址（中间件校验），TestClient 默认 testserver 会被拒
    with TestClient(app, base_url="http://127.0.0.1:8600") as tc:
        yield tc


# ---------- 直接访问 + 环路同源边界 ----------
def test_api_allows_direct_access(client):
    """直接访问模式：无访问令牌、无任何自定义头也能取状态。"""
    resp = client.get("/api/state")
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] and data["version"] and data["settings_summary"]["multi_agent_enabled"]


def test_index_served_directly(client):
    resp = client.get("/")
    assert resp.status_code == 200
    assert b"recon-agent" in resp.content


def test_rejects_foreign_host(client):
    """Host 非环路（DNS rebinding 形态）→ 400，不进入处理器。"""
    resp = client.get("/api/state", headers={"host": "evil.example"})
    assert resp.status_code == 400
    body = resp.json()
    assert not body["ok"] and "127.0.0.1" in body["error"]


def test_rejects_cross_origin_post(client):
    """跨站 Origin（本机网页 CSRF 形态）→ 403，且请求不落到处理器。"""
    resp = client.post("/api/scan/start", headers={"origin": "http://evil.example"},
                       json={"target": "example.com", "level": 1, "authorized": True})
    assert resp.status_code == 403
    assert not resp.json()["ok"]
    assert client.get("/api/scans").json()["scans"] == [], "跨站请求不得启动扫描"


def test_allows_same_origin_post(client):
    """同源 Origin 放行：处理器照常执行（此处因未确认授权而 400 拒绝启动）。"""
    resp = client.post("/api/scan/start", headers={"origin": "http://127.0.0.1:8600"},
                       json={"target": "example.com", "level": 1, "authorized": False})
    assert resp.status_code == 400
    assert "授权" in resp.json()["error"]


def test_rejects_cross_site_fetch_metadata(client):
    """浏览器跨站 GET 会带 Sec-Fetch-Site: cross-site（不受 Origin 缺失放行影响）。"""
    resp = client.get("/api/state", headers={"sec-fetch-site": "cross-site"})
    assert resp.status_code == 403


def test_websocket_rejects_cross_origin(client):
    """WS 握手同样过中间件：跨站 Origin 在 accept 前被拒连。"""
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws", headers={"host": "127.0.0.1:8600",
                                                     "origin": "http://evil.example"}):
            pass


def test_origin_scheme_normalized_for_websocket():
    """回归：uvicorn 的 WS scope scheme 是 ws/wss，浏览器握手 Origin 是 http/https。

    严格相等会让正常本机 WS 被自己拒掉（表现为界面一直「重连中」），
    因此 ws→http、wss→https 归一后再比对。
    """
    from server.web_server import _same_loopback_origin as same

    assert same("http://127.0.0.1:8600", "127.0.0.1:8600", "ws")
    assert same("https://localhost:8600", "localhost:8600", "wss")
    assert same("http://127.0.0.1:8600", "127.0.0.1:8600", "http")
    assert not same("http://evil.example", "127.0.0.1:8600", "ws")
    assert not same("wss://127.0.0.1:8600", "127.0.0.1:8600", "ws"), "协议家族必须一致"
    assert not same("http://127.0.0.1:9999", "127.0.0.1:8600", "ws"), "端口必须一致"


def test_static_assets_revalidate_every_load(client):
    """前端由多个 ES 模块组成：index 与静态资源必须 no-cache（每次协商），避免升级后新旧模块混用。"""
    resp = client.get("/")
    assert resp.headers["cache-control"] == "no-cache"
    asset = client.get("/static/app.js")
    assert asset.status_code == 200 and asset.headers["cache-control"] == "no-cache"
    assert asset.headers.get("etag"), "协商缓存依赖 ETag"
    again = client.get("/static/app.js", headers={"If-None-Match": asset.headers["etag"]})
    assert again.status_code == 304, "未变更时走 304，不重复传正文"


# ---------- 扫描入口校验 ----------
def test_scan_start_requires_authorized(client):
    resp = client.post("/api/scan/start",
                       json={"target": "example.com", "level": 1, "authorized": False})
    assert resp.status_code == 400
    assert "授权" in resp.json()["error"]


def test_scan_start_rejects_protected_tld(client):
    resp = client.post("/api/scan/start",
                       json={"target": "example.gov.cn", "level": 1, "authorized": True})
    assert resp.status_code == 400
    assert "合规拦截" in resp.json()["error"]


def _wait_scan(client, scan_id: str, timeout: float = 5.0) -> dict:
    """轮询到指定扫描离开 running（任务在 TestClient 的事件循环线程内执行）。"""
    deadline = time.time() + timeout
    while time.time() < deadline:
        scan = next(s for s in client.get("/api/scans").json()["scans"]
                    if s["scan_id"] == scan_id)
        if scan["status"] != "running":
            return scan
        time.sleep(0.05)
    raise AssertionError(f"扫描 {scan_id} 未在 {timeout}s 内结束")


def test_scan_start_custom_mode_runs_orchestration(client, monkeypatch):
    """mode=custom + tools → kind=custom 且工具清单送达编排引擎。

    回归（v1.3 修复）：此前非 pipeline 一律按 cascade 启动且丢弃 tools，
    编排任务实际跑成 L1 级联、且永远不出现在编排列表。
    """
    import scripts.full_scan as full_scan
    import server.web_orchestration as orch

    cascade_calls, custom_calls = [], []

    async def fake_cascade(**kwargs):
        cascade_calls.append(kwargs["target"])
        return 0

    async def fake_custom(**kwargs):
        custom_calls.append(kwargs["tools"])
        logger.info("orch-tagged-line")
        return 0, {"fake": True}

    monkeypatch.setattr(full_scan, "run", fake_cascade)
    monkeypatch.setattr(orch, "run_custom_orchestration", fake_custom)
    tools = ["dns_enum", "wayback_urls"]
    resp = client.post("/api/scan/start", json={
        "target": "example.com", "mode": "custom", "tools": tools,
        "authorized": True, "auto_confirm": False, "agents": 2, "note": ""})
    assert resp.status_code == 200
    scan = resp.json()["scan"]
    assert scan["kind"] == "custom" and scan["tools"] == tools
    done = _wait_scan(client, scan["scan_id"])
    assert done["status"] == "done" and done["summary"] == {"fake": True}
    assert done["level"] == 3, "级别取所选工具最高级（dns_enum 为 L3）"
    assert custom_calls == [tools], "编排引擎必须收到工具清单"
    assert cascade_calls == [], "不得退化为级联扫描"
    kinds = [s["kind"] for s in client.get("/api/scans").json()["scans"]]
    assert kinds.count("custom") == 1, "编排列表按 kind=custom 筛选必须可见"
    # 扫描上下文内的日志带 scan_id（任务详情「执行过程」按此筛选）
    tagged = [e for e in client.app.state.ctx.tap.tail(200)
              if e.get("scan_id") == scan["scan_id"]]
    assert any(e["text"] == "orch-tagged-line" for e in tagged)


def test_scan_start_rejects_bad_mode_tools_agents(client):
    """未知模式 / 非数组 tools / 越界 agents 显式拒绝，不落到默认分支启动扫描。"""
    base = {"target": "example.com", "authorized": True}
    resp = client.post("/api/scan/start", json={**base, "mode": "bogus"})
    assert resp.status_code == 400 and "未知扫描模式" in resp.json()["error"]
    resp = client.post("/api/scan/start",
                       json={**base, "mode": "custom", "tools": "dns_enum"})
    assert resp.status_code == 400 and "tools" in resp.json()["error"]
    for agents in (9, 0, "many"):
        resp = client.post("/api/scan/start", json={**base, "agents": agents})
        assert resp.status_code == 400 and "agents" in resp.json()["error"]
    assert client.get("/api/scans").json()["scans"] == []


def test_scan_manager_same_target_mutex(monkeypatch):
    """同目标互斥（不同目标可并行）；优雅中止与强制取消生效。"""
    started = {}

    async def fake_cascade(**kwargs):
        started[kwargs["target"]] = started.get(kwargs["target"], 0) + 1
        await asyncio.sleep(1.0)
        return 0

    monkeypatch.setattr("scripts.full_scan.run", fake_cascade)

    async def main():
        relay = GateRelay(lambda m: None)
        mgr = ScanManager(lambda m: None, relay, _settings())
        r1 = await mgr.start(target="a.example.com", level=1, authorized=True,
                             settings=_settings())
        assert r1["ok"]
        r2 = await mgr.start(target="a.example.com", level=1, authorized=True,
                             settings=_settings())
        assert not r2["ok"] and "互斥" in r2["error"]
        r3 = await mgr.start(target="b.example.com", level=1, authorized=True,
                             settings=_settings())
        assert r3["ok"], "不同目标可并行"
        sid1, sid3 = r1["scan"]["scan_id"], r3["scan"]["scan_id"]
        assert mgr.abort_graceful(sid1)["ok"]
        assert mgr.cancel(sid3)["ok"]
        rec1, rec3 = mgr._scans[sid1], mgr._scans[sid3]
        with contextlib.suppress(asyncio.CancelledError):
            await rec3["task"]  # 未起跑即取消 → 任务直接 CancelledError
        with contextlib.suppress(asyncio.CancelledError):
            await rec1["task"]
        assert rec1["gate"].current_level() == 0, "优雅中止 → gate.abort()（HARD 不可撤销）"
        assert rec3["status"] == "cancelled"

    asyncio.run(main())


# ---------- 密钥脱敏 ----------
def test_config_response_masks_secrets(client):
    resp = client.get("/api/config")
    assert resp.status_code == 200
    body = resp.text
    assert "topsecret-abc" not in body
    assert "***" in body


def test_config_response_masks_proxy_credentials(client):
    # 代理 URL 内嵌凭据在 masked 与 raw 两处都必须打码（HARD：任何响应中密钥一律脱敏）；
    # 注释行是模板示例、*_env 是变量名引用，都不属于凭据本身。
    # 保存时由 _restore_raw_secrets 用磁盘原值回填，编辑保存不会丢配置。
    body = client.get("/api/config").json()
    masked = json.dumps(body["masked"], ensure_ascii=False)
    assert "user:pass@" not in masked
    active = [ln for ln in body["raw"].splitlines() if not ln.lstrip().startswith("#")]
    raw_active = "\n".join(active)
    assert "user:pass@" not in raw_active
    assert "api_key_env: ***" not in raw_active
    assert '"***"' in raw_active        # 敏感键值打码且保留引号风格


# ---------- 报告路径白名单 ----------
def test_find_report_path_whitelist(monkeypatch, tmp_path):
    out = tmp_path / "reports"
    out.mkdir()
    monkeypatch.setattr("platforms.paths.get_output_dir", lambda: out)
    (out / "recon_x_20260101_000000.json").write_text("{}", encoding="utf-8")
    (out / "audit.log").write_text("x", encoding="utf-8")

    assert find_report_path("recon_x_20260101_000000.json") is not None
    assert find_report_path("../audit.log") is None          # 穿越
    assert find_report_path("audit.log") is None             # 前缀白名单
    assert find_report_path("recon_x.json/../../secret") is None
    assert find_report_path("recon_missing.json") is None    # 不存在


def test_report_diff_endpoint(client, monkeypatch, tmp_path):
    monkeypatch.setattr("platforms.paths.get_output_dir", lambda: tmp_path / "reports")
    (tmp_path / "reports").mkdir(exist_ok=True)
    from output.report import ReconData

    for name, subs in (("recon_old_1.json", ["a.example.com"]),
                       ("recon_new_1.json", ["a.example.com", "b.example.com"])):
        data = ReconData(target="example.com")
        data.subdomains = subs
        (tmp_path / "reports" / name).write_text(
            json.dumps({"report": data.__dict__}), encoding="utf-8")
    resp = client.post("/api/reports/diff",
                       json={"old": "recon_old_1.json", "new": "recon_new_1.json"})
    assert resp.status_code == 200
    assert "b.example.com" in resp.json()["markdown"]


# ---------- 门控中继 ----------
def test_gate_relay_resolves_prompt():
    async def main():
        relay = GateRelay(lambda m: None)
        task = asyncio.create_task(relay.prompt("请输入 CONFIRM 2："))
        await asyncio.sleep(0)
        pending = relay.pending_prompts()
        assert len(pending) == 1
        request_id = pending[0]["request_id"]
        assert relay.answer(request_id, "CONFIRM 2")
        assert await task == "CONFIRM 2"
        assert relay.pending_prompts() == []
        assert not relay.answer("nonexistent", "x"), "未知 request_id 必须拒绝"
        assert not relay.answer(request_id, "again"), "已应答的 request_id 不可重复解析"

    asyncio.run(main())


def test_gate_relay_pending_prompt_keeps_text():
    """WS 重连重放的未应答提示必须带原文（否则浏览器只能看到「提示内容缺失」，
    操作者无法知道自己正在确认什么——HARD 门控语义下不可接受）。"""
    async def main():
        relay = GateRelay(lambda m: None)
        task = asyncio.create_task(relay.prompt("请输入 CONFIRM L2："))
        await asyncio.sleep(0)
        pending = relay.pending_prompts()
        assert pending[0]["prompt"] == "请输入 CONFIRM L2："
        assert relay.answer(pending[0]["request_id"], "yes")
        assert await task == "yes"
        assert relay.pending_prompts() == []

    asyncio.run(main())


def test_log_tap_seqs_and_tags_scan_logs():
    """日志 seq 单调递增（WS 重连重放去重）；扫描上下文内的日志带 scan_id 标签。"""
    from server.web_runtime import LogTap, log_source

    async def main():
        tap = LogTap(asyncio.get_running_loop())
        try:
            logger.info("plain-line")
            with log_source("scan", "scan-7"):
                logger.info("scan-line")
            logger.ok("after-line")
            entries = tap.tail(10)
        finally:
            tap.close()
        seqs = [e["seq"] for e in entries]
        assert seqs == sorted(seqs) and len(set(seqs)) == 3
        by_text = {e["text"]: e for e in entries}
        assert "scan_id" not in by_text["plain-line"] and "scan_id" not in by_text["after-line"]
        assert by_text["scan-line"]["scan_id"] == "scan-7", "来源标签仅作用于 with 块内"
        # 不同 kind 落在不同键（scan_id / session_id），互不串扰
        tap2 = LogTap(asyncio.get_running_loop())
        try:
            with log_source("session", "sess-1"):
                logger.warn("session-line")
            entry = tap2.tail(1)[0]
        finally:
            tap2.close()
        assert entry["session_id"] == "sess-1" and "scan_id" not in entry

    asyncio.run(main())


# ---------- 审计端点 ----------
def test_mcp_endpoint(client):
    resp = client.get("/api/mcp")
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] and data["server_info"]["name"] == "recon-agent"
    assert len(data["tool_schemas"]) > 20 and data["safety_policy"]


def test_tools_endpoint_returns_presets(client):
    """/api/tools 随目录下发编排预设（单一事实来源），成员均为可编排工具。"""
    from server.web_orchestration import ORCHESTRATION_PRESETS

    data = client.get("/api/tools").json()
    assert [p["id"] for p in data["presets"]] == list(ORCHESTRATION_PRESETS)
    by_name = {t["name"]: t for t in data["tools"]}
    assert data["externals"], "外部工具探测结果随目录下发"
    for preset in data["presets"]:
        assert preset["label"] and preset["label"] != preset["id"], "预设必须有中文名"
        assert preset["tools"] == ORCHESTRATION_PRESETS[preset["id"]]
        assert all(by_name[name]["orchestratable"] for name in preset["tools"])
        assert all("input_schema" in by_name[name] for name in by_name), "schema 供动态表单"


def test_audit_verify_endpoint(client):
    resp = client.post("/api/audit/verify")
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] and data["valid"]


# ---------- WebSocket ----------
def test_ws_streams_log_broadcast(client):
    # TestClient.websocket_connect 固定 join 到 ws://testserver，Host 会被中间件拒绝，
    # 因此显式传环路 Host + 浏览器实际会带的 Origin（真实连接 ws://127.0.0.1:8600/ws 同此）
    with client.websocket_connect("/ws", headers={"host": "127.0.0.1:8600",
                                                 "origin": "http://127.0.0.1:8600"}) as ws:
        logger.info("web-ws-smoke-line")
        # 日志帧与握手帧（hello，重放之后发送）可能任意交错：两帧都必须到达
        seen, hello = None, None
        while seen is None or hello is None:
            msg = ws.receive_json()
            if msg["type"] == "log" and msg["text"] == "web-ws-smoke-line":
                seen = msg
            elif msg["type"] == "hello":
                hello = msg
        assert seen["level"] == "info" and isinstance(seen["seq"], int)
        # started_at 标识服务进程（前端据此识别重启并重置 seq 去重基线）
        assert hello["started_at"] == client.app.state.ctx.started_at
        ws.send_json({"type": "ping"})
        pong = ws.receive_json()
        assert pong["type"] == "pong"
