"""Web 控制台测试：鉴权 / 扫描校验与同目标互斥 / 密钥脱敏 / 路径白名单 / 门控中继 / WS 流。"""
import asyncio
import contextlib
import json

import pytest
from starlette.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

import utils.logger as logger
from server.web_runtime import GateRelay, ScanManager, find_report_path
from server.web_server import WebContext, build_app
from utils.config import Settings

TOKEN = "test-token-abcdef"


def _settings():
    return Settings(LAB_MODE=True, FOFA_API_KEY="topsecret-abc")


@pytest.fixture()
def client(monkeypatch, tmp_path):
    monkeypatch.setattr("platforms.paths.get_config_dir", lambda: tmp_path / "cfg")
    monkeypatch.setattr("platforms.paths.get_output_dir", lambda: tmp_path / "reports")
    ctx = WebContext(settings=_settings(), token=TOKEN)
    app = build_app(ctx)
    with TestClient(app) as tc:
        yield tc


def _hdr():
    return {"X-Recon-Token": TOKEN}


# ---------- 鉴权 ----------
def test_api_requires_token(client):
    assert client.get("/api/state").status_code == 401
    assert client.get("/api/state", params={"token": "wrong"}).status_code == 401
    resp = client.get("/api/state", headers=_hdr())
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] and data["version"] and data["settings_summary"]["multi_agent_enabled"]


def test_index_served_without_token(client):
    resp = client.get("/")
    assert resp.status_code == 200
    assert b"recon-agent" in resp.content


# ---------- 扫描入口校验 ----------
def test_scan_start_requires_authorized(client):
    resp = client.post("/api/scan/start", headers=_hdr(),
                       json={"target": "example.com", "level": 1, "authorized": False})
    assert resp.status_code == 400
    assert "授权" in resp.json()["error"]


def test_scan_start_rejects_protected_tld(client):
    resp = client.post("/api/scan/start", headers=_hdr(),
                       json={"target": "example.gov.cn", "level": 1, "authorized": True})
    assert resp.status_code == 400
    assert "合规拦截" in resp.json()["error"]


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
    resp = client.get("/api/config", headers=_hdr())
    assert resp.status_code == 200
    body = resp.text
    assert "topsecret-abc" not in body
    assert "***" in body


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
    resp = client.post("/api/reports/diff", headers=_hdr(),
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


# ---------- 审计端点 ----------
def test_mcp_endpoint(client):
    resp = client.get("/api/mcp", headers=_hdr())
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] and data["server_info"]["name"] == "recon-agent"
    assert len(data["tool_schemas"]) > 20 and data["safety_policy"]


def test_audit_verify_endpoint(client):
    resp = client.post("/api/audit/verify", headers=_hdr())
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] and data["valid"]


# ---------- WebSocket ----------
def test_ws_rejects_bad_token(client):
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws"):
            pass


def test_ws_streams_log_broadcast(client):
    with client.websocket_connect(f"/ws?token={TOKEN}") as ws:
        logger.info("web-ws-smoke-line")
        msg = ws.receive_json()
        assert msg["type"] == "log"
        assert msg["text"] == "web-ws-smoke-line"
        ws.send_json({"type": "ping"})
        pong = ws.receive_json()
        assert pong["type"] == "pong"
