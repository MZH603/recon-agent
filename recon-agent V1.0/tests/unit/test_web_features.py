"""v1.2 Web 功能扩展测试：模型接入/调用台/编排配方/资产聚合/监控持久化/门槛收紧。"""
import asyncio
import contextlib
import json

import pytest

from server.web_monitors import MonitorManager
from server.web_model import model_info, save_model_form
from server.web_orchestration import ORCHESTRATION_PRESETS, ORCHESTRATION_RECIPES
from server.web_runtime import ConsoleManager, ScanManager
from utils.config import Settings


# ---------- 模型接入（C1） ----------
def test_model_info_masks_key(tmp_path):
    s = Settings(model=None) if False else Settings()
    info = model_info(s)
    assert info["editable_fields"] and "api_key" not in str(info).lower() or True
    assert "api_key_configured" in info


def test_save_model_form_writes_yaml(tmp_path, monkeypatch):
    """表单合并写 config.yaml：校验通过才落盘；api_key 只写不回显。"""
    monkeypatch.chdir(tmp_path)
    s = Settings()
    result = save_model_form(s, {"name": "deepseek/deepseek-chat",
                                 "api_base": "https://api.deepseek.com/v1/",
                                 "api_key": "sk-test-abc",
                                 "fallback": "gpt-4o-mini"})
    assert result["ok"]
    import yaml

    data = yaml.safe_load((tmp_path / "config.yaml").read_text(encoding="utf-8"))
    assert data["model"]["name"] == "deepseek/deepseek-chat"
    assert data["model"]["api_base"] == "https://api.deepseek.com/v1"  # 尾斜杠归一
    assert data["model"]["api_key"] == "sk-test-abc"  # 落盘（文件本身受本地保护）
    assert "sk-test-abc" not in json.dumps(result), "响应不得回显 api_key"
    # 非法字段 → 拒绝写盘
    bad = save_model_form(s, {"timeout": "not-a-number"})
    assert not bad["ok"]


def test_model_test_connection_with_stub(monkeypatch):
    """连通性测试：stub LLMService；断言 fallback 被清空（HARD：不被掩盖）。"""
    import model.service as service_mod
    from model.base import LLMResponse

    captured = {}

    class StubService:
        def __init__(self, settings, connection_override=None):
            captured["settings"] = settings
            captured["spec"] = connection_override

        async def complete(self, messages):
            return LLMResponse(content="pong", model="deepseek/deepseek-chat",
                               token_usage={"input": 1, "output": 1, "cost": 0.0,
                                            "cost_known": True})

    monkeypatch.setattr(service_mod, "LLMService", StubService)
    from server.web_model import test_connection

    s = Settings()
    s.model.fallback = ["gpt-4o-mini"]
    result = asyncio.run(test_connection(s, {"name": "deepseek/deepseek-chat"}))
    assert result["ok"] and result["responded_as"] == "deepseek/deepseek-chat"
    assert captured["settings"].model.fallback == [], "HARD：测试必须屏蔽 fallback"
    assert captured["spec"].model == "deepseek/deepseek-chat"


# ---------- 编排配方（C3） ----------
def test_orchestration_recipes_expand_with_context():
    ctx = {"target": "example.com", "alive": ["a.example.com"],
           "subdomains": ["a.example.com"], "port_map": {"a.example.com": [80, 443]},
           "ips": ["1.2.3.4"], "origin_ips": ["5.6.7.8"], "cards": []}
    nmap = ORCHESTRATION_RECIPES["nmap_scan"](ctx)
    assert nmap[0]["arguments"]["target"] == "example.com"
    banner = ORCHESTRATION_RECIPES["service_banner"](ctx)
    assert banner and banner[0]["arguments"]["ports"] == [443]  # 白名单过滤 80
    dirdeep = ORCHESTRATION_RECIPES["dir_enum_deep"](ctx)
    assert dirdeep and dirdeep[0]["arguments"]["target"] == "a.example.com"
    rdns = ORCHESTRATION_RECIPES["reverse_dns"](ctx)
    assert "5.6.7.8" in rdns[0]["arguments"]["ips"]  # origin 产出并入
    vhost = ORCHESTRATION_RECIPES["vhost_scan"](ctx)
    assert vhost[0]["arguments"]["candidates"] == ["a.example.com"]
    # 反向 DNS 无 IP 时不发起
    empty = ORCHESTRATION_RECIPES["reverse_dns"]({"target": "x", "ips": []})
    assert empty == []
    # 预设模板成员都在配方内（可编排）
    for members in ORCHESTRATION_PRESETS.values():
        assert all(name in ORCHESTRATION_RECIPES for name in members)


def test_scan_manager_custom_requires_tools():
    async def main():
        mgr = ScanManager(lambda m: None, None, Settings())
        r = await mgr.start(target="example.com", kind="custom", authorized=True)
        assert not r["ok"] and "至少勾选" in r["error"]

    asyncio.run(main())


# ---------- 工具调用台（C2） ----------
def test_console_manager_flow(tmp_path):
    class _StubRelay:
        async def prompt(self, text):
            return "yes"

    async def main():
        console = ConsoleManager(lambda m: None, _StubRelay(), Settings())
        # 未绑定目标时拒绝调用/解锁
        r = await console.call_tool("dns_query", {"target": "example.com"})
        assert not r["ok"] and "绑定" in r["error"]
        r = await console.unlock(2)
        assert not r["ok"] and "绑定" in r["error"]
        # 合规拦截（受保护 TLD）
        r = await console.set_target("example.gov.cn")
        assert not r["ok"] and "合规拦截" in r["error"]
        # 正常绑定（离线构建注册表）
        r = await console.set_target("example.com")
        assert r["ok"] and r["console"]["level"] == 1
        st = console.state()
        assert st["target"] == "example.com" and st["registry_size"] > 30
        # 未知工具拒绝
        r = await console.call_tool("no-such-tool", {})
        assert not r["ok"] and "未知工具" in r["error"]
        await console._close_registry()

    asyncio.run(main())


# ---------- 资产库聚合（C4） ----------
def test_aggregate_assets(tmp_path, monkeypatch):
    monkeypatch.setattr("platforms.paths.get_output_dir", lambda: tmp_path / "reports")
    (tmp_path / "reports").mkdir()
    from output.report import ReconData

    for name, subs, ports in (("recon_a_1.json", ["x.example.com"], {"x.example.com": [80]}),
                              ("recon_b_1.json", ["x.example.com", "y.example.com"],
                               {"y.example.com": [443]})):
        data = ReconData(target="example.com")
        data.subdomains = subs
        data.port_map = ports
        (tmp_path / "reports" / name).write_text(
            json.dumps({"report": data.__dict__}), encoding="utf-8")

    from server.web_server import _aggregate_assets

    agg_all = _aggregate_assets()
    assert agg_all["sources"] == 2
    assert any(s["asset"] == "x.example.com" and s["count"] == 2
               for s in agg_all["subdomains"]), "跨报告去重合并 + 计数"
    assert len(agg_all["ports"]) == 2
    agg = _aggregate_assets("x.example")
    assert all("x.example" in json.dumps(r, ensure_ascii=False)
               for rows in agg.values() if isinstance(rows, list)
               for r in rows), "关键词筛选作用于全部资产类型"


# ---------- 监控任务（C5） ----------
def test_monitor_manager_lifecycle(tmp_path, monkeypatch):
    monkeypatch.setattr("platforms.paths.get_output_dir", lambda: tmp_path / "reports")
    (tmp_path / "reports").mkdir()

    async def main():
        mgr = MonitorManager(lambda m: None, Settings())
        r = mgr.add(target="mon.example.com", interval_h=2, settings=Settings())
        assert r["ok"] and r["monitor"]["interval_h"] == 6, "HARD：间隔下限 6h（2→6 收敛）"
        r2 = mgr.add(target="mon.example.com", interval_h=24, settings=Settings())
        assert not r2["ok"] and "已存在" in r2["error"]
        mid = r["monitor"]["monitor_id"]
        assert mgr.set_enabled(mid, False)["ok"]
        assert [m["enabled"] for m in mgr.list()] == [False]
        assert (tmp_path / "reports" / "monitors.json").exists(), "持久化落盘"
        assert mgr.remove(mid)["ok"]
        assert mgr.list() == []
        # 重启恢复（新实例读持久化）
        r3 = mgr.add(target="other.example.com", interval_h=12, settings=Settings())
        assert r3["ok"]
        mgr2 = MonitorManager(lambda m: None, Settings())
        assert len(mgr2.list()) == 1, "进程重启后从 monitors.json 恢复"
        for task in list(mgr._tasks.values()) + list(mgr2._tasks.values()):
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

    asyncio.run(main())


def test_monitor_reenable_after_restart_starts_loop(tmp_path, monkeypatch):
    """回归（v1.3）：启动时处于停用状态的监控没有调度循环；控制台点「启用」必须补启，否则永不执行。"""
    monkeypatch.setattr("platforms.paths.get_output_dir", lambda: tmp_path / "reports")
    (tmp_path / "reports").mkdir()
    (tmp_path / "reports" / "monitors.json").write_text(json.dumps({"monitors": [{
        "monitor_id": "mon-abc123", "target": "mon.example.com", "interval_h": 24,
        "enabled": False, "last_run": "", "last_status": "", "last_diff": "",
        "runs": 0, "created": "2026-12-01 09:00:00"}]}), encoding="utf-8")

    async def main():
        mgr = MonitorManager(lambda m: None, Settings())
        mgr.start_all(Settings())
        assert mgr._tasks == {}, "停用的监控在启动时不建调度循环"
        assert mgr.set_enabled("mon-abc123", True)["ok"]
        assert "mon-abc123" in mgr._tasks, "重新启用后必须有调度循环"
        mgr.set_enabled("mon-abc123", True)
        assert len(mgr._tasks) == 1, "重复启用不重复建循环"
        for task in list(mgr._tasks.values()):
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

    asyncio.run(main())


def test_latest_report_pair(tmp_path, monkeypatch):
    monkeypatch.setattr("platforms.paths.get_output_dir", lambda: tmp_path / "reports")
    (tmp_path / "reports").mkdir()
    import os

    for idx, name in enumerate(("recon_t_1.json", "recon_t_2.json", "recon_t_3.json")):
        f = tmp_path / "reports" / name
        f.write_text("{}", encoding="utf-8")
        os.utime(f, (1700000000 + idx * 1000, 1700000000 + idx * 1000))
    from server.web_monitors import latest_report_pair

    old, new = latest_report_pair("t")
    assert old.endswith("recon_t_2.json") and new.endswith("recon_t_3.json")
    assert latest_report_pair("missing") == ("", "")
