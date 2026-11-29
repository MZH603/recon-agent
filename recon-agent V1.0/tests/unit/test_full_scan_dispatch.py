"""full_scan.run 分发器测试：默认多 agent 编排 / --serial 回退 / agents 参数透传。"""
import asyncio

import scripts.full_scan as fs
from core.multiagent import coordinator as coord_mod
from utils.config import Settings


class FakeRegistry:
    calls = 0
    successes = 0

    async def aclose(self) -> None:
        return None

    async def execute(self, call):
        from tools.base import ToolResult

        return ToolResult.err(call.name, "offline")


def _patch_offline(monkeypatch, tmp_path):
    """离线化：真实注册表/落盘/输出目录全部替换（不触网、不污染仓库目录）。"""
    monkeypatch.setattr(fs, "build_default", lambda s, g, t: FakeRegistry())
    monkeypatch.setattr(fs, "save_state", lambda *_a: None)
    import platforms.paths as paths_mod

    monkeypatch.setattr(paths_mod, "get_output_dir", lambda: tmp_path / "reports")


def test_run_dispatches_to_coordinator_by_default(monkeypatch, tmp_path):
    """MULTI_AGENT_ENABLED=True（默认）→ run 走 ScanCoordinator 四阶段。"""
    _patch_offline(monkeypatch, tmp_path)
    called: dict = {}

    async def fake_passive(self):
        called["passive"] = self.pool
        return ["a.example.com"]

    async def fake_port(self, alive):
        called["port"] = list(alive)

    async def fake_fp(self, alive, done):
        called["fp"] = True

    async def fake_active(self, alive):
        called["active"] = True

    monkeypatch.setattr(coord_mod.ScanCoordinator, "passive_phase", fake_passive)
    monkeypatch.setattr(coord_mod.ScanCoordinator, "port_phase", fake_port)
    monkeypatch.setattr(coord_mod.ScanCoordinator, "fingerprint_phase", fake_fp)
    monkeypatch.setattr(coord_mod.ScanCoordinator, "active_phase", fake_active)

    settings = Settings(MULTI_AGENT_ENABLED=True, AGENT_POOL_DEFAULT=2)
    rc = asyncio.run(fs.run("example.com", True, 1, True, "", settings, agents=2))

    assert rc == 0
    assert called["passive"] == 2, "agents 参数必须透传到协调器池"
    assert called["port"] == ["a.example.com"]
    assert "fp" not in called and "active" not in called, "level=1 不得进入 L2/L3 阶段"


def test_run_serial_flag_falls_back(monkeypatch, tmp_path):
    """--serial → run_serial（v1.1 串行路径），不走协调器。"""
    _patch_offline(monkeypatch, tmp_path)
    called: dict = {}

    async def fake_serial(*a, **k):
        called["rc"] = 0
        return 0

    monkeypatch.setattr(fs, "run_serial", fake_serial)

    rc = asyncio.run(fs.run("example.com", True, 1, True, "", Settings(), serial=True))
    assert rc == 0 and called.get("rc") == 0


def test_run_disabled_setting_falls_back(monkeypatch, tmp_path):
    """MULTI_AGENT_ENABLED=False（config.yaml 显式关闭）→ 同样走串行路径。"""
    _patch_offline(monkeypatch, tmp_path)
    called: dict = {}

    async def fake_serial(*a, **k):
        called["rc"] = 0
        return 0

    monkeypatch.setattr(fs, "run_serial", fake_serial)

    rc = asyncio.run(fs.run("example.com", True, 1, True, "",
                            Settings(MULTI_AGENT_ENABLED=False)))
    assert rc == 0 and called.get("rc") == 0


def test_run_requires_authorized():
    """未声明 --authorized 直接拒绝（HARD，两路径一致）。"""
    rc = asyncio.run(fs.run("example.com", False, 1, True, "", Settings()))
    assert rc == 2
