"""监控任务引擎（v1.2 Web 控制台「监控」面板后端，对标 ARL 轮次监控）。

每监控 = {target, interval_h, enabled}：后台 asyncio 循环按间隔触发一次 L1
流水线扫描（经 ScanManager.start 复用同目标互斥），完成后自动 diff 最近两份
同目标报告 → diff md 落盘 reports/ → webhook 通知（config.NOTIFY_WEBHOOK_URL）。

持久化：reports/monitors.json（reports/ 永不被清理；audit.log 之外的唯一状态文件）。
HARD：监控只触发 L1 基础侦察（run_pipeline），绝不自动升级 L2/L3。
"""
from __future__ import annotations

import asyncio
import json
import secrets
import time
from pathlib import Path
from typing import Any, Callable

from utils.logger import audit, info, ok, warn
from utils.config import Settings

MONITOR_MIN_INTERVAL_H = 6   # HARD：监控最短间隔 6 小时（低扰动承诺）


def latest_report_pair(target: str) -> tuple[str, str]:
    """同目标最近两份报告 JSON（old, new）；不足两份返回 ('','')。"""
    from platforms.paths import get_output_dir

    safe = "".join(c if c.isalnum() else "_" for c in target)
    out = get_output_dir()
    if not out.exists():
        return "", ""
    hits = sorted(out.glob(f"recon_{safe}_*.json"), key=lambda p: p.stat().st_mtime,
                  reverse=True)
    if len(hits) < 2:
        return "", ""
    return str(hits[1]), str(hits[0])


def _monitors_path() -> Path:
    from platforms.paths import get_output_dir

    return get_output_dir() / "monitors.json"


def _load_monitors() -> list[dict]:
    path = _monitors_path()
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data.get("monitors", []) if isinstance(data, dict) else []
    except (OSError, json.JSONDecodeError):
        return []


def _save_monitors(monitors: list[dict]) -> None:
    path = _monitors_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"monitors": monitors}, ensure_ascii=False, indent=1),
                    encoding="utf-8", newline="")


async def notify_webhook(settings: Settings, payload: dict) -> bool:
    """任务事件 webhook 通知（无配置则跳过；失败仅审计不抛出）。"""
    url = (settings.NOTIFY_WEBHOOK_URL or "").strip()
    if not url:
        return False
    try:
        from platforms.sync_worker import run_sync
        from utils.http_client import http_post_json  # 若无则降级 urllib
    except ImportError:
        http_post_json = None
    try:
        if http_post_json is not None:
            await run_sync(http_post_json, url, payload, 10)
        else:
            import urllib.request

            def _post():
                req = urllib.request.Request(
                    url, data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                    headers={"Content-Type": "application/json"}, method="POST")
                with urllib.request.urlopen(req, timeout=10) as resp:
                    return resp.status
            from platforms.sync_worker import run_sync as _rs
            await _rs(_post)
        return True
    except Exception as exc:  # noqa: BLE001 —— 通知失败不影响任务
        warn(f"webhook 通知失败: {exc}"[:200])
        return False


class MonitorManager:
    """监控任务生命周期 + 调度循环（每监控独立 task，启停可热切换）。"""

    def __init__(self, broadcast: Callable[[dict], None], settings: Settings | None = None):
        self._broadcast = broadcast
        self.settings = settings
        self._tasks: dict[str, asyncio.Task] = {}
        for monitor in _load_monitors():
            monitor["running"] = False  # 进程重启后重新调度
        self._monitors: list[dict] = _load_monitors()

    # ---- 视图 ----
    def list(self) -> list[dict]:
        return [{k: m.get(k) for k in ("monitor_id", "target", "interval_h", "enabled",
                                       "last_run", "last_status", "last_diff",
                                       "runs", "created")}
                for m in self._monitors]

    def _public(self, rec: dict) -> dict:
        return {k: rec.get(k) for k in ("monitor_id", "target", "interval_h", "enabled",
                                        "last_run", "last_status", "last_diff",
                                        "runs", "created")}

    def _persist(self) -> None:
        _save_monitors([{k: m.get(k) for k in (
            "monitor_id", "target", "interval_h", "enabled", "last_run",
            "last_status", "last_diff", "runs", "created")} for m in self._monitors])

    # ---- 生命周期 ----
    def add(self, *, target: str, interval_h: int, settings: Settings) -> dict:
        interval_h = max(MONITOR_MIN_INTERVAL_H, int(interval_h))
        if any(m["target"] == target for m in self._monitors):
            return {"ok": False, "error": f"{target} 已存在监控任务"}
        rec = {"monitor_id": f"mon-{secrets.token_hex(3)}", "target": target,
               "interval_h": interval_h, "enabled": True, "last_run": "",
               "last_status": "", "last_diff": "", "runs": 0,
               "created": time.strftime("%Y-%m-%d %H:%M:%S")}
        self._monitors.append(rec)
        self._persist()
        self._start_loop(rec, settings)
        audit("web_monitor_add", {"target": target, "interval_h": interval_h})
        return {"ok": True, "monitor": self._public(rec),
                "message": f"监控已创建（间隔 {interval_h}h，仅 L1 基础侦察；"
                           "完成自动 diff 最近两份报告并通知 webhook）"}

    def remove(self, monitor_id: str) -> dict:
        rec = self._find(monitor_id)
        if rec is None:
            return {"ok": False, "error": "监控不存在"}
        task = self._tasks.pop(monitor_id, None)
        if task:
            task.cancel()
        self._monitors.remove(rec)
        self._persist()
        audit("web_monitor_remove", {"target": rec["target"]})
        return {"ok": True, "message": f"监控已删除: {rec['target']}"}

    def set_enabled(self, monitor_id: str, enabled: bool) -> dict:
        rec = self._find(monitor_id)
        if rec is None:
            return {"ok": False, "error": "监控不存在"}
        rec["enabled"] = bool(enabled)
        self._persist()
        # 服务启动时处于停用状态的监控没有调度循环：重新启用时必须补启，否则永远不会执行
        if rec["enabled"]:
            self._start_loop(rec, self.settings)
        return {"ok": True, "monitor": self._public(rec)}

    def _find(self, monitor_id: str) -> dict | None:
        return next((m for m in self._monitors if m["monitor_id"] == monitor_id), None)

    def start_all(self, settings: Settings) -> None:
        """服务启动时恢复全部 enabled 监控的调度循环。"""
        self.settings = settings or self.settings
        for rec in self._monitors:
            if rec.get("enabled"):
                self._start_loop(rec, settings)

    async def shutdown(self) -> None:
        for task in self._tasks.values():
            task.cancel()

    # ---- 调度循环 ----
    def _start_loop(self, rec: dict, settings: Settings) -> None:
        if rec["monitor_id"] in self._tasks:
            return
        self._tasks[rec["monitor_id"]] = asyncio.create_task(
            self._loop(rec, settings or self.settings))

    async def _loop(self, rec: dict, settings: Settings) -> None:
        interval_s = max(MONITOR_MIN_INTERVAL_H, int(rec["interval_h"])) * 3600
        # 首轮延迟 60s（避免服务启动即扫描）
        await asyncio.sleep(60)
        while True:
            if not rec.get("enabled"):
                await asyncio.sleep(60)
                continue
            try:
                await self._run_once(rec, settings)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 —— 单轮失败不终止监控循环
                rec["last_status"] = f"error: {str(exc)[:120]}"
                self._persist()
            await asyncio.sleep(interval_s)

    async def _run_once(self, rec: dict, settings: Settings) -> None:
        from cli.pipeline import run_pipeline
        from output.diff import diff_reports
        from output.report import ReconData

        target = rec["target"]
        info(f"[监控] {target} 轮次 {rec['runs'] + 1} 开始（L1 基础侦察）")
        rc = await run_pipeline(target=target, settings=settings, batch=False,
                                is_tty=True, requested_level=1, model_override=None,
                                output_format="markdown", output_dir=None,
                                diff_path=None)
        rec["runs"] = int(rec.get("runs", 0)) + 1
        rec["last_run"] = time.strftime("%Y-%m-%d %H:%M:%S")
        rec["last_status"] = "done" if rc == 0 else f"exit {rc}"
        # 自动 diff 最近两份同目标报告
        old, new = latest_report_pair(target)
        if old and new:
            try:
                old_data = json.loads(Path(old).read_text(encoding="utf-8"))["report"]
                new_data = json.loads(Path(new).read_text(encoding="utf-8"))["report"]
                diff_md = diff_reports(old_data, ReconData(**new_data))
                diff_path = Path(new).with_name(Path(new).stem + "_diff.md")
                diff_path.write_text(diff_md, encoding="utf-8", newline="")
                rec["last_diff"] = diff_path.name
                sent = await notify_webhook(settings, {
                    "event": "monitor_diff", "target": target,
                    "runs": rec["runs"], "diff": diff_path.name,
                    "summary": diff_md[:600]})
                ok(f"[监控] {target} diff 已生成: {diff_path.name}"
                   + ("（webhook 已通知）" if sent else ""))
            except (OSError, json.JSONDecodeError, KeyError, TypeError) as exc:
                warn(f"[监控] {target} diff 失败: {exc}"[:160])
        self._persist()
        self._broadcast({"type": "monitor_status", "monitor": self._public(rec)})
