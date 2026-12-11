"""Web 控制台运行时（HARD：扫描/会话在本进程同一事件循环内运行，
v1.2 多 agent 共享限速/主机闸门跨扫描生效；token 模式沿用 cli/tui_bridge.py）。

组件：
- LogTap       订阅 utils.logger 日志流：环形缓冲 + 跨线程安全广播给 WebSocket 订阅者
               （每条带单调 seq 供重连去重；扫描/会话上下文内的日志附带来源标签）
- GateRelay    把 ScanGate 交互提示转发到浏览器（确认码仍由操作者逐字输入，语义不变）
- ScanManager  级联/流水线扫描生命周期：同目标互斥、优雅中止（gate.abort）与强制取消
- SessionManager  LLM 会话聊天台：submit/resume/state/on_event + 会话报告
"""
from __future__ import annotations

import asyncio
import contextlib
import contextvars
import secrets
import threading
import time
from collections import deque
from pathlib import Path

import utils.logger as logger
from server.web_monitors import notify_webhook
from utils.config import Settings

SCAN_ACTIVE = "running"
SCAN_DONE = "done"
SCAN_FAILED = "failed"
SCAN_CANCELLED = "cancelled"
SCAN_ERROR = "error"

# 会话状态中文徽标（与 cli/session.py show_state 同口径）
SESSION_STATUS_LABELS = {
    "idle": "等待输入", "running": "运行中", "completed": "已完成",
    "stopped": "已停止", "aborted": "已中止", "error": "异常暂停",
    "paused": "已暂停",
}

# 日志来源标签：扫描/会话运行期间在其上下文内打标，LogTap 据此给日志条目附带
# scan_id / session_id（前端「任务·执行过程」与活动流按任务筛选）。asyncio 任务与
# asyncio.to_thread 工作线程继承上下文；独立子进程内产生的日志不带标签。
_log_source: contextvars.ContextVar[tuple[str, str] | None] = contextvars.ContextVar(
    "recon_web_log_source", default=None)


@contextlib.contextmanager
def log_source(kind: str, source_id: str):
    """with 块内产生的控制台日志带上来源标签（kind: scan / session）。"""
    token = _log_source.set((kind, source_id))
    try:
        yield
    finally:
        _log_source.reset(token)


class LogTap:
    """订阅全局日志流：环形缓冲 + WebSocket 队列广播（doctor 线程安全）。

    每条带进程内单调递增 seq：WS 重连会重放缓冲尾部，前端据 seq 去重。
    """

    def __init__(self, loop: asyncio.AbstractEventLoop, maxlen: int = 4000) -> None:
        self._loop = loop
        self._buf: deque[dict] = deque(maxlen=maxlen)
        self._queues: set[asyncio.Queue] = set()
        self._lock = threading.Lock()
        self._seq = 0
        self._unsubscribe = logger.subscribe(self._on_log)

    def _on_log(self, level: str, text: str) -> None:
        with self._lock:
            self._seq += 1
            entry = {"seq": self._seq, "ts": time.strftime("%H:%M:%S"),
                     "level": level, "text": text}
            source = _log_source.get()
            if source:
                entry[f"{source[0]}_id"] = source[1]
            self._buf.append(entry)
        self._broadcast({"type": "log", **entry})

    def _broadcast(self, message: dict) -> None:
        def _in_loop() -> None:
            for q in list(self._queues):
                try:
                    q.put_nowait(message)
                except asyncio.QueueFull:
                    pass  # 慢消费者丢帧，绝不阻塞扫描主流程

        try:
            self._loop.call_soon_threadsafe(_in_loop)
        except RuntimeError:
            pass  # 事件循环已关闭（进程退出）

    def attach(self, queue: asyncio.Queue) -> None:
        self._queues.add(queue)

    def detach(self, queue: asyncio.Queue) -> None:
        self._queues.discard(queue)

    def tail(self, n: int = 200) -> list[dict]:
        with self._lock:
            return list(self._buf)[-n:]

    def emit(self, level: str, text: str) -> None:
        """运行时主动注入一条日志（doctor 捕获输出等）。"""
        self._on_log(level, text)

    def close(self) -> None:
        self._unsubscribe()


class GateRelay:
    """ScanGate 提示 → 浏览器模态 → 应答（HARD：确认码由操作者在浏览器逐字输入）。

    断线重连安全：新 WS 连接会重放全部未应答提示（pending_prompts）。
    """

    def __init__(self, broadcast) -> None:
        self._broadcast = broadcast  # 在事件循环线程内调用
        self._pending: dict[str, tuple[str, asyncio.Future]] = {}
        self._seq = 0

    async def prompt(self, text: str) -> str:
        loop = asyncio.get_running_loop()
        self._seq += 1
        request_id = f"gp-{self._seq}-{secrets.token_hex(4)}"
        fut: asyncio.Future = loop.create_future()
        self._pending[request_id] = (text, fut)
        self._broadcast({"type": "gate_prompt", "request_id": request_id, "prompt": text})
        try:
            return await fut
        finally:
            self._pending.pop(request_id, None)

    def answer(self, request_id: str, value: str) -> bool:
        pending = self._pending.get(request_id)
        fut = pending[1] if pending else None
        if fut is None or fut.done():
            return False
        fut.set_result(str(value))
        return True

    def pending_prompts(self) -> list[dict]:
        """未应答提示（含原文）：重连重放时操作者仍能看到要确认的内容。"""
        return [{"type": "gate_prompt", "request_id": rid, "prompt": text}
                for rid, (text, _fut) in list(self._pending.items())]


class ScanManager:
    """级联 / L1 流水线 / 自定义编排扫描生命周期管理（同目标互斥；不同目标可并行）。"""

    def __init__(self, broadcast, relay: GateRelay, settings: Settings | None = None) -> None:
        self._broadcast = broadcast
        self.relay = relay
        self.settings = settings
        self._scans: dict[str, dict] = {}
        self._seq = 0

    # ---- 视图 ----
    def _public(self, rec: dict) -> dict:
        return {k: rec.get(k) for k in (
            "scan_id", "kind", "target", "level", "status", "started", "finished",
            "exit", "gate_level", "agents", "serial", "auto_confirm", "note",
            "tools", "summary", "error", "reports")}

    def list_scans(self) -> list[dict]:
        return [self._public(rec) for rec in
                sorted(self._scans.values(), key=lambda r: r["started"], reverse=True)]

    def get(self, scan_id: str) -> dict | None:
        rec = self._scans.get(scan_id)
        return self._public(rec) if rec else None

    # ---- 生命周期 ----
    async def start(self, *, target: str, kind: str = "cascade", level: int = 1,
                    authorized: bool = False, auto_confirm: bool = False,
                    serial: bool = False, agents: int | None = None,
                    note: str = "", output_format: str = "markdown",
                    diff_path: str | None = None, tools: list[str] | None = None,
                    settings: Settings | None = None) -> dict:
        settings = settings or self.settings
        if not authorized:
            return {"ok": False, "error": "必须声明已获合法授权（HARD）"}
        if kind == "custom" and not (tools and [t for t in tools if t.strip()]):
            return {"ok": False, "error": "编排扫描必须至少勾选一个工具"}
        from security.stealth import allowed_target

        ok, reason = allowed_target(target, settings)
        if not ok:
            return {"ok": False, "error": f"[合规拦截] {reason}"}
        if any(r["target"] == target and r["status"] == SCAN_ACTIVE
               for r in self._scans.values()):
            return {"ok": False, "error": f"{target} 已有进行中的扫描（同目标互斥）"}

        self._seq += 1
        scan_id = f"scan-{self._seq}-{secrets.token_hex(3)}"
        rec: dict = {
            "scan_id": scan_id, "kind": kind, "target": target,
            "level": int(level) if kind == "cascade" else 1, "status": SCAN_ACTIVE,
            "started": time.strftime("%Y-%m-%d %H:%M:%S"), "finished": "",
            "exit": None, "gate": None, "gate_level": 0,
            "agents": agents, "serial": serial, "auto_confirm": auto_confirm,
            "note": note, "tools": [t for t in (tools or []) if t.strip()],
            "summary": {}, "error": "", "reports": [],
        }
        self._scans[scan_id] = rec
        if kind == "cascade":
            from scripts.full_scan import make_cascade_gate

            rec["gate"] = make_cascade_gate(target, rec["level"], auto_confirm,
                                            prompt_fn=self.relay.prompt)
        rec["task"] = asyncio.create_task(
            self._run(rec, settings, output_format, diff_path))
        self._broadcast({"type": "scan_status", "scan": self._public(rec)})
        return {"ok": True, "scan": self._public(rec)}

    async def _run(self, rec: dict, settings: Settings, output_format: str,
                   diff_path: str | None) -> None:
        """任务体在其上下文内的日志打上 scan_id（前端任务详情「执行过程」按此筛选）。"""
        with log_source("scan", rec["scan_id"]):
            await self._run_inner(rec, settings, output_format, diff_path)

    async def _run_inner(self, rec: dict, settings: Settings, output_format: str,
                         diff_path: str | None) -> None:
        try:
            if rec["kind"] == "cascade":
                from scripts.full_scan import run as full_cascade

                rc = await full_cascade(
                    target=rec["target"], authorized=True, level=rec["level"],
                    auto_confirm=rec["auto_confirm"], note=rec["note"],
                    settings=settings, serial=rec["serial"], agents=rec["agents"],
                    gate=rec["gate"])
            elif rec["kind"] == "custom":
                rc = await self._run_custom(rec, settings)
            else:
                from cli.pipeline import run_pipeline

                rc = await run_pipeline(
                    target=rec["target"], settings=settings, batch=False, is_tty=True,
                    requested_level=1, model_override=None,
                    output_format=output_format, output_dir=None, diff_path=diff_path)
            rec["exit"] = rc
            rec["status"] = SCAN_DONE if rc == 0 else SCAN_FAILED
        except asyncio.CancelledError:
            rec["status"] = SCAN_CANCELLED
        except Exception as exc:  # noqa: BLE001 —— 任何异常收敛为显式状态
            rec["status"] = SCAN_ERROR
            rec["error"] = str(exc)[:300]
        finally:
            rec["finished"] = time.strftime("%Y-%m-%d %H:%M:%S")
            gate = rec.get("gate")
            rec["gate_level"] = gate.current_level() if gate else 1
            rec["reports"] = self._find_reports(rec["target"])
            self._broadcast({"type": "scan_status", "scan": self._public(rec)})
            await notify_webhook(settings, {"event": "scan_done",
                                            "target": rec["target"],
                                            "kind": rec["kind"],
                                            "status": rec["status"],
                                            "exit": rec["exit"],
                                            "reports": rec["reports"]})

    async def _run_custom(self, rec: dict, settings: Settings) -> int:
        """自定义编排：探测最高级别 → 构建门控/注册表 → Orchestrator 执行。"""
        from gate.scan_gate import ScanGate
        from output.report_builder import ReportBuilder
        from scripts.full_scan import make_cascade_gate
        from server.web_orchestration import run_custom_orchestration
        from tools.registry import build_default

        tools = rec["tools"]
        probe_gate = ScanGate("__orch_probe__", batch_mode=True, is_tty=False)
        probe_registry = build_default(settings, probe_gate, "__orch_probe__")
        try:
            levels = [probe_registry.get(t).min_level for t in tools
                      if probe_registry.get(t) is not None]
        finally:
            await probe_registry.aclose()
        max_level = max(levels or [1])
        rec["level"] = max_level
        rec["gate"] = make_cascade_gate(rec["target"], max_level,
                                        rec["auto_confirm"], prompt_fn=self.relay.prompt)
        registry = build_default(settings, rec["gate"], rec["target"])
        builder = ReportBuilder(rec["target"], scan_level=1,
                                strategy_note=f"自定义编排扫描（{len(tools)} 项工具）")
        builder.data.authorization_note = rec["note"] or "（编排任务未提供 --note；授权声明见审计日志）"
        pool = rec["agents"] or getattr(settings, "AGENT_POOL_DEFAULT", 2)
        try:
            rc, summary = await run_custom_orchestration(
                target=rec["target"], tools=tools, gate=rec["gate"],
                registry=registry, builder=builder, settings=settings,
                pool=int(pool))
            rec["summary"] = summary
            return rc
        finally:
            await registry.aclose()

    @staticmethod
    def _find_reports(target: str) -> list[str]:
        from platforms.paths import get_output_dir

        safe = "".join(c if c.isalnum() else "_" for c in target)
        out = get_output_dir()
        if not out.exists():
            return []
        hits = sorted(out.glob(f"recon_{safe}_*.*"), key=lambda p: p.stat().st_mtime,
                      reverse=True)
        return [p.name for p in hits[:6]]

    def abort_graceful(self, scan_id: str) -> dict:
        """优雅中止：gate.abort()（HARD：退回未解锁不可撤销）→ 级联逐级跳过并按当前级别出报告。"""
        rec = self._scans.get(scan_id)
        if rec is None or rec["status"] != SCAN_ACTIVE:
            return {"ok": False, "error": "扫描不存在或已结束"}
        gate = rec.get("gate")
        if gate is None:
            return {"ok": False, "error": "流水线扫描仅支持强制取消"}
        gate.abort()
        logger.audit("web_scan_abort", {"scan_id": scan_id, "target": rec["target"]})
        return {"ok": True, "message": "已请求优雅中止（确认阶段/阶段间隙生效，报告按当前级别保存）"}

    def cancel(self, scan_id: str) -> dict:
        rec = self._scans.get(scan_id)
        if rec is None or rec["status"] != SCAN_ACTIVE:
            return {"ok": False, "error": "扫描不存在或已结束"}
        rec["status"] = SCAN_CANCELLED  # 乐观标记：任务尚未起跑的取消不经过 _run
        rec["task"].cancel()
        self._broadcast({"type": "scan_status", "scan": self._public(rec)})
        return {"ok": True, "message": "已请求强制取消（不产出报告，状态文件保留可续跑）"}


class SessionManager:
    """LLM 会话聊天台（复用 core/session_factory.create_session_runtime）。"""

    def __init__(self, broadcast) -> None:
        self._broadcast = broadcast
        self._sessions: dict[str, dict] = {}
        self._seq = 0

    def _public(self, rec: dict, state: dict | None = None) -> dict:
        status = str((state or {}).get("status") or rec.get("last_status") or "idle")
        if state:
            rec["last_status"] = status
        return {
            "session_id": rec["session_id"], "target": rec["target"],
            "status": status, "status_label": SESSION_STATUS_LABELS.get(status, status),
            "resume_id": rec["resume_id"], "started": rec["started"],
            "state": state,
        }

    async def start(self, *, target: str, settings: Settings,
                    model_override: str | None = None,
                    resume_id: str | None = None) -> dict:
        from core.session_factory import create_session_runtime

        self._seq += 1
        session_id = f"sess-{self._seq}-{secrets.token_hex(3)}"
        runtime = create_session_runtime(
            target=target, settings=settings, batch=False, is_tty=True,
            model_override=model_override, resume_id=resume_id)
        await runtime.__aenter__()
        runtime.on_event = lambda event: self._broadcast(
            {"type": "session_event", "session_id": session_id, "event": event})
        state = await runtime.state()
        rec = {"session_id": session_id, "runtime": runtime, "target": target,
               "resume_id": state.get("session_id") or session_id,
               "started": time.strftime("%Y-%m-%d %H:%M:%S"),
               "lock": asyncio.Lock(), "last_status": state.get("status", "idle")}
        self._sessions[session_id] = rec
        self._broadcast({"type": "session_status", "session": self._public(rec, state)})
        return {"ok": True, "session": self._public(rec, state)}

    def _rec(self, session_id: str) -> dict | None:
        return self._sessions.get(session_id)

    def list_sessions(self) -> list[dict]:
        return [self._public(rec) for rec in self._sessions.values()]

    async def say(self, session_id: str, text: str) -> dict:
        rec = self._rec(session_id)
        if rec is None:
            return {"ok": False, "error": "会话不存在"}
        if text in ("quit", "exit", "退出"):
            return await self.close(session_id)
        async with rec["lock"]:
            runtime = rec["runtime"]
            state = await runtime.state()
            # 本轮产生的日志打上 session_id（活动流/会话运行日志按此筛选）
            with log_source("session", session_id):
                if state.get("pending"):
                    state = await runtime.resume(text)
                else:
                    state = await runtime.submit(text)
        self._broadcast({"type": "session_status", "session": self._public(rec, state)})
        return {"ok": True, "session": self._public(rec, state)}

    async def state(self, session_id: str) -> dict:
        rec = self._rec(session_id)
        if rec is None:
            return {"ok": False, "error": "会话不存在"}
        state = await rec["runtime"].state()
        return {"ok": True, "session": self._public(rec, state)}

    async def command(self, session_id: str, text: str) -> dict:
        rec = self._rec(session_id)
        if rec is None:
            return {"ok": False, "error": "会话不存在"}
        from cli.session_commands import apply_command, operator_command

        op = operator_command(text)
        if op is None:
            return {"ok": False, "error": "仅支持 /new 与 /budget cost <USD>"}
        async with rec["lock"]:
            state = await apply_command(rec["runtime"], op)
        self._broadcast({"type": "session_status", "session": self._public(rec, state)})
        return {"ok": True, "session": self._public(rec, state)}

    async def report(self, session_id: str, output_format: str = "markdown",
                     output_dir: str | None = None) -> dict:
        rec = self._rec(session_id)
        if rec is None:
            return {"ok": False, "error": "会话不存在"}
        async with rec["lock"]:
            state = await rec["runtime"].state()
            gate = rec["runtime"].gate
            from output.session_report import save_session_report

            paths = save_session_report(state, gate.current_level(), output_format,
                                        output_dir)
        return {"ok": True, "paths": {k: str(v) for k, v in paths.items()},
                "selected": str(paths.get("selected", ""))}

    async def stop(self, session_id: str, abort: bool = False) -> dict:
        rec = self._rec(session_id)
        if rec is None:
            return {"ok": False, "error": "会话不存在"}
        async with rec["lock"]:
            state = await rec["runtime"].stop(abort=abort)
        self._broadcast({"type": "session_status", "session": self._public(rec, state)})
        return {"ok": True, "session": self._public(rec, state)}

    async def close(self, session_id: str) -> dict:
        rec = self._rec(session_id)
        if rec is None:
            return {"ok": False, "error": "会话不存在"}
        async with rec["lock"]:
            await rec["runtime"].__aexit__(None, None, None)
        self._sessions.pop(session_id, None)
        self._broadcast({"type": "session_closed", "session_id": session_id})
        return {"ok": True, "message": "会话已关闭（SQLite 持久化保留，可 --resume 恢复）"}


class ConsoleManager:
    """工具调用台（v1.2，对标 Burp Repeater 式单点调用）。

    目标绑定 → 级别解锁（三级门控经 GateRelay 浏览器逐字确认）→ 单工具调用
    （完整守卫链：schema→合规→范围→门控→逐项确认→主机闸门/全局 inflight）。
    """

    def __init__(self, broadcast, relay: GateRelay, settings: Settings | None = None) -> None:
        self._broadcast = broadcast
        self.relay = relay
        self.settings = settings
        self._target = ""
        self._gate = None
        self._registry = None

    def state(self) -> dict:
        gate = self._gate
        return {
            "target": self._target,
            "level": gate.current_level() if gate else 0,
            "signature_ok": gate.verify_signature() if gate and gate.current_level() >= 2 else False,
            "registry_size": len(self._registry.names()) if self._registry else 0,
        }

    async def set_target(self, target: str, settings: Settings | None = None) -> dict:
        settings = settings or self.settings
        from security.stealth import allowed_target

        ok, reason = allowed_target(target, settings)
        if not ok:
            return {"ok": False, "error": f"[合规拦截] {reason}"}
        await self._close_registry()
        from gate.scan_gate import ScanGate
        from tools.registry import build_default

        self._gate = ScanGate(target, batch_mode=False, is_tty=True,
                              requested_level=1, prompt_fn=self.relay.prompt)
        self._registry = build_default(settings, self._gate, target)
        self._target = target
        logger.audit("web_console_target", {"target": target})
        state = self.state()
        self._broadcast({"type": "console_status", "console": state})
        return {"ok": True, "console": state,
                "message": f"调用台已绑定 {target}（L1 即时生效；L2/L3 需在浏览器逐字确认解锁）"}

    async def unlock(self, level: int) -> dict:
        if self._gate is None:
            return {"ok": False, "error": "请先绑定调用台目标"}
        level = int(level)
        if level not in (2, 3):
            return {"ok": False, "error": "仅支持解锁 L2/L3"}
        request = self._gate.request_level_2_step if level == 2 \
            else self._gate.request_level_3_step
        plan = f"调用台 L{level} 解锁（目标 {self._target}）：解锁后逐项确认的单工具调用可用"
        for step in (1, 2, 3):
            granted, text = await request(step, plan=plan)
            if not granted:
                return {"ok": False, "error": f"L{level} 门控第 {step}/3 步未通过",
                        "console": self.state()}
        state = self.state()
        self._broadcast({"type": "console_status", "console": state})
        return {"ok": True, "console": state,
                "message": f"L{level} 已解锁（签名校验: {state['signature_ok']}）"}

    async def call_tool(self, name: str, arguments: dict) -> dict:
        if self._registry is None:
            return {"ok": False, "error": "请先绑定调用台目标"}
        if name not in self._registry.names():
            return {"ok": False, "error": f"未知工具 {name}"}
        from model.base import NormalizedToolCall

        result = await self._registry.execute(NormalizedToolCall(
            id=f"console-{secrets.token_hex(4)}", name=name,
            arguments={k: v for k, v in (arguments or {}).items()
                       if v is not None and v != ""}))
        logger.audit("web_console_call", {"tool": name,
                                          "success": result.success,
                                          "target": str((arguments or {}).get("target", ""))[:80]})
        dump = result.model_dump(mode="json")
        return {"ok": bool(result.success), "result": dump}

    async def _close_registry(self) -> None:
        if self._registry is not None:
            try:
                await self._registry.aclose()
            except Exception:  # noqa: BLE001 —— 旧连接器清理失败不阻塞切换
                pass
        self._registry = None
        self._gate = None


def find_report_path(name: str) -> Path | None:
    """报告文件白名单解析（HARD：仅 reports/ 下 recon_*/scan_state_*，防路径穿越）。"""
    from platforms.paths import get_output_dir

    if "/" in name or "\\" in name or ".." in name:
        return None
    out = get_output_dir()
    allowed_prefixes = ("recon_", "scan_state_")
    allowed_suffixes = (".md", ".json", ".csv")
    if not (name.startswith(allowed_prefixes) and name.endswith(allowed_suffixes)):
        return None
    path = (out / name).resolve()
    if path.parent != out.resolve() or not path.is_file():
        return None
    return path
