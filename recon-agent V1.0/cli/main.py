"""Typer CLI 入口（HARD：授权确认 / 非 TTY 禁 L2 / 保护名单拦截全在代码层）。

三种运行模式：
- 默认流水线：L1 确定性被动采集（v1.2：L0 已并入 L1），无模型依赖；
- --session：LangGraph 持久交互会话（模型不可达暂停，可报告与恢复）；
- --mcp：MCP stdio 服务器，供 Claude/ZCode 等第三方 AI Agent 自主接入。
"""
from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path

import click
import typer
from rich.console import Console

from utils.config import Settings, get_settings
from utils.logger import err, warn

class _DefaultRunGroup(typer.core.TyperGroup):
    """非已知子命令参数（含裸调用）一律路由到 run（HARD 兼容：保持历史单命令用法）。"""

    _KNOWN_COMMANDS = ("run", "cleanup")

    def parse_args(self, ctx, args):
        if not args or args[0] not in self._KNOWN_COMMANDS + ("--help", "-h"):
            args = ["run", *args]
        return super().parse_args(ctx, args)


app = typer.Typer(add_completion=False, cls=_DefaultRunGroup,
                  help="Recon Agent V1.0 — 授权渗透测试信息搜集（被动优先/三级门控/MCP 接入）")
console = Console()

BANNER = (
    "[bold cyan]recon-agent[/bold cyan] [bold]V1.0[/bold] — 信息搜集 AI Agent\n"
    "[yellow]合规声明：仅用于已获合法授权的安全测试。隐蔽性与目标可用性第一，"
    "默认 L1 基础侦察（被动采集 + 隐蔽端口，一次确认），指纹与 SAN 查询会接触远端。[/yellow]"
)

# v1.1 级别合并：L0 已并入 L1（基础侦察 = 被动采集 + 隐蔽端口扫描，一次确认）
PROFILE_LEVELS = {"passive": 1, "stealth": 1, "aggressive": 2, "l3": 3}


def _version_callback(value: bool) -> None:
    """--version：打印版本并退出。"""
    if value:
        console.print("recon-agent V1.0 (0.1.0 → 1.0.0)")
        raise typer.Exit()


def _doctor_callback(value: bool) -> None:
    """--doctor：环境自检并退出（工具/网络/Key/审计链/快照）。"""
    if value:
        from cli.doctor import run_doctor

        raise typer.Exit(run_doctor())


def main() -> None:
    """打包入口（recon-agent = cli.main:main）。"""
    app()


@app.command()
def run(
    ctx: typer.Context,
    target: str = typer.Option(None, "-t", "--target", help="目标：域名/IP/URL/CIDR（MCP 模式可不填）"),
    authorized: bool = typer.Option(False, "--authorized", help="声明已获合法授权（必需）"),
    profile: str = typer.Option("passive", "--profile", help="passive/stealth=L1 基础侦察（被动+隐蔽端口，一次确认）/ aggressive=L2 / l3=自适应低扰动激进"),
    level: int = typer.Option(None, "--level", min=0, max=3, help="扫描深度（2/3 仍需三级门控+TTY；L3 另含 tier1 逐项确认）"),
    model: str = typer.Option(None, "--model", help="任意 LiteLLM 支持的模型名"),
    batch: bool = typer.Option(False, "--batch", help="非交互模式（HARD：永久禁止 L2）"),
    lab: bool = typer.Option(False, "--lab", help="实验环境模式：解锁内网/环回目标（仅限自有/自建环境）"),
    session: bool = typer.Option(False, "--session", help="会话模式（REPL，可逐步升级 L1/L2）"),
    resume: str = typer.Option(None, "--resume", help="恢复已有会话 ID（必须配合 --session）"),
    ui: str = typer.Option('auto', '--ui', help='会话界面: auto|tui|rich（pi 为兼容别名）'),
    auth: bool = typer.Option(False, '--auth', help='打开本次进程的 API 与目标配置页'),
    mcp_mode: bool = typer.Option(False, "--mcp", help="MCP stdio 服务器模式（供第三方 Agent 接入）"),
    authorized_for: str = typer.Option(None, "--authorized-for", help="MCP 模式授权范围（逗号分隔域名，HARD 必填）"),
    allow_l1: bool = typer.Option(False, "--allow-l1", help="MCP 模式放行 L1（L2/L3 需 --allow-l2/--allow-l3）"),
    allow_l2: bool = typer.Option(False, "--allow-l2", help="MCP 模式放行 L2（显式授权；逐项确认由该授权替代）"),
    allow_l3: bool = typer.Option(False, "--allow-l3", help="MCP 模式放行 L3 全功能（含 L1/L2；逐项确认由该授权替代）"),
    web_mode: bool = typer.Option(False, "--web", help="本地 Web 控制台（极简科技风；HARD：仅 127.0.0.1，本机直接访问）"),
    web_port: int = typer.Option(8600, "--web-port", min=1, max=65535, help="Web 控制台端口"),
    web_open: bool = typer.Option(True, "--web-open/--no-web-open", help="启动后自动打开浏览器"),
    output_format: str = typer.Option("markdown", "--output-format", "--format", help="markdown|json|csv"),
    max_tokens: int = typer.Option(None, "--max-tokens", hidden=True, help="已取消的旧 token 预算参数"),
    context_tokens: int = typer.Option(None, '--context-tokens', min=1, help='当前上下文容量（默认 100000 tokens）'),
    compact_ratio: float = typer.Option(None, '--compact-ratio', min=0.01, max=0.99, help='上下文自动压缩阈值比例（默认 0.7）'),
    max_cost: float = typer.Option(None, "--max-cost", help="任务成本预算（USD）"),
    output: str = typer.Option(None, "-o", "--output", help="输出文件前缀目录"),
    diff: str = typer.Option(None, "--diff", help="与旧报告 JSON 对比，生成增量差异文件"),
    note: str = typer.Option("", "--note", help="授权背景说明（写入审计日志）"),
    auto_confirm: bool = typer.Option(False, "--auto-confirm",
                                      help="显式启用 L2 自动门控确认（仅限授权测试目标）"),
    serial: bool = typer.Option(False, "--serial", help="级联回退单 agent 串行路径（默认多 agent 并发编排）"),
    agents: int = typer.Option(None, "--agents", min=1, max=4,
                               help="主机级 agent 并发数（1-4，默认 2；仅级联模式生效）"),
    tools_config: Path = typer.Option(None, '--tools-config', help='自定义工具和外部 MCP 配置 YAML'),
    list_tools: bool = typer.Option(False, '--list-tools', help='离线列出可用工具和最低级别后退出'),
    anon: bool = typer.Option(False, '--anon', help='启用匿名层（经 config.yaml anonymity 出口路由；'
                                                    'kill-switch：无健康出口时拒绝出站）'),
    doctor: bool = typer.Option(False, "--doctor", callback=_doctor_callback, is_eager=True,
                                help="环境自检（工具/网络/API Key/审计链/快照/匿名层）"),
    version: bool = typer.Option(None, "--version", callback=_version_callback, is_eager=True,
                                 help="打印版本号"),
) -> None:
    """对授权目标执行信息搜集，或以 MCP 服务器模式供 Agent 接入。"""
    try:
        settings = _settings_with(max_tokens, max_cost)
        if anon:
            from utils.logger import audit
            if not settings.anonymity.enabled:
                audit('anon_cli_enabled', {'source': '--anon'})
            settings.anonymity.enabled = True
        if context_tokens is not None or compact_ratio is not None:
            context_config = Settings(
                CONTEXT_BUDGET=context_tokens if context_tokens is not None else settings.CONTEXT_BUDGET,
                COMPACT_TRIGGER_RATIO=compact_ratio if compact_ratio is not None else settings.COMPACT_TRIGGER_RATIO)
            settings.CONTEXT_BUDGET = context_config.CONTEXT_BUDGET
            settings.COMPACT_TRIGGER_RATIO = context_config.COMPACT_TRIGGER_RATIO
        if tools_config:
            from tools.adapters.integration_loader import load_tools_config
            settings = load_tools_config(settings, tools_config)
        if list_tools:
            from gate.scan_gate import ScanGate
            from tools.registry import build_default
            registry = build_default(settings, ScanGate('__catalog__', batch_mode=True, is_tty=False), '__catalog__')
            from tools.adapters.offline_status import tool_inventory
            for item in tool_inventory(settings, registry):
                console.print(f"{item['name']} [L{item['min_level']}; {item['status']}] — {item['description']}", markup=False)
            asyncio.run(registry.aclose())
            raise typer.Exit(0)
    except (ValueError, OSError) as exc:
        err(f'启动配置无效: {exc}')
        raise typer.Exit(2)
    if (resume and not session) or (mcp_mode and (session or resume or auth)) \
            or (web_mode and (session or mcp_mode)):
        err("--resume 必须配合 --session；会话与 --mcp/--web 不兼容；--mcp 与 --web 不兼容")
        raise typer.Exit(2)
    if ui not in ('auto', 'tui', 'pi', 'rich'):
        err('--ui 必须为 auto|tui|rich（pi 为兼容别名）')
        raise typer.Exit(2)
    if ui == 'pi':
        ui = 'tui'
    if not mcp_mode:
        console.print(BANNER)
    if lab:  # HARD: 仅解锁自有实验目标；.gov/.mil 与元数据地址仍绝对拒绝
        settings.LAB_MODE = True
        console.print(
            "[yellow][--lab] 实验环境模式：内网/环回目标已解锁（仅限自有/自建环境）。"
            ".gov/.mil 与 169.254 元数据地址仍绝对拒绝。[/yellow]"
        )
    requested = _resolve_level(profile, level)
    is_tty = sys.stdin.isatty()
    # Typer may vendor Click; compare the documented enum name across versions.
    bare = all(getattr(ctx.get_parameter_source(name), 'name', None) == 'DEFAULT' for name in ctx.params)
    launch = auth or bare
    interactive = is_tty and sys.stdout.isatty() and os.environ.get('TERM') != 'dumb' and not batch

    async def _flow() -> int:
        current_target, current_model = target, model
        connection = None
        session_settings = settings
        use_session = session
        if launch:
            if not interactive:
                err('启动配置需要交互终端；请使用已有完整参数命令（-t/--authorized 等），不要通过管道输入 API Key。')
                return 2
            from cli.launcher import prefill, run_rich_setup, save_defaults
            defaults = prefill(settings, model=model, target=target)
            setup_runner = run_rich_setup
            if ui != 'rich':
                from cli.tui_bridge import tui_available
                available, reason = tui_available()
                if available:
                    from cli.tui_setup import run_tui_setup
                    setup_runner = run_tui_setup
                elif ui == 'tui':
                    err('TUI 界面不可用: ' + reason)
                    return 2
                else:
                    warn('TUI 依赖未安装，使用 Rich 兼容界面。' + reason)
            result, code = await setup_runner(defaults, settings)
            if result is None:
                return code
            current_target, current_model, connection = result.target, result.connection.model, result.connection
            session_settings = result.settings_override or settings
            use_session = True
            try:
                save_defaults(result.public())
            except (OSError, ValueError):
                warn('本次配置已确认；无法保存非敏感默认字段。')
        if mcp_mode:
            from server.mcp_server import serve

            roots = [x for x in (authorized_for or "").split(",") if x.strip()]
            # 扫描深度上限取三个放行开关中的最高者（未声明 → 0，仅本地工具）
            max_level = 3 if allow_l3 else 2 if allow_l2 else 1 if allow_l1 else 0
            return await serve(roots, allow_l1, settings, max_level=max_level)
        if web_mode:
            from server.web_server import serve_web

            return await serve_web(port=web_port, settings=settings,
                                   open_browser=web_open)
        if not current_target:
            err("缺少目标：请用 -t/--target 指定（MCP 服务器模式请用 --mcp）")
            return 2
        if not authorized and not launch:
            granted = await _confirm_authorization(current_target, batch, is_tty)
            if not granted:
                err("未获授权：仅允许 --authorized 声明后使用；被动模式也已拒绝（HARD）")
                return 2
        from cli import pipeline, session as session_mod

        if use_session:
            runner = session_mod.run_session
            if is_tty and sys.stdout.isatty() and os.environ.get('TERM') != 'dumb' and not batch and ui != 'rich':
                from cli.tui_bridge import tui_available
                available, reason = tui_available()
                if available:
                    from cli.tui_session import run_tui_session
                    runner = run_tui_session
                elif ui == 'tui':
                    err('TUI 界面不可用: ' + reason)
                    return 2
                else:
                    warn('TUI 依赖未安装，使用 Rich 兼容界面。' + reason)
            kwargs = {} if connection is None else {'connection_override': connection}
            return await runner(
                target=current_target, settings=session_settings, batch=batch, is_tty=is_tty,
                requested_level=0 if launch else requested, model_override=current_model,
                output_format=output_format, output_dir=output,
                run_pipeline=pipeline.run_pipeline, resume_id=resume, **kwargs,
            )
        if requested >= 1 and not batch:
            # 级联策略（HARD：门控语义不变）：请求高级别时自动执行全部低等级扫描
            # v1.2：默认多 agent 并发编排（不同主机并行）；--serial 回退串行路径
            from scripts.full_scan import run as full_cascade

            return await full_cascade(
                target=target, authorized=True, level=requested,
                auto_confirm=auto_confirm, note=note, settings=settings,
                serial=serial, agents=agents)
        # batch 模式或级别 ≥1：执行 L1 基础侦察流水线（L0 已并入 L1；级别 0 在流水线内拒绝）
        return await pipeline.run_pipeline(
            target=target, settings=settings, batch=batch, is_tty=is_tty,
            requested_level=max(requested, 0), model_override=model,
            output_format=output_format, output_dir=output, diff_path=diff,
        )

    raise typer.Exit(asyncio.run(_flow()))


_CLEANUP_SCOPES = ("session", "artifacts", "system", "all")


@app.command("cleanup")
def cleanup_cmd(
    scope: str = typer.Option("session", "--scope", help="清理范围: session|artifacts|system|all"),
    yes: bool = typer.Option(False, "--yes", help="跳过预览确认（artifacts/all 仍要求）"),
    target: str = typer.Option(None, "--target", help="system 范围下仅清理该目标的签名文件"),
    dry_run_list: bool = typer.Option(False, "--dry-run", help="仅列出将被清理的路径，不删除"),
) -> None:
    """痕迹清理（HARD：audit.log 与 reports/ 永不清理，白名单结构保证）。"""
    from utils.logger import ok as log_ok, warn as log_warn

    if scope not in _CLEANUP_SCOPES:
        log_warn(f"未知清理范围 '{scope}'，可选: {', '.join(_CLEANUP_SCOPES)}")
        raise typer.Exit(2)
    from security.anonymity.trace_cleanup import cleanup, dry_run
    if dry_run_list:
        for path in dry_run(scope, target):
            console.print(path)
        return
    candidates = dry_run(scope, target)
    if candidates:
        console.print("[yellow]将清理以下路径:[/yellow]")
        for path in candidates[:20]:
            console.print(f"  {path}")
        if len(candidates) > 20:
            console.print(f"  ... 共 {len(candidates)} 项")
    if scope in ("artifacts", "all"):
        console.print("[red]artifacts 范围会删除证据库与工作区记录（报告引用的证据将失效）。[/red]")
    if not yes or scope in ("artifacts", "all"):
        if not typer.confirm("确认执行清理？", default=False):
            raise typer.Exit(1)
    result = cleanup(scope, target)
    log_ok(f"清理完成: 删除 {result['removed']} 项，失败 {result['failed']} 项"
           f"（audit.log 与 reports/ 始终保留）")


def _settings_with(max_tokens: int | None, max_cost: float | None) -> Settings:
    """保留旧参数兼容；token 上限取消，费用配置仍按原规则覆盖。"""
    settings = get_settings().model_copy(deep=True)
    settings.MAX_TOKENS_PER_TASK = 0
    if max_tokens is not None:
        warn('--max-tokens 已取消并忽略；上下文容量请使用 --context-tokens。')
    if max_cost:
        settings.MAX_COST_PER_TASK = max_cost
    return settings


def _resolve_level(profile: str, level: int | None) -> int:
    """--profile 与 --level 合一：取两者较大值（aggressive 仍需三级门控解锁）。"""
    by_profile = PROFILE_LEVELS.get(profile, 0)
    if profile not in PROFILE_LEVELS:
        warn(f"未知 profile '{profile}'，按 passive 处理")
    return max(by_profile, level or 0)


async def _confirm_authorization(target: str, batch: bool, is_tty: bool) -> bool:
    """交互授权确认（HARD：batch/无 TTY 且未 --authorized → 拒绝）。

    需输入目标精确字符串以防误确认/自动化绕过。
    """
    if batch or not is_tty:
        return False
    answer = await asyncio.to_thread(
        input, f"确认你已获得对 {target} 的合法书面授权并将遵守 RoE？\n请输入目标精确字符串 \"{target}\" 以确认: "
    )
    return answer.strip() == target


if __name__ == "__main__":
    main()
