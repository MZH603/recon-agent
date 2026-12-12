# 当前项目架构

实际 Python 项目位于仓库的 `recon-agent V1.0/`，安装与打包入口为 `pyproject.toml`。
这份文档描述当前维护路径；旧路径的兼容入口不作为新增代码的位置。

## 目录与职责

```text
cli/                           启动、配置和界面适配
  main.py                      CLI 参数与模式选择
  launcher.py、setup_tools.py   本次进程配置与可选工具选择
  session.py                   Rich/文本会话
  session_commands.py          操作者命令
  tui_bridge.py                认证本地通信
  tui_session.py、tui_setup.py  TUI 会话与配置适配
  tui/                         JS 页面、布局、桥接与 npm 依赖清单
core/
  session_factory.py           共用的会话创建入口
  prompts.py                   提示词加载及动态信息组装
  prompt_templates/session.md  当前会话的默认主提示词
  orchestration/               Agent 决策、授权、执行、评估和持久化
  multiagent/                  级联扫描多 agent 并发编排（v1.2）
    constants.py               串行/编排两路径共享的常量（端口面/路径表/沙箱自检）
    units.py                   原子工作单元与目标筛选助手（与串行路径同口径）
    coordinator.py             ScanCoordinator：角色 agent 池 + 状态单写者漏斗
model/
  lazy.py                      延迟初始化模型；启动时不发模型请求
  service.py                   模型调用、流式转发、用量与费用登记
  base.py、registry.py          模型契约、路由与 fallback
  litellm_adapter.py、cost.py   提供商适配、费用处理
tools/
  base.py                      工具参数与结果契约
  registry.py                  注册、Schema 披露与执行守卫
  runtime/                     工具目录、等待/超时、证据与产物
  builtin/                     项目自带工具及 nmap/httpx 等封装
  adapters/                    自定义命令、脚本、HTTP、外部 MCP 和配置
  techniques/                  指纹、爬取、JS/API 提取等复用手段
  data/                        字典与工具配置示例
collectors/                    确定性流程的资产聚合与收集
gate/、security/               授权等级、目标范围与扫描约束
efficiency/                    预算、上下文压缩与去重
hallucination/                 证据绑定、冲突与一致性检查
output/                        报告构建、保存与差异
platforms/                     平台路径、子进程与同步工作进程
server/                        向外提供 MCP 服务与本地 Web 控制台
  mcp_server.py                MCP stdio 服务器
  tools_bridge.py              MCP → ToolRegistry 桥接
  web_server.py                Web 控制台：Starlette 应用/路由/环路同源校验/脱敏/WS（v1.2+）
  web_runtime.py               Web 运行时：LogTap/GateRelay/ScanManager/SessionManager
  web_static/                  Web 前端（原生 JS 单页，极简科技风，无构建）
scripts/                       确定性扫描与辅助脚本
knowledge/、observability/     CVE/快照、指标
utils/                         配置、日志和缓存
tests/                         Python 与 JS 测试；tests/tui/ 含模拟前端
```

## 会话主链路

`cli.main` 选择 TUI 或 Rich。两种界面调用 `core.session_factory.create_session_runtime` 创建同一套 gate、registry、LazyLLM 和 SessionRuntime，再负责输入与显示。创建过程不调用模型或扫描工具；进入运行时后创建/恢复 SQLite 状态，等待操作者任务。

模型调用经过 `model.lazy → model.service → model.registry → 提供商适配器`。
`core.prompts.session_prompt` 读取默认主模板或 `SESSION_PROMPT_FILE`，再注入授权目标和工具简介。运行时在发送模型请求前组装实际门控状态、上下文和工具 Schema。

`core.orchestration.model_context.prepare_context` 估算完整请求的上下文占用，包含主提示词、动态任务信息、会话消息和工具 Schema。默认容量为 100,000 tokens，达到 70% 时压缩较早的模型回复和工具结果；保留操作者指令、最近交互以及任务和证据索引。压缩后的工作上下文和读取游标单独保存，原始会话、证据与产物仍保存在持久层。下一轮和恢复会话接续压缩后的工作上下文，避免重新加载全部历史。

`efficiency.budget_guard` 仅检查费用上限。累计 token 用量用于统计，不限制任务；旧会话中的 token 上限和旧 `MAX_TOKENS_PER_TASK` 配置不再生效。界面显示当前上下文和压缩记录，不展示累计 token、金额或费用预算额度。容量与阈值可以通过 `CONTEXT_BUDGET`、`COMPACT_TRIGGER_RATIO` 或 CLI 参数修改。若必须保留的内容仍超过容量，运行时暂停并提示 `context_limit`，由操作者调整内容或新建任务。

Agent 主循环为 `decide → validate → authorize → execute → evaluate`。需要输入、授权或恢复处理时暂停；工具结果回到模型，模型可继续多步调用。

工具执行经过 `ToolRegistry.execute`，继续使用 Schema、范围和门控检查。
`tools.runtime.execution_wait` 管理等待、超时和清理；结果、证据与可分页产物由 `tools.runtime.result_payload`、`evidence_store` 和 `evidence_tools` 处理。完整会话及执行记录由 `core.orchestration.store` 和 SQLite checkpoint 保存。

## 其他运行模式

- 默认确定性模式：`cli.pipeline → collectors/工具 → output`。部分收集仍直接调用工具，并未全部统一到注册表；统一执行入口属于后续行为调整。
- 级联扫描：`scripts.full_scan.run` 为分发器——默认派发到 `core.multiagent.ScanCoordinator`（多 agent 并发编排）；`--serial` 或 `MULTI_AGENT_ENABLED=false` 回退 `run_serial`（v1.1 串行路径，行为不变）。
- 向外提供 MCP：`server.mcp_server → server.tools_bridge → ToolRegistry`（扫描深度由 `--allow-l1/l2/l3` 启动参数声明，最高者生效；未声明的级别被门控拒绝）。
- 接入外部 MCP：`tools.adapters.mcp_tools → tools.adapters.mcp_client → 外部服务器`。
- 本地 Web 控制台：`cli.main --web → server.web_server（Starlette/uvicorn，127.0.0.1 直连）`，
  扫描经 `web_runtime.ScanManager` 在同一事件循环进程内运行，会话经 `SessionManager`
  驱动 `create_session_runtime`；门控确认经 `GateRelay` 转发到浏览器逐字应答
  （HARD 语义不变）。

## Web 控制台（v1.2）

`recon-agent --web` 启动本地控制台（仅 127.0.0.1，直接访问模式：无访问令牌，
打开地址即进入）。前端为 `server/web_static/` 下无构建原生 JS 单页应用
（19 个面板分四组：工作台/扫描/数据/系统）。

- 日志流：`utils.logger.subscribe` 广播钩子 → `LogTap` 环形缓冲 + WebSocket
  队列（跨线程安全，doctor 在工作线程运行）；
- 门控中继：`GateRelay` 把 `ScanGate` 提示推送到浏览器模态，操作者逐字输入
  确认码（断线重连重放未应答提示）；优雅中止 = `gate.abort()`（按当前级别出报告），
  强制取消 = task.cancel；
- 扫描管理：同目标互斥、不同目标并行（共享 v1.2 多 agent 安全底座）；
  会话管理：每会话互斥锁 + `on_event` 事件流 + 会话报告；
- 响应脱敏：`*_API_KEY/_SECRET`、`api_key`、`password` 一律 `***`；代理 URL 内嵌
  凭据（`socks5://user:pass@host`）在 `masked` 与 `raw` 两处都按 `_mask_url` 打码，
  `*_env`/`*_env_name` 只是变量名引用故不脱敏；保存配置时由 `_restore_raw_secrets`
  用磁盘原值回填 `***` 行，编辑保存不会把真实 Key 覆盖成星号；
  报告读取走文件名白名单（`recon_*`/`scan_state_*`，防路径穿越）；
- 配置编辑：config.yaml 原文保存前经 `Settings(**yaml)` pydantic 校验，
  失败拒绝写盘；「重载」触发 `get_settings.cache_clear()`。

## Web 控制台访问边界（直接访问模式）

v1.2 曾用「每进程随机 token」作为本机访问防线（终端打印 `/?token=…`，前端全屏
令牌门，全部 `/api/*` 401、`/ws` close 1008）。该设计已移除：打开
`http://127.0.0.1:8600/` 即进入控制台，不再有任何令牌输入。

安全边界改由 `LoopbackGuardMiddleware`（`server/web_server.py`）承担，它是 ASGI
原生中间件而非 `BaseHTTPMiddleware`，因此同一份逻辑同时覆盖 HTTP 与 WebSocket：

| 请求特征 | 判定 | HTTP | WebSocket |
|---|---|---|---|
| `Host` 不属于 `127.0.0.1`/`localhost`/`::1` | 非本机访问（DNS rebinding 形态） | 400 | close 1008 |
| `Sec-Fetch-Site: cross-site` | 浏览器跨站请求 | 403 | close 1008 |
| 带 `Origin` 且与本机不同源（协议/主机/端口逐一比对） | 跨站借道（本机网页 CSRF） | 403 | close 1008 |
| 无 `Origin` | 地址栏导航 / curl / 同源 GET | 放行 | 放行 |

判定细节：

- `_split_authority` 解析 `host[:port]` 与 `[::1]:port` 两种形态，端口越界视为非法；
- `_same_loopback_origin` 把 WebSocket 的 `scope["scheme"]`（`ws`/`wss`）归一到
  `http`/`https` 后再比对——浏览器 WS 握手的 `Origin` 用 http(s) 协议名，
  严格相等会把正常本机 WS 自己拒掉（实测表现为界面一直「重连中」）；
- WebSocket 拒绝发生在 `accept()` 之前，浏览器侧表现为握手失败；HTTP 拒绝返回统一
  JSON 错误信封 `{"ok": false, "error": …}`。

`guarded()` 现在只做错误信封（`ValueError → 400`、其他异常 `→ 500`），不再鉴权。
前端 `core.js` 不再设置 `X-Recon-Token` 头、不再把 401 转成 `unauthorized` 事件；
`app.js` 删除了令牌门 DOM 与 `?token=` 解析，启动流程为 `route(); connectWS();`。
服务重启后 WS 断连只走退避重连，不再弹任何输入框。


## 级联多 agent 并发编排（v1.2）

级联扫描的并发模型为**主机级并行**：多个确定性角色 agent（无 LLM 参与）各负责
不同主机同时推进，同一主机严格串行——并发只来自「不同主机同时扫」，
每主机限速/熔断/低扰动 HARD 语义不放宽。

角色划分（`core/multiagent/coordinator.py`）：

| 角色 | 职责 |
|---|---|
| PassiveAgent | L1 被动段两波并行：`subdomain_enum ∥ expand_assets` → `enrich_recon ∥ expand_intel` |
| PortScanAgent | L1 隐蔽端口段：每主机一个任务，agent 池并发 |
| FingerprintAgent | L2：deep_fingerprint 主机队列 × N worker，随后 dir_enum 高价值主机 × N |
| HostAgent | L3 主战场：每台主机串行执行 banner → topology_trace → dir_enum_deep → api_doc_probe → param_mining → surface_check |
| ActiveCoreAgent | L3 目标级单调用链：dns_enum → alive_os_probe → vhost_scan → origin_hunt → reverse_dns → cloud_enum，与 HostAgent 并行重叠 |
| ReportAgent | 收尾复用 `full_scan._finalize` 公共尾段（next_steps/metrics/save） |

并发安全底座（`security/shared_limits.py` + `tools/registry.py` 收口）：

- **主机闸门**：`ToolRegistry.execute` 对非豁免工具持有每主机工具粒度锁——
  任意时刻同一主机至多一个工具调用在执行（目标侧合并速率 = 单 agent 速率）；
- **共享熔断**：`DisturbanceController` 每主机单实例（`get_shared_controller`），
  熔断/退避/冷却状态跨工具、跨 agent 可见；
- **全局 inflight**：同时在飞工具调用 ≤ `MULTI_AGENT_MAX_INFLIGHT`（默认 4）；
- **零目标接触豁免**：`THIRD_PARTY_ONLY_TOOLS`（reverse_dns/cloud_enum 等
  只打第三方 API 的工具）不占目标主机闸门；
- **审计链**：`utils/logger.audit` 读尾→计算→追加整体持进程锁 + best-effort
  OS 文件锁，并发写下哈希链不断裂；
- **状态单写者**：`scan_state_<target>.json` 只经 coordinator 落盘漏斗写入，
  schema 与续跑键不变（`--serial` 与编排路径共享同一状态文件）。

agent 池大小：`--agents N`（1..4）或 `AGENT_POOL_DEFAULT`（默认 2），
绝对上限 `AGENT_POOL_HARD=4`（= L3_CONCURRENCY_HARD）。

## V1.0 新增能力

### 1. Template-based Vulnerability Verification
新增 Nuclei 兼容模板验证引擎，支持 YAML 格式模板，单次 GET/HEAD 请求，匹配器支持 status/word/regex 三种类型，离线验证零网络，可扩展社区模板。

### 2. Data Source Expansion
新增 8 大威胁情报数据源聚合：FOFA、Quake、ZoomEye、微步在线、ThreatBook、Shodan、Censys、BinaryEdge。统一 `DataSourceQueryTool` 接口，可配置 API Key 进行并发查询，聚合资产信息。

### 3. Externalized Fingerprint Library
新增 `tools/data/fingerprints.yaml` 指纹库，热加载支持，兼容 WhatWeb/Nuclei/Wappalyzer 格式。社区可直接在 YAML 中添加新特征，无需修改 Python 代码。

### 4. Headless Web Crawler
新增 `web_crawler` 工具，基于 Playwright/Chrome Headless，支持 SPA 渲染、JS 执行、表单提交、API 端点发现、链接/邮箱/注释提取。L2 级工具，需三级门控确认。

### 5. Local Model Support
新增 `LocalModelAdapter`，支持 Ollama / LM Studio / llama.cpp server 零网络离线推理。配置 `model: local/llama3:8b` 或 `model: ollama/qwen2.5:7b` 即可使用本地模型，无需 API Key。

```text
模型选择：
- openai/gpt-4o-mini (默认，远程 LiteLLM)
- ollama/qwen2.5:7b (本地 Ollama)
- local/llama3:8b (本地 llama.cpp)
- custom_endpoints (自定义端点)
```