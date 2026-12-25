# agents.lean 使用与协议手册

[English](manual.md) · **简体中文**

**agents.lean v3.2.0** 通过**唯一一套纯 `agent-protocol` Lean 4 内核**（总计 ~5.0 MB，0 后台常驻进程，35 条核心协议定理，0 `sorryAx`），将 Coding、浏览器、办公/业务 WorkAgent 与任意 MCP 的规范转化为数学可证、绕不过、可回溯的运行时硬护栏。

规则与运行状态保存在**模型上下文之外**：上下文压缩、长对话漂移或模型幻觉都无法丢规则、跳过校验或伪造证据。

---

## 一、一条命令零阻力上手

安装（`scripts/install.sh`）或编译（`./scripts/build.sh`）后，确保 `agents-lean` 在 `PATH` 中：

```sh
cd /path/to/your/project

# 1. 一条命令：生成 AGENTS.md + 发现真实 MCP 工具 + 包裹 MCP + 挂载本机 Agent 钩子 + Lean 4 审计
agents-lean setup --write
# 可选参数：
#   --profile coding|browser|work|minimal   （默认 coding）
#   --user                                  （同时包裹用户全局 MCP 配置：~/.claude.json / ~/.codex / ~/.cursor / ~/.gemini）
#   --portable                              （写入 PATH 形式命令，方便提交到团队 Git 仓库）

# 2. 5 项健康体检
agents-lean doctor
```

`agents-lean setup --write` 会自动完成：
1. 生成纯 ```` ```agent-protocol ```` 格式的 `AGENTS.md`（自动识别锁文件/迁移目录以及 `cargo check`、`cargo clippy`、`tsc --noEmit`、`ruff check`、`mypy`、`go vet`、`lake build` 等常用检查命令）。
2. **只读**扫描项目级与用户级 MCP 配置（设置 `AGENT_GUARD_NO_USER_MCP=1` 可关闭用户级扫描），获取真实工具名与参数 Schema。
3. 幂等包裹项目配置中未受保护的 **stdio** 与 **Streamable HTTP/SSE** MCP Server（修改用户全局配置严格需要显式加 `--user`；HTTP `headers` 会自动移入 `env.AGENT_GUARD_UPSTREAM_HEADERS_JSON`，避免密钥明文暴露在进程参数里）。
4. 自动检测本机已安装的 IDE/CLI（`.claude`/`.claude.json`、`.codex`、`.cursor`、`.gemini`），并将钩子写入**当前项目本地目录**（完整覆盖 `SessionStart` + `PreCompact`/`PreCompress` + `Pre` + `Post` + `Stop` 抗压缩闭环）。
5. 运行 Lean 4 静态审计与真实工具名匹配检查。

### 四套内置 `--profile` 模板

| Profile | 适用场景 | 包含预设 |
| :--- | :--- | :--- |
| `coding` *（默认）* | 日常 Coding Agent 开发 | `coding/strict-pack` + `coding/test-before-stop` + 自动检测保护路径与 `safe_commands` |
| `browser` | Chrome DevTools & Playwright MCP | `browser/strict-active-tab`（含后台页签、显式 `pageId` 归属校验、结束前关闭自开页） |
| `work` | 办公 / SaaS / 业务 WorkAgent | `work/draft-before-send` + `work/verifier-gate` + `work/spend-limit` + `wait_approval_secs: 60` |
| `minimal` | 极简防越界基线 | `coding/read-before-edit` + `net/secret-taint` |

### 自然语言生成规则与工具对齐

```sh
# 零参数自动扫描全部 MCP 配置并缓存真实工具 Schema
agents-lean inspect-tools
agents-lean inspect-tools -- npx -y chrome-devtools-mcp@latest
agents-lean inspect-tools --url https://mcp.example.com/mcp --header "Authorization: Bearer $MCP_TOKEN"

# 离线自然语言 -> ```agent-protocol``` + Lean 4 静态审计
agents-lean draft \
  "调用 deploy_k8s 前必须先调用 helm_diff，禁止调用 slack_*，最多调用 run_migration 2 次，结束前关闭自开浏览器页面" \
  --out AGENTS.md

# LLM 闭环生成（自动注入真实工具名 + 最多 3 轮 Lean 4 报错自动修复）
agents-lean draft --llm --provider ollama --from-file docs/rules.txt --out AGENTS.md
# 支持 provider：ollama | gemini | openai | anthropic

# Lean 4 静态审计 + 实时反例预览 + 工具名拼写匹配检查
agents-lean check
agents-lean presets
agents-lean syntax
```

---

## 二、日常工作流

正常允许的调用由 Lean 4 `FastState` 在 O(1) 时间内无感放行；被拦截时会返回结构化 `Repair Hint`，Agent 通常会自动修正（例如先读文件再改写、先新开页面再点击）。

### 可信宿主信号（`run-test` 与 `signal`）

所有 `$host:*` 信号只能由宿主注入，模型无法伪造：

```sh
# 通过可信宿主运行测试；只有真实退出码 0 才记录 $host:test_pass
agents-lean run-test -- cargo test

# 手动注入任意宿主信号（支持 key=val 强类型参数）
agents-lean signal approve
agents-lean signal approve tag=prod-drop
agents-lean signal declassify
agents-lean signal reset_loop
agents-lean signal phase phase=implement
```

### 实时驾驶舱与会话管理

```sh
# 实时监控台（y 审批 / t 测试通过 / c 解除循环 / d 去污 / s 查看状态）
agents-lean watch [--session <ID>]

# 查看当前 Lean 4 状态、待办义务与已追踪对象（默认人类可读，脚本加 --json）
agents-lean status [--session <ID>] [--json]

# 列出当前工作区全部隔离会话（支持直接传 s-<12hex>）
agents-lean sessions

# 清空指定会话的日志、快照与待审批记录
agents-lean reset [--session <ID>]

# 为子 Agent 初始化派生会话
agents-lean spawn --parent default --child worker-1
```

### 接入任意 MCP Server 或单条命令

```sh
# 本地 stdio MCP 代理（自动发现工具、注入 guard_status/guard_checklist 与 context_anchor）
agents-lean proxy --os-sandbox --workspace . -- npx -y chrome-devtools-mcp@latest

# 零常驻 stdio -> HTTP/SSE MCP 桥接（无需后台进程、无需占用本地端口）
agents-lean proxy --workspace . --upstream-url https://mcp.example.com/mcp --header "Authorization: Bearer $MCP_TOKEN"

# 可选本地 HTTP/SSE 反向代理（适合只接受 HTTP URL 的客户端）
agents-lean proxy-http --listen 127.0.0.1:8787 --upstream https://mcp.example.com/mcp --header "Authorization: Bearer $MCP_TOKEN"

# 在 Lean 4 校验 + OS 级内核沙箱（macOS Seatbelt / Linux Landlock）下运行单条命令
agents-lean exec --os-sandbox -- cargo test
agents-lean sandbox-profile
```

---

## 三、开箱即用的 `agent-protocol` 配方

所有规则统一写在 `AGENTS.md` 的 ```` ```agent-protocol ```` 代码块里：

### Coding Agent（严格模式 + 结束前测试门禁）

```agent-protocol
presets: [coding/strict-pack, coding/test-before-stop]
context_anchor: true
safe_commands: ["cargo check", "cargo clippy"]
test_commands: ["cargo test"]

- id: protect-migrations
  deny: Write, Edit, MultiEdit, NotebookEdit
  when: this.arg.path starts_with "migrations/"
  message: "禁止修改数据库迁移目录。"
```

### 浏览器 Agent（真实 Chrome DevTools & Playwright MCP）

```agent-protocol
presets: [browser/strict-active-tab]
context_anchor: true
```

`browser/strict-active-tab` 自动强制：
- 在点击、快照、截图、上传、弹窗、缩放、模拟或导航前必须先新开自己的页签（`new_page` / `browser_new_tab`）。
- 后台新开页签（`new_page(background=true)`）须显式 `select_page` 选中后才可操作。
- 即使已新开过页面，显式传入他人 `pageId` 仍会被硬拦截；分页参数 `pageIdx` 不会与 `pageId` 混淆。
- 结束前（Stop-Gate）必须关闭本会话打开的全部页签。

### WorkAgent / 财务 / 多阶段 SOP

```agent-protocol
presets: [work/draft-before-send, work/verifier-gate]
context_anchor: true
wait_approval_secs: 60

- id: spend-cap
  limit: charge, purchase, transfer_funds
  max: 5000
  mode: sum_of amount per vendor
  message: "单会话对同一供应商累计支出不得超过 5000。"

- id: approve-prod-delete
  before: delete_*
  when: this.arg.env == "prod"
  require: $host:approve
  consume_once: true
  valid_for_secs: 300
  message: "删除生产资源前须获得 300 秒内有效的人工单次审批。"
```

---

## 四、`agent-protocol` 完整语法速查

### 顶层指令

| 指令 | 取值 | 作用 |
| :--- | :--- | :--- |
| `presets` | 预设 ID 列表 | 展开内置预设（运行 `agents-lean presets` 查看全部） |
| `mode` | `enforce` \| `observe` | `observe` 仅记录不拦截，方便首日零阻力接入 |
| `context_anchor` | `true` \| `false` | 在 Hook 与 MCP JSON/SSE 响应中回注确定性状态锚点 |
| `safe_commands` | 字符串列表 | 允许通过 `safe_exec` 的只读/检查命令 |
| `test_commands` | 字符串列表 | 退出码为 0 时自动记录 `$host:test_pass` 的测试命令 |
| `allow_raw_shell` | `true` \| `false` | 是否关闭严格 Shell 分类（默认 `false`） |
| `wait_approval_secs` | 整数 | 遇人工审批规则时原地等待热放行的秒数 |
| `alias` | `原始名 -> 标准名` | 自定义工具别名映射（`*` 通配符可直接使用） |
| `extract` | 提取器块 | 自定义返回值提取（`out`、`json_path`/`line_marker`/`after_prefix`/`key_value`、`as_string`） |

### 六类 Lean 4 已证规则原语

1. **前置依赖（`before` / `require`）** — `requireSince`：调 A 前 B 必须已成功。支持 `when`（含多通配符 `matches` 如 `"src/*/secret*.ts"`）、`where`（`earlier.arg.X == this.arg.Y` 或 `earlier.out.X == this.arg.Y`）、`invalidated_by`、`consume_once`、`valid_for_secs`。
2. **因果禁忌（`after` / `forbid`）** — `forbidAfter`：触发 A 成功后（可选 `after_when`）禁止 B，直到 `cleared_by`（如 `$host:declassify`）。
3. **义务门禁（`obligate` / `fulfill`）** — `obligate`：A 成功后，结束回合（`$lifecycle:stop`）前必须完成 B（支持 `where` 绑定）。
4. **工作流状态机（`workflow`）** — 定义初始状态、`transition: s1 -> s2 on <事件> [when <条件>]` 以及 `forbid_in: <状态> -> <工具>`。
5. **上限与防循环（`limit`）** — `max` 配合 `mode`：`total` | `total per <scope>` | `distinct_by <key>` | `consecutive_same <key>` | `sum_of <key>` | `sum_of <key> per <scope>`，可选 `reset_by`。
6. **直接禁止（`deny`）** — 无条件或带 `when` 条件的硬拦截（原生支持 `slack_*` 等通配符与 `matches` 字段匹配）。

---

## 五、离线验真、CI、仿真与 SDK

```sh
# 生成 0600 权限主机 HMAC-SHA256 签名密钥（可选）
agents-lean keygen

# 离线 SHA-256 哈希链 + 可选 HMAC + Lean 4 全量重放验真
agents-lean verify [--session <ID>] [--all-sessions] [--require-sig]

# 导出 HTML / Markdown 合规证明书
agents-lean report [--all-sessions] --format html --out cert.html

# 场景回归仿真与交互式规则沙箱
agents-lean simulate --agents-md examples/AGENTS.protocol.md --trace examples/trace.sample.json
agents-lean repl

# CI 单调策略回归检查（拦截规则、mode、safe_commands、test_commands 弱化）
agents-lean policy-diff --base old-AGENTS.md --head AGENTS.md

# 基于会话日志推荐候选规则
agents-lean suggest-rules

# 将 Lean 重放链头写入或校验 Git Commit Trailer
agents-lean anchor-git [--verify-trailer "<MSG>"]
```

### 零依赖 SDK 与模板

- Python SDK：[`sdk/python/lean_agent_guard.py`](../sdk/python/lean_agent_guard.py)
- TypeScript SDK：[`sdk/typescript/lean_agent_guard.ts`](../sdk/typescript/lean_agent_guard.ts)
- CI 模板：[`examples/ci/verify-lean-guard.yml`](../examples/ci/verify-lean-guard.yml)
- 完整规则与测试轨迹示例：[`examples/AGENTS.protocol.zh-CN.md`](../examples/AGENTS.protocol.zh-CN.md) · [`examples/trace.sample.json`](../examples/trace.sample.json)

---

## 六、命令总览

| 分类 | 命令 |
| :--- | :--- |
| 配置与规则 | `setup`, `init`, `inspect-tools`, `wrap-mcp`, `draft [--llm]`, `check`, `presets`, `setup-claude`, `setup-codex`, `setup-cursor`, `setup-gemini`, `doctor`, `syntax` |
| 运行时拦截 | `proxy`（stdio 与 `--upstream-url`）, `proxy-http`, `exec`, `protocol-serve`, `hook`, `post-hook`, `stop-hook`, `session-anchor`, `codex-hook`, `cursor-hook`, `gemini-hook` |
| 运维与审计 | `status`, `sessions`, `watch`, `signal`, `spawn`, `run-test`, `reset`, `verify`, `report`, `keygen`, `simulate`, `repl`, `policy-diff`, `suggest-rules`, `anchor-git`, `sandbox-profile` |

---

## 七、常见问题排查

| 现象 | 原因 | 解决方法 |
| :--- | :--- | :--- |
| 测试中 `setup` 扫到了宿主 IDE 配置 | 默认会只读扫描用户主目录 | 设置 `AGENT_GUARD_NO_USER_MCP=1` 隔离，或用 `AGENT_GUARD_USER_HOME=<DIR>` 指定测试目录 |
| 规则提示找不到工具名 | 拼写错误或 MCP 工具前缀不一致 | 运行 `agents-lean inspect-tools` 后再 `agents-lean check` |
| `proxy --upstream-url` 连不上远程 MCP | 缺少认证头或 Token 过期 | 传入 `--header "Authorization: Bearer ..."` 或设置 `AGENT_GUARD_UPSTREAM_HEADERS_JSON` |
| 改完文件后 push / stop 被拦 | 编辑动作自动使测试证据失效 | 运行 `agents-lean run-test -- <测试命令>` 重新解锁 |
| 找不到内核二进制 | 尚未编译或不在搜索路径 | 运行 `./scripts/build.sh` 或设置 `AGENT_GUARD_KERNEL` |
