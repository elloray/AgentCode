# agents.lean 使用与协议手册

[真实模型与实际交付验收](live-acceptance.zh-CN.md) · [L1 证明及部署前提](l1-proof.zh-CN.md)

[English](manual.md) · **简体中文** · [L1 固定会话与验证方法](l1-proof.zh-CN.md)

本项目仅使用 `agent-protocol`。优先读取 `AGENT-PROTOCOL.md`，否则读取 `AGENTS.md`。两个来源同时包含现行协议会报错。已有配置必须通过审计才会安装钩子。宿主是否真的执行钩子，需要结合 `doctor --probe-codex` 和真实任务记录确认。

### 自定义工具、Meta 规则和逐条验收

参见 [带双人审批的归档示例](../examples/review-policy.md) 及 [验收报告](acceptance.zh-CN.md)。

| 声明 | 含义 |
| --- | --- |
| `- tool` | 指定 `version`、`effect`、`inputs`、`outputs` 和 `success`。可用 `source` 限制原始工具名称。声明任意工具后启用封闭清单。 |
| `effect` | `read`、`write`、`external`、`evidence`。后两种必须声明回执字段。`success` 支持 `ok`、`success`、`exit_code` 和 `mcp`。 |
| `- meta` | 使用 `for_tools` 指定工具名，或用 `for_effect` 选择完整分组。`require_kind` 可取 `requireSince`、`forbidAfter`、`workflow`、`limit`、`deny`、`obligate`。 |
| `evidence` 和 `require_when` | 限制可接受的成功证据工具以及匹配谓词。`where` 指定绑定。前置规则还可要求 `consume_once` 和 `max_age_secs`。 |
| `ceiling` | 对 `limit` 要求不可重置的会话总次数上限，按人分组或累计金额不能替代该约束。 |
| `- clause` | `intent` 保存原文，`rule` 指向展开后 ID。`facts` 须在至少一个示例中出现。`positive` 和 `negative` 都是包含 `history`、`call` 的单行 JSON，历史按时间正序。正例须通过全部规则，反例须被指定规则拒绝。 |

`distinct(arg.author, arg.reviewer1, arg.reviewer2)` 要求三个非空、无空白且互异的字符串 ID。宿主负责身份认证和授权。Meta 比较已声明的规则、谓词和工作流见证。样例无法单独证明自然语言翻译完整。

`AGENT_GUARD_SESSION` 或显式会话优先。无显式选择时，优先关联匹配的宿主线程或唯一活跃任务，多任务歧义会被拒绝。`verify` 与 `report` 均支持 `--require-complete` 和 `--replay-only`。`--require-sig` 默认要求完成。预检未提交、回执未决、最后一次 Stop 未通过、观察模式或模拟会话均不能通过严格完成检查。保留原始调用 ID、代理身份与输入以补交真实回执。仅在确定没有派发时释放预占。

### 让 Meta 规则检查实际证据

[冻结与维护示例](../examples/records-hold.md)展示完整语法。用 `agents-lean check --agents-md examples/records-hold.md` 在接入宿主前检查。

- **字段与结果**。`inputs: []` 可以省略。`external`、`evidence` 必须声明至少一个 `outputs` 字段。`input_types: [revision:int]` 和 `output_types: [done:bool, receiptId:id]` 的字段必须在对应清单中。类型有 `int`、`string`、`bool`、`id`。`id` 接受非空字符串或非负整数，布尔值无效。整数输入范围为 −2⁶³ 至 2⁶⁴−1。跨语言 ID 优先用十进制字符串，JavaScript 超出安全整数范围会被拒绝。
- **业务成功**。`success: ok` 要求宿主明确返回 `ok=true`。普通布尔字段的 `false` 是有效值。需要真值时写 `success_when: out.done == true`。条件只能引用已声明字段。成功标志为真而业务证据不合格时调用仍未决，明确返回 `ok=false` 则记为失败。
- **前置与禁令**。`requireSince` 的 `evidence` 是允许的来源。`forbidAfter` 必须列出需要触发禁令的全部来源，不能私自缩小触发条件。默认不允许 `cleared_by`。允许解除时由 Meta 明列 `allow_clear_by: $host:release_record`，同一对象的解除同时声明 `where` 与 `clear_field`。不接受通配、普通工具或能触发同一禁令的解除事件。
- **有序工作流**。`in_state` 指定必须到达的禁止状态。简单转移会自动尝试有限条路径。有条件、循环、通配或依赖其他规则时，用 `witness` 给出按时间正序排列的单行 JSON 事件数组。每一步都按真实的首条匹配顺序、前置规则和已声明契约检查，最后必须由该工作流自身拒绝目标。没有可验证路径时拒绝加载。它保证存在一条有效见证，不能推出所有业务情形都已列全。
- **条款**。正反样例的历史也必须逐步可执行，历史时间不能逆序。负例必须由指名规则拦截。若工具清单已封闭，样例的调用及成功回执必须满足对应契约。

### 引擎身份与回执恢复

`check` 分别打印策略内容与实际执行引擎的摘要。可信启动器可设置 `AGENT_GUARD_EXPECT_KERNEL_SHA256` 固定预期内核。签名会话和快照绑定内核、代理与协议，更换构建或签名密钥后须另开会话。严格重放保留原始二进制和密钥。`agents-lean verify --session task-1 --replay-only --compare-engine` 可比较其他构建，只给出诊断结果，不能据此签发完成结论。

Codex 直接执行的参数数组原样用于分类和测试认证。补丁预检记录每个目标的预期内容摘要。回调核对全部新增、修改、删除或移动文件的实际状态及成功清单。无法判定的补丁、错误页签或缺失业务回执都会保留预占。用 `status --json` 查找 `agent`、`checkSeq`、`startedMs`、`toolUseId` 和 `missing`。核实结果后在原适配器内用同一请求补交，不要重复执行可能已经生效的动作。钩子的事后反馈无法撤销已发生的外部副作用。派生会话前需完成所有未决调用并关闭自有页签。

仅受信任的操作员可在已签名、强制执行的 MCP 会话中使用 `agents-lean reconcile-mcp --session task-1 --from-file receipt.json`。请先核对服务端记录。文件的 `response` 是原始 MCP `result` 对象，`checkSeq`、`toolUseId`、`agent`、`tool` 和 `arguments` 须匹配原预检。命令复用原适配器校验，记录宿主补交标记，不重新发起业务调用。必须隔离操作员命令和密钥。代理没有独立验证远端服务签名，无法替宿主判断回执来源。SDK 只能释放自身尚未执行、没有未决回执的预占。

```json
{"checkSeq":2,"toolUseId":"mcp-123-1","agent":null,"tool":"store","arguments":{"ref":"A"},"response":{"ok":true,"ref":"A","receiptId":"r-1"}}
```

## 一、接入新项目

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
agents-lean draft "调用 deploy_k8s 前必须先调用 helm_diff，禁止调用 slack_*，浏览器必须新开页面并在结束前关闭" --out candidate.md

# LLM 闭环生成（自动注入真实工具名 + 最多 3 轮 Lean 4 报错自动修复）
agents-lean draft --llm "before deploy_k8s require helm_diff" --out candidate-llm.md
# 支持 provider：ollama | gemini | openai | anthropic

# 审计当前策略。preview 单独展示生成的单规则示例
agents-lean check
agents-lean check --json
agents-lean preview
agents-lean presets
agents-lean syntax
```

---

## 二、日常工作流

Lean 4 `FastState` 增量判定调用。端到端耗时还取决于规则、活动对象数量、宿主和日志落盘。拒绝时返回修复提示。

### 可信宿主信号（`run-test` 与 `signal`）

受信任的宿主负责注入 `$host:*` 信号。隔离宿主命令、签名密钥和运行时目录，避免代理直接取得签发权限。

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
# 实时监控台（y 审批 / c 解除循环 / d 去污 / s 查看状态）
agents-lean watch [--session <ID>]

# 查看当前 Lean 4 状态、待办义务与已追踪对象（默认人类可读，脚本加 --json）
agents-lean status [--session <ID>] [--json]

# 列出当前工作区全部隔离会话（支持直接传 s-<12hex>）
agents-lean sessions

# 只允许清理未签名的模拟会话。已签名或真实任务必须保留历史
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
  deny: Write, Edit, MultiEdit, Delete
  when: arg.path starts_with "migrations/"
  message: "禁止修改数据库迁移目录。"
```

### 浏览器 Agent（真实 Chrome DevTools & Playwright MCP）

```agent-protocol
presets: [browser/strict-active-tab]
context_anchor: true
```

MCP 代理在开页前自动发起一次经过预检和提交的列页，受普通策略限制。原始 SDK 和钩子需先发出 `list_pages` 或 `browser_tabs(action=list)`，SDK 包装器也可传入 `inventory`。Chrome 新增页必须是唯一增量，可信 SDK 可只回传稳定的新 `pageId`，原清单继续保留。已关闭的稳定 ID 不能复用。Playwright 索引从 0 连续编号，按最新页优先关闭，同一会话只使用一种浏览器适配器。并发变化无法核实时保持未决。严格预设会执行以下检查。
- 在点击、快照、截图、上传、弹窗、缩放、模拟或导航前必须先新开自己的页签（`new_page` / `browser_new_tab`）。
- 后台新开页签（`new_page(background=true)`）须显式 `select_page` 选中后才可操作。
- 即使已新开过页面，显式传入他人 `pageId` 仍会被硬拦截；分页参数 `pageIdx` 不会与 `pageId` 混淆。
- 结束前（Stop-Gate）必须关闭本会话打开的全部页签。

### WorkAgent / 财务 / 多阶段 SOP

`work/verifier-gate` 将最近一次结论与 `doc` 和 `version` 绑定。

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
  before: delete_record
  when: arg.env == "prod"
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
| `test_commands` | 字符串列表 | 完整参数匹配，显式设置会替代默认测试。仅已准入且真实退出码为 0 的执行可取得 `$host:test_pass` |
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
agents-lean verify --session "$SESSION" --require-sealed --expect-head "$HEAD_AT_STOP" --expect-document "$DOCUMENT_AT_START"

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

### 验签和本地 Git 记录

每条日志的 `authMode` 都在哈希覆盖范围内，同一会话全程一致。`authentication=verified-hmac-sha256` 表示已用宿主密钥核实签名。缺少原密钥时，签名会话只允许 `--replay-only` 查看决策，结果标记为 `INCOMPLETE` 和 `unverified-signatures`。`unsigned` 只表示本机未签名运行。受信任的验收入口应指定 `--require-sig` 或 `--require-sealed`。换构建或日志格式后开启新会话，旧记录配合原始工具和密钥复核。

`anchor-git` 要求签名、完成、当前工作区规则和源文件摘要一致。已固定 L1 的任务还会复核封存。`--verify-trailer` 校验唯一完整的凭据块。可在有需要的仓库中运行 `bash scripts/install-git-hook.sh --repo "$REPO" --strict`。它为 Git 安装 `prepare-commit-msg` 和 `commit-msg`，检查提交说明中的原有凭据及正常编辑后的最终文本。指定会话可用 `--session` 或 `AGENT_GUARD_SESSION`。安装器遇到已有的其他钩子或自定义钩子目录会退出。用户拥有的本地钩子无法约束其他机器和未受管的 Git 客户端。凭据指向会话，提交内容、分支权限和合入还需要独立的服务端检查。

### 零依赖 SDK 与模板

- Python SDK：[`sdk/python/lean_agent_guard.py`](../sdk/python/lean_agent_guard.py)
- TypeScript SDK：[`sdk/typescript/lean_agent_guard.ts`](../sdk/typescript/lean_agent_guard.ts)
- CI 模板：[`examples/ci/verify-lean-guard.yml`](../examples/ci/verify-lean-guard.yml)
- 完整规则与测试轨迹示例：[`examples/AGENTS.protocol.zh-CN.md`](../examples/AGENTS.protocol.zh-CN.md) · [`examples/trace.sample.json`](../examples/trace.sample.json)

---

## 六、命令总览

| 分类 | 命令 |
| :--- | :--- |
| 配置与规则 | `setup`, `init`, `inspect-tools`, `wrap-mcp`, `draft [--llm]`, `check`, `presets`, `setup-claude`, `setup-codex`, `codex-exec`, `setup-cursor`, `setup-gemini`, `doctor`, `syntax` |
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
