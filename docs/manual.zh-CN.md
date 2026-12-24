# agents.lean 使用与配置手册

[English](manual.md) · **简体中文**

这份手册面向**不想学 Lean 4、也不想死记配置语法**的开发者。你只需要两条命令就能把运行时栅栏挂到自己的项目和 AI Agent 上；只有在需要加特殊规则时，直接从下面的「场景配方」复制粘贴即可。

---

## 一、30 秒自然语言 / 零语法上手（推荐）

假设你已经在 [agents.lean](../README.zh-CN.md) 目录跑过 `./scripts/build.sh`（并且把 `agent-guard-proxy` 加进 `PATH`，或者直接用它的完整路径）：

```sh
# 进入你要保护的项目目录
cd /path/to/your/project

# 第 1 步（方式 A —— 自然语言自动生成 + Lean 4 自动自检，最省心！）：
agent-guard-proxy draft \
  "探索阶段只能读代码，锁定只改 src/auth，禁止改 migrations 和 billing，先读后写，禁止删除 .sql 文件，查 prod_ 表需要审批，最多改 10 个文件，同一文件连续改超过 4 次熔断，只允许访问 api.github.com" \
  --out AGENTS.md

# 也可以直接分析已有的大白话规范文件：
agent-guard-proxy draft --from-file docs/agent-rules.txt --out AGENTS.md

# 第 1 步（方式 B —— 预设模板）：自动扫描锁文件/迁移目录/CI 生成 AGENTS.md
agent-guard-proxy init --profile coding

# 第 2 步：自动接入你正在用的 Agent（不会覆盖你原有配置）
agent-guard-proxy setup-claude --write    # Claude Code (.claude/settings.json)
# 或：
# agent-guard-proxy setup-codex --write   # OpenAI Codex CLI (.codex/hooks.json + .codex/config.toml；Codex 内执行 /hooks 信任)
# agent-guard-proxy setup-cursor --write  # Cursor (.cursor/hooks.json + .cursor/mcp.json)
# agent-guard-proxy setup-gemini --write  # Gemini CLI (.gemini/settings.json)

# 第 3 步：一键体检，确认 5 项全绿
agent-guard-proxy doctor
```

到这里就**配置完了**，一行语法都不用背！

> 忘记怎么写规则时，随时在终端运行 `agent-guard-proxy syntax` 查看一屏速查卡。

### 四套开箱即用的 `--profile` 模板

| Profile | 适用场景 | 自动启用的保护 |
| :--- | :--- | :--- |
| `protocol` *(推荐通用)* | Coding + Stop-Gate 通用协议 | 生成 ```` ```agent-protocol ````：`coding/strict-pack` + `coding/test-before-stop` + `context_anchor: true` |
| `browser` | 浏览器 Agent / Chrome DevTools MCP | 生成 ```` ```agent-protocol ````：`browser/own-page` + `browser/close-own-pages`（结束前关标签）+ 单页签隐私隔离 |
| `work` | 办公 / 业务 WorkAgent | 生成 ```` ```agent-protocol ````：`work/draft-before-send` + `work/verifier-gate` + `work/spend-limit` + 60s 热审批 |
| `coding` *(旧版默认)* | 日常 Coding Agent 开发（`agent-guard`） | 先读后写、改代码后必须通过测试才能 push `main`、读 `.env` 后断网、自动保护检测到的锁文件/迁移目录 |
| `db-readonly` | 后端 / 数据分析项目 | 包含 `coding` 全部保护 + **数据库严格只读**（硬拒绝一切 `DROP`/`DELETE`/`UPDATE`/`INSERT`）+ 禁删 `.sql` |
| `ops-strict` | 生产运维 / 高敏仓库 | 步数上限 30 + 数据库只读 + **每次写文件和 `git push` 都必须人工单次审批** |
| `minimal` | 轻度防越界、不限制改写习惯 | 仅启用工作区沙箱隔离 + 读敏感文件后断网，不强制先读后写 |

> **v1.7–v1.8 新增**：安装后可直接使用更简洁的 **`agents-lean`** 别名；支持 **`SessionStart`/`PreCompact` 第 0 步抗压缩记忆锚点**、**`browser/strict-active-tab`**（真实 Chrome DevTools / Playwright MCP 隐式当前页签隔离）、**`obligate` Stop-Gate**、**工具名通配符（`slack_*`）与多字段复合绑定**、**`proxy-http`**（Streamable HTTP/SSE 远程 MCP 代理）与 **`proxy --os-sandbox`**、**`agents-lean keygen`** 一键 HMAC-SHA256 密钥托管，以及 **`verify-protocol --all-sessions`** 多 Agent 跨会话联合溯源验真！

---

## 二、日常使用工作流（被拦住了怎么办？）

挂上栅栏后，平时写代码基本无感（每次检查 15–76 µs）。真正需要你介入的只有 3 种情况：

### 1. 遇到普通违规（如盲写文件、改受保护文件）
Agent 收到报错后会自动看到 `Repair Hint`，通常**不需要你操作**——比如盲写被拦后，Agent 会自动先调用 `Read` 读文件，再重新 `Edit`。

### 2. 改完代码准备 `git push origin main`
只要 Agent 改过文件，测试状态就会自动重置为 `false`，此时 `git push origin main` 会被数学锁死。
你在自己的终端执行一次**可信测试**：

```sh
agent-guard-proxy run-test -- cargo test
# 或者：agent-guard-proxy run-test -- pnpm test
```

只有测试命令**真实返回退出码 0** 时，宿主才会向栅栏注入 `HostEvent.recordTestPass`，解锁对 `main` 的推送。

### 3. 遇到高危操作请求人工审批（如删文件、查 `prod_*` 表、强推）
拦截提示里会直接给出审批令牌（例如 `rule:prod-table-approval` 或 `fs:delete:/path/to/tmp.txt`）。
如果你确认放行这一次，在自己终端敲：

```sh
agent-guard-proxy approve rule:prod-table-approval
```

审批令牌是**单次消耗（用完即毁）**的：Agent 重试这一次会放行，第二次再试图调用同类操作依然会被拦住。

### 4. 超长流程相位门与任务作用域锁（`phase` / `lock-scope`）

做 50～500 步的大型重构或跨模块任务时，你可以在终端里控制**阶段相位**与**修改作用域**（Agent 自身绝无权篡改阶段或放宽目录锁）：

```sh
# 1. 探索阶段：只允许读代码、查日志，数学锁死一切改/删/推/写库
agent-guard-proxy phase explore

# 2. 实施阶段 + 作用域锁：只允许修改 src/auth 和 tests/auth，杜绝顺手改坏其他模块
agent-guard-proxy phase implement
agent-guard-proxy lock-scope src/auth tests/auth

# 3. 验证阶段：冻结代码修改，运行可信测试
agent-guard-proxy phase verify
agent-guard-proxy run-test -- cargo test

# 4. 发布阶段：继续冻结代码修改，同时解锁受保护分支的 git push
agent-guard-proxy phase release

# 切换到下一个任务时解除目录锁
agent-guard-proxy unlock-scope

# 人工检查点（复核 diff / 日志后安全续跑，不必重启或清空整场状态）
agent-guard-proxy continue-loop       # 复核后重置防死循环连写计数
agent-guard-proxy extend-files 5      # 复核后临时扩容爆炸半径 +5 个文件
agent-guard-proxy declassify          # 确认无敏感泄露后单独清除污点，保留其余会话历史
```

### 5. 查看当前状态 / 离线复核审计日志

```sh
# 查看当前会话是否染污（secretTainted）、已读文件、测试是否通过、剩余审批令牌
agent-guard-proxy status

# 离线校验 SHA-256 哈希链，并用全新 Lean 4 内核从头重放核对每条记录
agent-guard-proxy verify-audit

# 重置当前会话状态（例如读过 .env 被断网后，想开启干净会话）
agent-guard-proxy reset
```

---

## 三、常见需求“复制即用”配方（Recipes）

规则都写在 `AGENTS.md` 里的 ```` ```agent-guard ```` 代码块中（普通 Markdown 文字和其它代码块完全不受影响）。下面挑你需要的复制进去即可：

### 配方 1：保护指定目录或文件禁止修改/删除
```markdown
```agent-guard
extends:
  - coding/strict@v1

protect_paths:
  - billing          # 整个 billing/ 目录禁止写/删（仍允许读）
  - config/prod.toml # 单个文件禁止写/删
```
```

> 提示：你不需要手动把 `AGENTS.md` 写进 `protect_paths`，程序会**自动保护 `AGENTS.md` 本身**，防止 Agent 偷改规则。

### 配方 2：控制允许访问的外网域名（读过敏感文件后自动全断网）
```markdown
```agent-guard
extends:
  - coding/strict@v1

# 补充你项目的敏感文件名（会和官方默认 .env / id_rsa / credentials.json 等合并）
secret_names:
  - .env.staging
  - service-account.json

# 只有在“没读过任何敏感文件”的前提下，才允许访问这些域名（只写裸域名，不要带 https://）
allowed_hosts:
  - api.github.com
  - docs.rs
  - api.internal.company.com
```
```

### 配方 3：禁止删除某类后缀的文件（例如 `.sql`、`.tf`）
```markdown
```agent-guard
extends:
  - coding/strict@v1

rules:
  - id: no-delete-sql
    when:
      action: fs_delete
      path_ext: .sql
    effect: deny
    message: "禁止删除 .sql 文件"
    hint: "请新增正向回滚迁移文件，不要直接删除历史 SQL。"
```
```

### 配方 4：查生产表 `prod_*` 或推 `release/*` 分支必须人工点一次同意
```markdown
```agent-guard
extends:
  - coding/strict@v1

rules:
  - id: prod-table-approval
    when:
      action: sql_query
      table_prefix: prod_
    effect: require_approval
    message: "访问 prod_* 生产表必须先获得人工单次审批"
    hint: "请提醒用户在终端运行：agent-guard-proxy approve rule:prod-table-approval"

  - id: release-branch-approval
    when:
      action: git_push
      branch_prefix: release/
    effect: require_approval
    message: "推送 release/* 分支必须获得发布负责人审批"
    hint: "请提醒用户在终端运行：agent-guard-proxy approve rule:release-branch-approval"
```
```

### 配方 5：禁止任何外发 HTTP POST/PUT/DELETE（只允许 GET 读文档）
```markdown
```agent-guard
extends:
  - coding/strict@v1

allowed_hosts:
  - api.github.com
  - docs.rs

rules:
  - id: no-http-post
    when:
      action: http_request
      http_method: POST
    effect: deny
    message: "禁止通过 HTTP POST 向外部提交数据"
    hint: "仅允许只读 HTTP GET 请求。"
```
```

---

## 四、`agent-guard` 完整语法速查表

规则块必须用三个反引号加 `agent-guard`（或 `lean-guard`）包裹：

````markdown
```agent-guard
# 井号开头是注释
```
````

### 1. 顶层字段一览

| 字段名 | 类型 | 是否必填 | 含义说明 | 示例 |
| :--- | :--- | :---: | :--- | :--- |
| `use` | 列表 | 可选 *(纯微内核模式)* | 零强制基础公理，只按需启用指定原子插件（运行 `list-plugins` 查看全部 17 个） | `use: [net/host-allowlist, db/readonly, guard/step-budget]` |
| `extends` | 列表 | 可选 | 继承官方认证预设包（多套会单调取严，**不能被下方配置削弱**） | `extends: [coding/strict@v1]` |
| `test_exempt_extensions` | 列表 | 可选 | 不触发 `testsPassed` 重置的文档后缀列表 | `test_exempt_extensions: [.md, .txt]` |
| `protect_paths` | 列表 | 可选 | 工作区内禁止写/删的路径（支持目录或单文件，允许读） | `protect_paths: [migrations, Cargo.lock]` |
| `secret_names` | 列表 | 可选 | 敏感文件名或目录名；读过即永久染污会话，封死一切外网 | `secret_names: [.env, id_rsa]` |
| `protected_branches` | 列表 | 可选 | 受保护 Git 分支（配合 `require_tests_before_push` 生效） | `protected_branches: [main, master]` |
| `allowed_hosts` | 列表 | 可选 | 未染污时允许访问的外网**裸域名**（不带 `https://` 和端口） | `allowed_hosts: [api.github.com]` |
| `require_read_before_write` | 布尔 | 可选 | `true` 时，写任何文件前必须先 `Read` 过它 | `require_read_before_write: true` |
| `require_tests_before_push` | 布尔 | 可选 | `true` 时，写代码后必须经 `run-test` 通过才能 push 保护分支 | `require_tests_before_push: true` |
| `max_steps` | 整数 | 可选 | 单次会话允许的最大工具调用步数（防死循环） | `max_steps: 100` |
| `initial_phase` | 字符串 | 可选 | 初始工作流阶段：`unrestricted` / `explore` / `implement` / `verify` / `release` | `initial_phase: explore` |
| `lock_scope` | 列表 | 可选 | 任务作用域锁：仅允许在此目录列表内写/删文件 | `lock_scope: [src/auth]` |
| `safe_commands` | 列表 | 可选 | 允许在 `Bash` 中直接运行的干净本地构建/测试前缀（禁止任何元字符及解释器/网络/删除命令） | `safe_commands: ["cargo check", "pytest"]` |
| `tool_capabilities` | 列表 | 可选 | 声明第三方 MCP 能力等级（`read_only`/`local_mutate`/`external_network`/`privileged`），未声明默认拒绝 | `tool_capabilities: ["mcp__slack__post_*: external_network"]` |
| `action_quotas` | 列表 | 可选 | 通用会话动作配额（`id: action <= N`），由 `flow/action-quota` 强制执行 | `action_quotas: ["max-mcp: mcp_tool <= 10"]` |
| `prerequisites` | 列表 | 可选 | 通用 Past-LTL 前置里程碑门禁（`id: action requires milestone [since action]`），由 `flow/prerequisite` 执行 | `prerequisites: ["sec: git_push requires security_scan since fs_write"]` |
| `max_modified_files` | 整数 | 可选 | 累计爆炸半径上限：整个会话最多改/删多少个不同文件（`0` 表示不限） | `max_modified_files: 15` |
| `max_consecutive_same_file_writes` | 整数 | 可选 | 防死循环熔断阈值：同一文件最多连续改写几次（`0` 表示不限） | `max_consecutive_same_file_writes: 5` |
| `plugins` | 列表 | 可选 | 启用编译级 Lean 4 领域插件（内置示例：`finance`） | `plugins: [finance]` |
| `rules` | 规则列表 | 可选 | 用户自定义声明式规则（只能收紧，受 Deny-Override 定理保护） | 见下表 |

> 列表字段同时支持**单行写法** `allowed_hosts: [api.github.com, docs.rs]` 和**多行写法**（每行 `- item`）。

### 2. 官方规则集（`extends` 可选值）

| 名称 | 作用一句话总结 |
| :--- | :--- |
| `core/sandbox@v1` | 工作区沙箱 + 未知工具默认拒绝 + 步数上限 100 |
| `core/anti-exfiltration@v1` | 内置常见密钥文件名污点隔离 + 默认拒绝外网 |
| `coding/strict@v1` | **日常首选**：含以上两条 + 先读后写 + 测试通过才可 push `main` + 保护常见锁文件与 `migrations`/CI |
| `db/readonly@v1` | 数据库强制只读（连审批都无法放行破坏性 SQL） |
| `ops/high-assurance@v1` | 步数上限 30 + 每次写文件/推送都必须人工单次审批 |

### 3. 自定义规则 `rules:` 字段与 `when:` 条件

每条规则格式固定为 5 个字段（`message` 和 `hint` 可省略，会自动生成默认值）：

```yaml
rules:
  - id: 唯一英文规则名        # 必填，不能重复
    when:                     # 必填，至少缩进一层；多个条件之间是“且 (AND)”关系
      action: ...
      ...
    effect: deny              # 必填：deny（硬拒绝）或 require_approval（需单次审批 rule:<id>）
    message: "拦截原因说明"    # 可选
    hint: "告诉 Agent 怎么改"  # 可选
```

`when:` 支持的全部 14 个条件谓词：

| 条件名 | 可填值 / 类型 | 说明 |
| :--- | :--- | :--- |
| `action` | `any`、`fs_read`、`fs_write`、`fs_delete`、`git_read`、`git_push`、`http_request`、`sql_query` | 匹配哪类工具动作（不写默认 `any`） |
| `path_prefix` | 相对工作区路径 | 匹配该目录或文件前缀（如 `billing/ledger`） |
| `path_ext` | 后缀字符串 | 匹配文件名后缀（如 `.sql`、`.tf`、`.lock`） |
| `branch` | 分支名 | 精确匹配 `git_push` 目标分支 |
| `branch_prefix` | 分支前缀 | 前缀匹配 `git_push` 分支（如 `release/`） |
| `force_push` | `true` / `false` | 匹配是否为强制推送 |
| `host` | 裸域名 | 精确匹配 `http_request` 域名 |
| `http_method` | `GET`/`POST`/`PUT`/`DELETE` | 匹配 HTTP 方法（自动转大写） |
| `table` | 表名 | 精确匹配 SQL 目标表 |
| `table_prefix` | 表名前缀 | 前缀匹配 SQL 表名（如 `prod_`） |
| `sql_destructive` | `true` / `false` | 匹配是否为写/DDL/多语句 SQL |
| `state_tainted` | `true` / `false` | 匹配当前会话是否已读过敏感文件 |
| `state_tests_passed` | `true` / `false` | 匹配当前测试状态是否为已通过 |
| `min_step_count` | 非负整数 | 匹配已执行步数 ≥ N（如第 20 步以后收紧策略） |

---

## 五、Safe-Exec 与多会话隔离说明

为了防止 Agent 通过 `Bash` 绕过栅栏，本工具对 `Bash` 采取 **Fail-Closed 白名单解析**：

- **明确放行并映射到 Lean 4 检查的单条干净命令**：
  - 单文件只读查看与搜索：`cat` / `head` / `tail` / `ls` / `tree` / `stat` / `wc` / `file`、`sed -n '1,50p' <单文件>`、安全 `rg`/`grep`（禁用 `--no-ignore`/`--hidden`/`-u`/`--pre`/`-f`）、安全 `find`（禁用 `-exec`/`-delete`），以及 `pwd`/`whoami`/`uname`/`which`（如 `cat .env` 或 `grep KEY .env` 会自动触发敏感污点）
  - 显式配置的 `safe_commands` 前缀（如 `"cargo check"`、`"cargo test"`、`"pytest"`、`"pnpm lint"` —— 依然严禁任何管道/分号/`..` 逃逸）
  - 单文件删除：`rm <单文件>`（不带 `-r`/`-f`/通配符，自动走审批门禁）
  - 只读 Git：`git status` / `diff` / `log` / `show` / `branch` / `rev-parse` / `ls-files` / `blame` / `describe`
  - 受控推送：`git push origin <分支>`（走保护分支测试门禁与强推审批门禁）
  - 干净 HTTP：`curl [-X METHOD] [-d 'text'] https://...`（走污点与域名白名单检查）
- **一律直接硬拒绝（Fail-Closed）的危险模式**：
  - 任何串联/管道/重定向/变量替换：`|`、`;`、`&`、`>`、`<`、`` ` ``、`$`、反斜杠转义
  - 绕过钩子或注入配置：`git push --no-verify`、`git -c ...`、`sed -i`、`rg --no-ignore`/`--hidden`、`find -exec`/`-delete`
  - 偷偷传本地文件：`curl -d @.env ...`、`curl -F ...`、`curl -T ...`、`curl -o ...`
  - 批量递归或任意脚本解释器：`rm -rf`、通配符 `*`、`bash -c`、`python -c`、`node -e`、`sudo`
- **按 `session_id` 多会话隔离**：Claude Code / Codex CLI / Cursor / Gemini CLI Hook 会自动携带 `session_id` / `conversation_id`，同一仓库里同时开多个终端或子 Agent 时彼此状态与审计日志严格隔离（不会因为终端 A 读了 `.env` 就把终端 B 也断网）；用 `agent-guard-proxy sessions` 查看所有活跃会话，用 `--session <ID>` 精准控制指定会话。

> 如果需要运行项目测试（如 `cargo test`、`pnpm test`），请由你在独立终端跑 `agent-guard-proxy run-test -- <测试命令>`，既安全又能自动解锁保护分支推送。

---

## 六、常见报错排查

| 报错关键词 | 原因 | 怎么修 |
| :--- | :--- | :--- |
| `unknown AGENTS.md rule key '...'` | 规则块里有拼写错误的键名（防静默失效） | 对照第四节表修正拼写，或跑 `agent-guard-proxy syntax` |
| `cannot weaken official preset guarantee ...` | 你继承了 `coding/strict` 等官方包，又试图把它的开关改松或调大 `max_steps` | 删掉放宽的那一行，或换用更轻的 `extends: [core/sandbox@v1]` |
| `policy conflict on '...'` | 同一个 `AGENTS.md` 里两个规则块对同一开关写了相反值 | 统一成同一个值，删掉重复定义 |
| `invalid allowed_hosts entry` | `allowed_hosts` 里带了 `https://` 或路径 `/` | 只写裸域名，例如 `api.github.com` |
| `could not locate 'agent-guard-kernel'` | 未编译内核或不在默认搜索路径 | 在仓库跑 `./scripts/build.sh`，或设置环境变量 `AGENT_GUARD_KERNEL=/path/to/agent-guard-kernel` |

---

## 七、全部 CLI 命令速查

```sh
# 自然语言自动生成 + Lean 4 自检 / LLM 提示词 / 零语法初始化与接入
agent-guard-proxy draft [--workspace <DIR>] [--from-file <FILE>] [--llm-prompt] [--out <FILE>] [--append] ["<中文或英文规则>"]
agent-guard-proxy init [--profile coding|db-readonly|ops-strict|minimal] [--out <FILE>] [--append]
agent-guard-proxy setup-claude [--workspace <DIR>] [--write]
agent-guard-proxy setup-codex [--workspace <DIR>] [--write]
agent-guard-proxy setup-cursor [--workspace <DIR>] [--write]
agent-guard-proxy setup-gemini [--workspace <DIR>] [--write]
agent-guard-proxy doctor [--workspace <DIR>]
agent-guard-proxy syntax

# 策略检查、沙盘模拟、防降级门禁与插件查看
agent-guard-proxy list-plugins
agent-guard-proxy list-presets
agent-guard-proxy check-policy [--workspace <DIR>] [--agents-md <FILE>]
agent-guard-proxy policy-diff --base <OLD.md> --head <NEW.md>
agent-guard-proxy simulate --trace examples/trace.sample.json
agent-guard-proxy repl [--workspace <DIR>]

# 超长流程控制、子 Agent 派生、人工检查点与执行证明报告
agent-guard-proxy phase [--workspace <DIR>] [--session <ID>] <unrestricted|explore|implement|verify|release>
agent-guard-proxy lock-scope [--workspace <DIR>] [--session <ID>] <PATH...>
agent-guard-proxy unlock-scope [--workspace <DIR>] [--session <ID>]
agent-guard-proxy spawn-session --parent <PARENT_ID> --child <CHILD_ID> [<SCOPE_PATH...>]
agent-guard-proxy record-milestone [--session <ID>] <MILESTONE>
agent-guard-proxy run-milestone [--session <ID>] <MILESTONE> -- <CMD...>
agent-guard-proxy continue-loop [--workspace <DIR>] [--session <ID>]
agent-guard-proxy extend-files [--workspace <DIR>] [--session <ID>] <EXTRA>
agent-guard-proxy declassify [--workspace <DIR>] [--session <ID>]
agent-guard-proxy sessions [--workspace <DIR>]
agent-guard-proxy proxy [--workspace <DIR>] [--session <ID>] -- <MCP_SERVER_CMD...>
agent-guard-proxy status [--workspace <DIR>] [--session <ID>]     # 零常驻模式：无需先启动任何后台进程！
agent-guard-proxy run-test [--workspace <DIR>] [--session <ID>] -- <TEST_CMD...>
agent-guard-proxy approve [--workspace <DIR>] [--session <ID>] <APPROVAL_TAG>
agent-guard-proxy reset [--workspace <DIR>] [--session <ID>] [--clear-audit]
agent-guard-proxy verify-audit [--workspace <DIR>] [--session <ID>]
agent-guard-proxy report [--workspace <DIR>] [--session <ID>] [--format md|html] [--out <FILE>]
agent-guard-proxy demo-v1 [--workspace <DIR>]
agent-guard-proxy demo-microkernel [--workspace <DIR>]
agent-guard-proxy demo-long-horizon [--workspace <DIR>]
```
