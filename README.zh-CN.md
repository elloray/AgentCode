<div align="center">

# LeanAgentGuard

**下一代可执行 `AGENTS.md`：用 Lean 4 给 AI Agent 装上不可绕过的运行时硬护栏。**

[English](README.md) · **简体中文**

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-2563eb.svg" alt="License: MIT" height="20" /></a>
  <a href="kernel/lean-toolchain"><img src="https://img.shields.io/badge/Lean%204-v4.37.1-7c3aed.svg" alt="Lean 4 v4.37.1" height="20" /></a>
  <a href="proxy/Cargo.toml"><img src="https://img.shields.io/badge/Rust-1.85%2B-ea580c.svg" alt="Rust" height="20" /></a>
  <a href="#为什么靠谱"><img src="https://img.shields.io/badge/Lean%204%20%E8%AF%81%E6%98%8E-96%20%E6%9D%A1%E5%AE%9A%E7%90%86%20%7C%200%20sorry-16a34a.svg" alt="96 条定理" height="20" /></a>
  <a href="#30-秒快速上手"><img src="https://img.shields.io/badge/%E8%BF%90%E8%A1%8C%E5%BD%A2%E6%80%81-%E9%9B%B6%E5%90%8E%E5%8F%B0%E8%BF%9B%E7%A8%8B%20%7C%20~5ms-0891b2.svg" alt="零后台进程 ~5ms" height="20" /></a>
</p>

[解决什么痛点](#解决什么痛点) · [30 秒上手](#30-秒快速上手) · [怎么写规则](#怎么写规则) · [长任务控场与审计](#长任务控场与审计) · [为什么靠谱](#为什么靠谱) · [完整手册](docs/manual.zh-CN.md)

</div>

---

## 解决什么痛点

传统的 `AGENTS.md` 和系统提示词只是写给模型看的“软建议”——聊久了上下文一压缩，或者遇到提示词注入，模型照样会忘、会偷懒、会绕开。

**LeanAgentGuard** 是更高级、真正在运行时生效的规则层：直接卡在 AI 调工具之前（Claude Code / Cursor Hook 和 MCP 代理），每次读写文件、跑命令、发网络请求、查数据库之前先做硬拦截：

- **防止瞎改乱删**：受保护的文件/目录（如 `migrations/`、`Cargo.lock`、`AGENTS.md` 自己）绝对改不动；覆盖已有文件前必须先读过；删文件、强推分支、危险 SQL 必须你人工单次放行。
- **防跨步泄密（不止看单步）**：只要 Agent 读过 `.env`、`id_rsa` 等敏感文件，**之后整场对话里所有外网请求和外部 MCP（比如 Slack / GitHub 发消息）全部自动封死**，堵住“先读密钥 → 再借白名单发走”的经典漏洞。
- **管住长流程不跑偏**：
  - **分阶段锁权**：探索阶段只准看代码，开发阶段才能改，验证/发布阶段冻结代码修改。
  - **目录锁与范围上限**：把修改死锁在 `src/auth` 这类指定目录；限制一次任务最多改几个文件；同一文件连续改错 N 次自动熔断，防止死循环。
  - **先测后推**：只要改过代码，`git push main` 自动锁死，直到你真正跑通测试才解锁。
  - **子 Agent 不越权**：派生子 Agent 时只能把权限越缩越窄，绝不能突破父任务目录或洗白敏感记录。
- **被拦了会教 AI 怎么改**：每次拦截都会返回明确原因和修复提示，引导 Agent 自己修正，而不是原地报错卡死。
- **像乐高一样按需开关**：内置 **20 个独立安全插件**，没有硬塞的全局规矩——写代码 Agent 开全套防护，联网调研 Agent 只开“域名白名单 + 只读数据库 + 步数上限”，互不绑架。

| 对比 | 只靠 `AGENTS.md` 提示词 | 普通正则 / 单步校验 | **LeanAgentGuard** |
| :--- | :--- | :--- | :--- |
| 聊久了 / 遇注入还有效吗 | 容易遗忘或被绕过 | 单步有效，跨步容易漏 | **硬拦截，绕不过** |
| 能防“读 `.env` → 外发”吗 | 不能 | 很难追踪上下文状态 | **跨 Hook / Bash / MCP 全程联动拦截** |
| 资源占用 | 每轮占提示词空间 | 视实现而定 | **0 后台常驻进程、0 MB 空闲内存、单次 ~5 ms** |
| 规则自身有没有漏洞 | 冲突静默失效 | 手写规则容易漏边界 | **核心逻辑经 Lean 4 数学证明（96 条定理）** |

---

## 30 秒快速上手

> 需要先装好 [Elan（Lean 4）](https://github.com/leanprover/elan) 和 Rust 1.85+。

### 1. 构建并安装

```sh
git clone https://github.com/elloray/AgentCode.git && cd AgentCode
./scripts/build.sh
./scripts/install.sh   # 安装 agent-guard-proxy（1.8 MB）与 agent-guard-kernel（2.7 MB）到 ~/.local/bin
```

### 2. 说大白话生成规则（不用背语法）

切到你的项目目录，直接用中文或英文写需求，工具会自动生成 `AGENTS.md` 并立刻让 Lean 4 自检有没有写错：

```sh
cd /path/to/your/project

# 方式 A：直接用大白话生成规则并自动自检
agent-guard-proxy draft \
  "探索阶段只能读代码，锁定只改 src/auth，禁止改 migrations，允许运行 cargo check 和 cargo test，先读后写，禁止删除 .sql 文件，最多改 10 个文件，同一文件连改超 4 次熔断，只允许访问 api.github.com" \
  --out AGENTS.md

# 方式 B：套用开箱模板（coding | research | db-readonly | ops-strict | minimal）
agent-guard-proxy init --profile coding

# 可选：设一份跨项目全局默认护栏（~/.agent-guard/global.md），没写 AGENTS.md 的仓库也能自动受保护
agent-guard-proxy init --global --profile minimal
```

### 3. 一键接入 Claude Code / Cursor / Gemini CLI（或任意命令行 Agent）

```sh
agent-guard-proxy setup-claude --write   # 接入 Claude Code（PreToolUse + PostToolUse 自动测试解锁）
agent-guard-proxy setup-cursor --write   # 接入 Cursor 原生 Hooks（.cursor/hooks.json）与 MCP
agent-guard-proxy setup-gemini --write   # 接入 Gemini CLI（.gemini/settings.json）
agent-guard-proxy exec -- cargo test     # Codex / Aider / 任意 Shell 通用守卫（通过即自动解锁 push）
agent-guard-proxy doctor                 # 一键体检，全绿即可直接使用
```

想先体验效果？在仓库根目录直接跑内置演练：

```sh
./proxy/target/release/agent-guard-proxy demo-v1            # 综合演示（MCP 防泄密 / 子 Agent / 报告 / 防降级）
./proxy/target/release/agent-guard-proxy demo-long-horizon  # 长流程演示（分阶段 / 锁目录 / 防死循环 / 改文件上限）
./proxy/target/release/agent-guard-proxy repl               # 打开交互沙盘，随手试规则
```

---

## 怎么写规则

规则就写在项目根目录的 `AGENTS.md` 里的 ```` ```agent-guard ```` 代码块中，**改完即生效，无需重启任何服务**（而且 `AGENTS.md` 本身会自动防篡改，Agent 改不了自己的规矩）。

最常用的三种写法：

### 写法 1：按需拼装插件（推荐，最灵活）

用 `agent-guard-proxy list-plugins` 可以查看全部 20 个插件。比如写代码用 `coding/read-before-overwrite`（允许新建文件，覆盖旧文件必须先读）：

```markdown
```agent-guard
use:
  - guard/workspace-sandbox        # 只能动当前项目里的文件
  - guard/protect-paths            # 保护指定目录不被改删
  - coding/read-before-overwrite   # 覆盖旧文件前必须先读，新建文件直接放行
  - coding/test-before-push        # 改过代码必须跑通测试才能 push main
  - net/secret-taint               # 读过 .env 后自动断网（含外部 MCP）
  - net/host-allowlist             # 只允许访问白名单域名
  - flow/phase-gate                # 按阶段放权（探索/开发/验证/发布）
  - flow/blast-radius              # 限制本次最多改几个文件
  - flow/anti-loop                 # 同一文件反复瞎改自动熔断

protect_paths: [migrations, Cargo.lock]
allowed_hosts: [api.github.com, docs.rs]
safe_commands: ["cargo check", "cargo test"]
max_modified_files: 15
max_consecutive_same_file_writes: 5
```
```

### 写法 2：直接套官方预设 + 叠加自定义规则

不想一个个选插件，可以直接 `extends:` 继承官方套件，再补充项目专属规则（系统保证自定义规则**只能更严，绝不能偷偷放宽**官方底线）：

```markdown
```agent-guard
extends:
  - coding/strict@v1
  - db/readonly@v1

# 给第三方 MCP 工具标明权限等级（未声明的默认拦截）
tool_capabilities:
  - "mcp__context7__*: read_only"
  - "mcp__slack__post_*: external_network"   # 读过 .env 后自动封禁
  - "mcp__github__create_*: privileged"      # 高危动作需人工单次审批

# 自定义规则：禁止删 .sql、查生产表要审批
rules:
  - id: no-delete-sql
    when: { action: fs_delete, path_ext: .sql }
    effect: deny
    message: "禁止删除 .sql 文件"
    hint: "请新增回滚迁移脚本，而不是删历史 SQL。"

  - id: prod-table-approval
    when: { action: sql_query, table_prefix: prod_ }
    effect: require_approval
    message: "查 prod_* 表需要人工单次审批"
```
```

> 更多现成模板见 [`examples/AGENTS.custom.md`](examples/AGENTS.custom.md)、[`examples/AGENTS.research.md`](examples/AGENTS.research.md)，完整语法速查随时跑 `agent-guard-proxy syntax` 或看 **[使用手册](docs/manual.zh-CN.md)**。

---

## 长任务控场与审计

日常开一个独立终端，像“遥控器”一样随时给正在干活的 AI 放权、收权、查账：

```sh
# 0. 打开实时驾驶舱（拦截即时提醒，按一下 y 放行、c 继续循环、e 扩文件数）
agent-guard-proxy watch

# 1. 控阶段 & 锁范围（AI 自己无法伪造这些指令）
agent-guard-proxy phase explore                  # 先只读调研
agent-guard-proxy phase implement                # 允许改代码
agent-guard-proxy lock-scope src/auth tests/auth # 只能改这两个目录

# 2. 跑真测试 & 人工单次放行（配置 test_commands 后 Claude Code 跑完测试也会自动解锁）
agent-guard-proxy run-test -- cargo test         # 只有真退出码 0 才解锁 push main
agent-guard-proxy approve <审批令牌>              # 放行一次被拦的高危操作（用完即失效）
agent-guard-proxy continue-loop                  # 触发防死循环熔断后，确认没问题继续跑
agent-guard-proxy extend-files 5                 # 临时把改文件上限多放宽 5 个
agent-guard-proxy declassify                     # 确认脱敏后手动解除敏感断网

# 3. 多会话与子 Agent
agent-guard-proxy sessions                       # 查看所有并行的 Agent 会话状态
agent-guard-proxy spawn-session --parent default --child worker-1 src/auth/jwt

# 4. 上线前模拟 & 事后出证明报告 & CI 防规则降级
agent-guard-proxy simulate --trace examples/trace.sample.json
agent-guard-proxy verify-audit                   # 校验审计日志是否被篡改 + Lean 4 重放验真
agent-guard-proxy report --format html --out proof.html
agent-guard-proxy policy-diff --base old.md --head AGENTS.md
```

接入任意 MCP 工具同样只需在启动命令前加一层 `proxy`：

```sh
agent-guard-proxy proxy --workspace /path/to/your/repo \
  -- npx -y @modelcontextprotocol/server-filesystem /path/to/your/repo
```

---

## 为什么靠谱

1. **规则引擎直接由 Lean 4 证明并编译**：不是“纸上写证明、线上另写一套代码”——实际拦截你每一次工具调用的 2.7 MB 二进制就是 Lean 4 源码编译出来的，全部 **96 条安全定理均已通过机器检查（0 `sorry`）**。
2. **极其轻量，零后台负担**：去掉了笨重的常驻进程，内核仅 **2.7 MB**、代理仅 **1.8 MB**，借助操作系统文件锁（`flock`）与原子状态快照同步，平时 **0 后台进程、0 MB 内存占用**，多窗口并发不死锁，异常断电还能从防篡改哈希链日志自动恢复状态。
3. **防绕过且少误拦（Safe-Exec）**：放行日常只读管道（如 `rg foo src | head -n 20`）与工作区内 `cd dir && cargo test`，同时死堵 `git push --no-verify`、`curl -d @.env`、`rm -rf`、软链接逃逸与 SQL 注释拼接，且 `cat .env | head` 照样触发敏感断网。刚上线怕误拦，还可先设 `mode: observe` 只记日志不阻断，跑完一天用 `report` 看完再切 `enforce`。

<details>
<summary>展开查看：架构图、已验证指标、核心定理清单与代码目录</summary>

### 架构简图

```mermaid
flowchart LR
    Agent["Claude Code / Cursor / MCP"] -->|"文件锁 flock"| Proxy["Rust 护栏代理 (1.8 MB)<br/>路径/命令清洗 + 原子状态快照"]
    Operator["人工终端命令<br/>(phase / lock-scope / run-test / approve)"] -.->|"可信控制事件"| Proxy
    Rules["AGENTS.md 规则"] -->|"实时热加载"| Proxy
    Proxy -->|"动作 + 状态快照"| Kernel["Lean 4 证明内核 (2.7 MB)<br/>96 条定理 · 20 个插件"]
    Kernel -->|"放行 / 拦截 + 修复建议"| Proxy
    Proxy --> Audit["SHA-256 防篡改审计日志<br/>(崩溃自动重放自愈)"]
```

### 实测数据（Apple Silicon）

- **体积与内存**：Lean 内核 **2.7 MB**（峰值内存 4.5 MB）+ Rust 代理 **1.8 MB**，空闲 **0 后台进程 / 0 MB**。
- **拦截延迟**：完整单次 Hook 冷启中位数 **5.09 ms**；热态单步判定 **19–60 µs**。
- **验证覆盖**：Lean 4 **40/40 目标通过（96 定理、0 `sorryAx`）**；Rust **33/33 单元测试通过**；7 套端到端 Demo、并发/崩溃自愈压测与多 Agent（Claude / Cursor / Gemini / `exec` / `global.md` / `watch` / `observe`）全量验证通过。

### 代表性机器证明定理

- **组合不干扰**（[`Microkernel.lean`](kernel/AgentGuard/Microkernel.lean)，**0 公理依赖**）：`microStep_veto_enforced`（任一插件否决必拦）、`microStep_projects_slot`（插件状态完全隔离）、`microTrace_projects_to_slot`（任意组合自动继承所有已选插件的多步安全定理）。
- **多步轨迹不变量**（[`Theorems.lean`](kernel/AgentGuard/Theorems.lean) & [`AtomicPlugins.lean`](kernel/AgentGuard/AtomicPlugins.lean)）：`trace_no_exfiltration_after_secret_read`、`atomic_secret_taint_blocks_external_mcp`、`trace_no_blind_write`、`trace_write_blocks_protected_push_until_host_test`、`trace_explore_phase_immutable`、`trace_locked_scope_never_escaped`、`trace_blast_radius_bounded`、`trace_write_loop_bounded`、`atomic_action_quota_trace_bounded`、`atomic_prerequisite_trace_enforced`、`subagent_scope_attenuation_sound`。
- **单调防削弱**（[`Theorems.lean`](kernel/AgentGuard/Theorems.lean) & [`Plugin.lean`](kernel/AgentGuard/Plugin.lean)）：`custom_rules_never_weaken_official`、`plugins_monotonic_hardening`。

### 代码结构

```text
AgentCode/
├── AGENTS.md                   # 本仓库自身使用的硬规则示例
├── examples/                   # 规则模板（custom / research）与模拟脚本
├── docs/                       # 完整使用手册（中文 manual.zh-CN.md / 英文 manual.md）
├── kernel/                     # Lean 4 证明与微内核（20 个插件、96 条定理、纯 Init JSON）
├── proxy/                      # Rust 零常驻护栏（flock 存储、Hook、MCP 代理、自然语言草稿、报告、Diff）
└── scripts/                    # build.sh / install.sh / package-release.sh
```

</details>

---

基于 [MIT License](LICENSE) 开源，欢迎提 Issue 与 PR。
