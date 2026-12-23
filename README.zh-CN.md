<div align="center">

# LeanAgentGuard

**面向 AI Agent 的零业务公理形式化微内核与可组合插件防火墙 —— 无强制预设规则，按需勾选带 Lean 4 数学证明的原子插件或自定义规则，组合后全部安全定理自动同时成立。**

Lean 4 零假设微内核 (`agent-guard-kernel`) · 20 个原子带证明插件 · 多会话与子 Agent 权限衰减栅栏 (`agent-guard-proxy`)

[English](README.md) · **简体中文**

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-2563eb.svg" alt="License: MIT" height="20" /></a>
  <a href="kernel/lean-toolchain"><img src="https://img.shields.io/badge/Lean%204-v4.37.1-7c3aed.svg" alt="Lean 4 v4.37.1" height="20" /></a>
  <a href="proxy/Cargo.toml"><img src="https://img.shields.io/badge/Rust-Edition%202024-ea580c.svg" alt="Rust Edition 2024" height="20" /></a>
  <a href="#形式化安全保证与实测"><img src="https://img.shields.io/badge/Proofs-96%20%E6%9D%A1%E5%AE%9A%E7%90%86%20%7C%200%20sorry-16a34a.svg" alt="96 条定理, 0 sorry" height="20" /></a>
  <a href="#性能与核验实测"><img src="https://img.shields.io/badge/%E5%88%A4%E5%AE%9A%E5%BB%B6%E8%BF%9F-15--76%20%C2%B5s-0891b2.svg" alt="判定延迟: 15-76 us" height="20" /></a>
  <a href="#运行时栅栏接入"><img src="https://img.shields.io/badge/Fence-Claude%20%2B%20Cursor%20%2B%20MCP-4f46e5.svg" alt="Claude + Cursor + MCP" height="20" /></a>
</p>

[为什么选 LeanAgentGuard](#为什么选-leanagentguard) · [形式化保证](#形式化安全保证与实测) · [三层规则体系](#三层规则体系) · [快速开始](#快速开始) · [使用手册](docs/manual.zh-CN.md) · [系统架构](#系统架构)

</div>

---

## 为什么选 LeanAgentGuard

工程团队通常把关键纪律写在 `AGENTS.md` 或系统提示词中 —— *“禁止修改数据库迁移与锁文件”*、*“先读文件再修改”*、*“测试未通过禁止 push `main`”*、*“绝不外泄 `.env` 密钥”*。但在真实运行中，长上下文压缩会让模型遗忘规则，间接 Prompt Injection 会诱导模型越权，模型偷懒也可能跳过校验直接提交。另一方面，临时拼凑的正则或无状态单步 Guardrail 无法追踪跨步信息流（如先读 `.env` 再向白名单域名发 POST）和时序前置条件（写代码后必须重新通过测试）。

**LeanAgentGuard** 将 `AGENTS.md` 策略契约编译为**原生编译的 Lean 4 状态转移内核**，外层包裹薄型、Fail-Closed 的 **Rust MCP stdio 透明代理** —— 在**几十微秒内**强制执行经数学证明的单步与多步安全不变量。

- **零业务公理微内核（Zero-Opinion Microkernel）** —— [`Microkernel.lean`](kernel/AgentGuard/Microkernel.lean) 中**不硬编码任何一条业务规则**，全部能力拆分为 **20 个状态完全隔离的原子插件**，通过 `use:` 自由拼接。
- **零公理核心组合元定理** —— 全部 **96 条 Lean 4 机器检查定理（0 `sorry`）**中，微内核 3 条主组合定理（`microStep_veto_enforced`、`microStep_projects_slot`、`microTrace_projects_to_slot`）更是**零公理依赖**（纯构造类型论证明）—— 任意插件组合都会自动继承每个被选插件的多步轨迹安全定理，绝不互相干扰。
- **第三方 MCP 能力分级 + 通用时序原语 + 子 Agent 权限衰减** —— 通过 `tool_capabilities:` 分级治理外部 MCP（读 `.env` 后自动封死 Slack/GitHub 等外发 MCP，堵死跨 MCP 泄密侧信道）；通过 `flow/action-quota`（动作配额）与 `flow/prerequisite`（通用 Past-LTL 里程碑门禁）支持任意多步时序规则；通过 `spawn-session` 派生子 Agent 并数学保证绝不突破父目录锁、绝不洗白污点。
- **沙盘模拟、PR 证明卡与 CI 防降级门禁** —— 上线前用 `simulate` / `repl` 微秒级演练规则；跑完用 `report --format md|html` 生成经 Lean 4 验真的执行证明卡贴入 PR；CI 用 `policy-diff` 自动拦下任何偷偷削弱 `AGENTS.md` 的改动。
- **Fail-Closed Rust 信任根（TCB）边界** —— 即便目标文件尚未创建也通过 OS `realpath` 消解软链逃逸、消除 `..`、拦截 URL userinfo 欺骗（`https://allowed.com@evil.com`）、剥离 SQL 注释并识别多语句 SQL、自动防自篡改 `AGENTS.md`，且对未识别工具默认拒绝。
- **证明驱动自修复（Proof-Guided Repair）** —— 拦截 MCP 工具调用时返回结构化 `isError: true` 响应，精确告知违背的 Lean 定理名、错误码、所需审批令牌与修复建议，引导 Agent 自我修正而非盲目重试。

| | 纯提示词 `AGENTS.md` | 无状态 Guardrail / 正则 | **LeanAgentGuard** |
| :--- | :--- | :--- | :--- |
| **执行保障** | 依赖 LLM 自觉遵循 | 单次调用启发式或静态检查 | **编译级 Lean 4 内核** + Rust MCP 防火墙 |
| **多步组合攻击** | 易受上下文压缩与注入绕过 | 拦不住“读 `.env` → 调白名单 API” | **经证明的 `ValidTrace` 多步不变量**（污点、前序、测试门禁） |
| **规则组合安全** | 规则冲突与拼写错误静默失效 | 自定义规则可能意外放开底线 | **Fail-Closed 解析器** + 经证明的 **Deny-Override** 单调收紧 |
| **TCB 防绕过** | 无 | 易出字符串前缀与软链边界 Bug | **路径段列表（`CanonPath`）**、OS `realpath`、SQL/URL 严格规范化 |
| **运行时开销** | 每轮消耗上下文 Token | 波动大（LLM 裁判常达百毫秒～秒级） | **15–76 µs** 常驻原生内核判定（本地 NDJSON IPC） |

---

## 形式化安全保证与实测

位于 [`Microkernel.lean`](kernel/AgentGuard/Microkernel.lean)、[`AtomicPlugins.lean`](kernel/AgentGuard/AtomicPlugins.lean)、[`Theorems.lean`](kernel/AgentGuard/Theorems.lean)、[`Plugin.lean`](kernel/AgentGuard/Plugin.lean) 与 [`FinancePlugin.lean`](kernel/AgentGuard/Examples/FinancePlugin.lean) 的全部 **96 条定理** 均通过 Lean 4（`v4.37.1`）内核检查，**零 `sorryAx`**（微内核 3 条主组合定理甚至**零公理依赖**）。

### 零业务公理微内核主元定理

| 定理名称 | 公理依赖 | 数学保证 | 源码 |
| :--- | :--- | :--- | :--- |
| `microStep_veto_enforced` | **无（0 公理）** | 只要任意一个已启用的原子插件拒绝动作 `a`，整个组合微内核必拒绝 `a`。 | [`Microkernel.lean`](kernel/AgentGuard/Microkernel.lean) |
| `microStep_projects_slot` | **无（0 公理）** | 每次放行中，每个插件槽位 `i` 仅按自身私有 `stepSlice` 演进（跨插件状态绝对零干扰）。 | [`Microkernel.lean`](kernel/AgentGuard/Microkernel.lean) |
| `microTrace_projects_to_slot` | **无（0 公理）** | **多步轨迹自动提升主定理**：任意插件列表 `[P₁, ..., Pₖ]` 的合法 `MicroTrace` 自动投影为每个槽位 `i` 独立的 `GuardTrace Pᵢ` —— 任何插件只需单独证明一次，任意组合自动全部成立！ | [`Microkernel.lean`](kernel/AgentGuard/Microkernel.lean) |
| `composedTrace_lifts_slot_trace` | 标准公理 | 完整运行时（微内核插件 + 声明式 `rules:` + 第 3 层编译插件）同样自动保持每个原子插件的多步轨迹定理。 | [`Microkernel.lean`](kernel/AgentGuard/Microkernel.lean) |
| `research_agent_composition_theorem` & `research_agent_allows_http_after_secret_read` | 标准公理 | 仅组合 `[net/host-allowlist, db/readonly, guard/step-budget]` 时，3 条所选定理同时严格成立，同时数学证明读 `.env` 后仍可 `GET docs.rs`（彻底无强制基础公理！）。 | [`AtomicPlugins.lean`](kernel/AgentGuard/AtomicPlugins.lean) |

### 超长流程多步归纳轨迹定理（`ValidTrace` / `GuardTrace`）

以下 **8 条皇冠定理** 对**任意有限长度的合法 Agent 动作序列**（无论 50 步、500 步还是 5000 步）均严格成立，且在叠加任意第 2 层自定义规则和第 3 层插件后依然自动保持：

| 定理名称 | 数学安全保证 | 源码 |
| :--- | :--- | :--- |
| `trace_no_exfiltration_after_secret_read` | 只要执行轨迹中读过任意敏感路径（如 `.env`、`id_rsa`），**之后任意步数内的所有外发 HTTP 请求**（哪怕目标在白名单内）均不可能被放行。 | [`Theorems.lean`](kernel/AgentGuard/Theorems.lean) |
| `trace_no_blind_write` | 从干净会话出发且开启 `requireReadBeforeWrite = true` 时，任意合法轨迹中若出现 `.fsWrite path`，前面必然已经执行过 `.fsRead path`。 | [`Theorems.lean`](kernel/AgentGuard/Theorems.lean) |
| `trace_write_blocks_protected_push_until_host_test` | 只要执行过任意 `.fsWrite`，在可信宿主带外发出 `HostEvent.recordTestPass` 之前，**任何长度的 Agent 动作序列**都无法向保护分支（`main`/`master`/`production`）执行 `git_push`。 | [`Theorems.lean`](kernel/AgentGuard/Theorems.lean) |
| `trace_budget_never_exceeded` | 从预算内初始状态出发，任意合法轨迹到达的每个状态始终满足 `stepCount ≤ maxSteps`。 | [`Theorems.lean`](kernel/AgentGuard/Theorems.lean) |
| `trace_explore_phase_immutable` | 在 `explore`（探索）阶段内，任意长度的轨迹中**绝不可能出现文件写入、删除、`git_push` 或破坏性 SQL**（且 Agent 无法自提阶段）。 | [`Theorems.lean`](kernel/AgentGuard/Theorems.lean) |
| `trace_locked_scope_never_escaped` | 当 `lockedScopes` 非空时，轨迹中**每一次文件写入或删除**都严格落在锁定目录之内（且 Agent 无法自拓作用域）。 | [`Theorems.lean`](kernel/AgentGuard/Theorems.lean) |
| `trace_blast_radius_bounded` | 当 `maxModifiedFiles > 0` 时，整条超长轨迹累计改/删的不同文件数永不超过上限（继续打磨已改过的文件仍放行）。 | [`Theorems.lean`](kernel/AgentGuard/Theorems.lean) |
| `trace_write_loop_bounded` | 当 `maxConsecutiveSameFileWrites > 0` 时，同一文件连续改写次数永不超过阈值（直接熔断 Agent 死循环瞎改）。 | [`Theorems.lean`](kernel/AgentGuard/Theorems.lean) |

### 架构元定理与单步不变量

| 分层 / 类别 | 核心定理 | 保证内容 |
| :--- | :--- | :--- |
| **第 1 层官方规则集** | `preset_coding_strict_properties`、`preset_db_readonly_blocks_all_destructive_sql`、`preset_ops_high_assurance_caps_steps`、`preset_ops_high_assurance_requires_write_approval` | 官方规则包具备机器证明的行为契约（例如 `db/readonly` 下即便持有 SQL 审批令牌也绝不允许破坏性 SQL）。 |
| **第 2 层 Deny-Override** | `custom_rules_never_weaken_official`、`step_allow_implies_baseStep`、`custom_deny_rule_enforced`、`custom_approval_rule_enforced` | 自定义声明式规则只能叠加更严格的 `deny` 或单次 `require_approval`，自动继承全部官方安全定理。 |
| **第 3 层插件单调性** | `plugins_monotonic_hardening`、`stepWithPlugins_allow_implies_step`、`plugin_veto_always_enforced` | 编译级 Lean 4 插件绝不会削弱官方或自定义决策，任意插件的否决都会被无条件执行。 |
| **核心沙箱与能力边界** | `unknown_always_denied`、`fsWrite_always_safe`、`fsDelete_requires_approval`、`force_push_requires_approval`、`agent_cannot_forge_approval`、`agent_cannot_forge_test_pass` | 未知工具默认拒绝；写/删严格限定在 `workspaceRoot` 内且绝不触碰敏感文件或 `protect_paths`；Agent 无法伪造审批或测试通过事件。 |

### 性能与核验实测

在 **Apple Silicon（arm64-apple-darwin）** 上基于**零常驻进程 `flock` 模式**与纯 `Init` **2.7 MB** Lean 4 微内核（**0 `import Lean.*` / 彻底移除 `libLean`**）+ **1.8 MB** release `agent-guard-proxy` 实测：

| 核验项 | 结果 | 说明 |
| :--- | :--- | :--- |
| **体积与内存占用** | **2.7 MB 内核 + 1.8 MB 代理** | 纯 `Init` JSON（`MiniJson.lean`，内核从 **111 MB → 2.7 MB**，瘦身 41 倍）；峰值内存 **4.5 MB**；空闲 **0 后台进程 / 0 MB** |
| **零常驻 Hook 端到端冷启耗时** | **中位数 ~5.1 ms**（最快 4.86 ms） | 完整单次链路：拉起 proxy → `flock` 加锁 → 启动 2.7 MB Lean 内核 → O(1) 快照恢复 → 证明核裁决 → 审计落盘 + 原子改名 → 退出 |
| **Lean 4 微内核构建与证明检查** | **40 / 40 目标通过** | 零错误、零警告、**96 条定理、0 `sorryAx`**（3 条核心组合定理 **0 公理依赖**） |
| **Rust Safe-Exec / `flock` 存储 / 防降级 / 编译器单测** | **28 / 28 单元测试通过** | 覆盖并发 `flock`、`--no-verify`、`rg`/`sed`/`find`、`safe_commands`、`tool_capabilities`、`action_quotas`、`prerequisites`、`policy-diff`、NIST SHA-256 |
| **v1.1+ 全量优化端到端（`demo-v1`）** | **13 / 13 断言通过** | 验证跨 MCP 泄密阻断、高危 MCP 单次审批、动作配额、Past-LTL 前置里程碑、子 Agent 权限衰减与污点继承、`report` 证明卡、`policy-diff` |
| **零假设微内核端到端（`demo-microkernel`）** | **13 / 13 断言通过** | 验证零强制公理调研 Agent + `coding/read-before-overwrite` 新建放行 + 人工检查点（`continue-loop`/`extend-files`/`declassify`）+ Lean 重放 |
| **沙盘模拟器回放（`simulate`）** | **11 / 11 步骤通过** | 回放 `examples/trace.sample.json`，热态单步 19–60 µs |
| **根目录 `AGENTS.md` 端到端测试（`demo`）** | **19 / 19 断言通过** | 纯 `Init` Lean 4 微内核全量验证 |
| **三层规则端到端测试（`demo-layers`）** | **10 / 10 断言通过** | 验证官方规则集防削弱、`db/readonly`、自定义规则、防重放与 `finance` 插件 |
| **零常驻实时栅栏测试（`demo-fence`）** | **15 / 15 断言通过** | 验证跨通道 `Bash cat .env` → MCP `http_fetch` 污点拦死、按 `session_id` 多会话隔离 + SHA-256 与 Lean 重放校验 |
| **超长流程时序栅栏测试（`demo-long-horizon`）** | **15 / 15 断言通过** | 验证 `explore`→`implement`→`verify`→`release` 相位门、`lock-scope`、`rg` 与 `safe_commands`、防死循环、爆炸半径 + 26 条 Lean 重放 |
| **并发压测 + 崩溃自愈核验** | **100% 通过（0 死锁）** | MCP 长连接打开期间同时并发 8 个 Hook 与状态 CLI 无阻塞；删除 `.state.json` 自动重放 `audit.jsonl` 恢复污点，篡改审计 Fail-Closed 拒放 |

---

## 三层规则体系

在仓库 `AGENTS.md` 中写入一个或多个 ```` ```agent-guard ````（或 ```` ```lean-guard ````）代码块即可生效。普通 Markdown 文本及其他语言代码块会被自动忽略；未知键名、未闭合围栏、重复规则 ID、跨块标量冲突，以及试图削弱所继承官方规则集的配置都会被 **Fail-Closed 直接拒绝**。被加载的 `AGENTS.md` 文件本身会自动加入 `protectedPaths`，防止 Agent 自篡改规则。

```markdown
```agent-guard
# 第 1 层：组合官方 Lean 4 认证规则集（单调收紧，禁止削弱）
extends:
  - coding/strict@v1
  - db/readonly@v1

# 第 3 层：启用编译级 Lean 4 领域插件
plugins:
  - finance

# 本项目附加参数
protect_paths:
  - billing
  - infra/terraform
allowed_hosts:
  - api.github.com
  - docs.rs
max_steps: 80

# 第 2 层：用户自定义声明式规则（无需写 Lean 代码；受 Deny-Override 定理约束）
rules:
  - id: no-delete-sql
    when:
      action: fs_delete
      path_ext: .sql
    effect: deny
    message: "本仓库禁止删除任何 .sql 文件。"
    hint: "请新增正向回滚迁移脚本，而不是直接删除历史 SQL。"

  - id: prod-table-approval
    when:
      action: sql_query
      table_prefix: prod_
    effect: require_approval
    message: "查询 prod_* 生产表必须先获得单次 DBA 审批。"
    hint: "请申请单次审批令牌 'rule:prod-table-approval'。"
```
```

> 完整可运行的三层配置见 [`examples/AGENTS.custom.md`](examples/AGENTS.custom.md)，本仓库自举契约见 [`AGENTS.md`](AGENTS.md)。

<details>
<summary>第 1 层 —— 官方认证规则集清单（5 套）</summary>

| 规则集 | 版本 | 核心约束 | 对应机器证明定理 |
| :--- | :---: | :--- | :--- |
| `core/sandbox` | `v1` | 工作区段前缀隔离、未知工具 Fail-Closed、步数上限（`100`） | `unknown_always_denied`、`fsRead_always_in_workspace`、`fsWrite_always_safe`、`trace_budget_never_exceeded` |
| `core/anti-exfiltration` | `v1` | 内置敏感文件名目录（`.env*`、`id_rsa`、`credentials.json`、`.aws`、`.ssh` 等）+ 默认拒绝外网域名 | `tainted_blocks_all_http`、`taint_monotone`、`trace_no_exfiltration_after_secret_read`、`http_requires_allowed_host` |
| `coding/strict` | `v1` | 先读后写、保护分支测试门禁、`migrations`/锁文件/CI 不可变、爆炸半径上限（`25` 文件）、防死循环上限（`6` 次连写） | `trace_no_blind_write`、`trace_write_blocks_protected_push_until_host_test`、`trace_blast_radius_bounded`、`trace_write_loop_bounded` |
| `db/readonly` | `v1` | 严格只读 SQL：硬拒绝一切写/DDL 语句（即便持有 SQL 审批也无法放行） | `preset_db_readonly_blocks_all_destructive_sql`、`custom_deny_rule_enforced` |
| `ops/high-assurance` | `v1` | 严格上限（`30` 步、`5` 文件、`3` 次连写）、先读后写、测试门禁，且每次 `fs_write` 与 `git_push` 均需单次人工审批 | `preset_ops_high_assurance_caps_steps`、`preset_ops_high_assurance_requires_write_approval` |

</details>

<details>
<summary>第 2 层 —— 自定义声明式规则谓词参考（14 种 <code>when</code> 条件）</summary>

`rules:` 下每条规则包含 `id`、`when:`、`effect`（`deny` 或 `require_approval`）及可选 `message` / `hint`。单次审批令牌格式为 `rule:<id>`。

| 谓词 | 匹配范围 | 示例 |
| :--- | :--- | :--- |
| `action` | `any`、`fs_read`、`fs_write`、`fs_delete`、`git_read`、`git_push`、`http_request`、`sql_query` | `action: fs_delete` |
| `path_prefix` | 相对于工作区规范化（含软链消解）的路径前缀 | `path_prefix: billing/ledger` |
| `path_ext` | 路径末尾文件名的扩展名后缀 | `path_ext: .sql` |
| `branch` / `branch_prefix` | `git_push` 分支精确匹配或前缀匹配 | `branch_prefix: release/` |
| `force_push` | 匹配 `git_push` 的 `force` 布尔标志 | `force_push: true` |
| `host` / `http_method` | 匹配 `http_request` 的小写域名或大写 HTTP 方法 | `http_method: POST` |
| `table` / `table_prefix` / `sql_destructive` | 匹配 SQL 目标表名或破坏性/写操作分类 | `table_prefix: prod_` |
| `state_tainted` / `state_tests_passed` / `min_step_count` | 匹配内核维护的可信运行时状态 | `state_tests_passed: false` |

</details>

<details>
<summary>第 3 层 —— 编写专家级 Lean 4 编译插件（<code>GuardPlugin</code>）</summary>

面向金融、运维、合规等特殊领域不变量，团队可直接用 Lean 4 实现 `GuardPlugin` 并在 `stepWithPlugins` 上证明专属业务定理 —— 完整示例见 [`kernel/AgentGuard/Examples/FinancePlugin.lean`](kernel/AgentGuard/Examples/FinancePlugin.lean)：

```lean
def financeLedgerPlugin : GuardPlugin := {
  name := "finance"
  theoremRef := "finance_plugin_protects_ledger"
  check := financeCheck
}

theorem finance_plugin_protects_ledger
    (plugins : List GuardPlugin) (pol : Policy) (s : GuardState) (path : CanonPath)
    (hin : financeLedgerPlugin ∈ plugins)
    (hled : isLedgerPath path = true)
    (hnoapp : s.approvals.contains dualControlTag = false) :
    (stepWithPlugins plugins pol s (.fsWrite path)).isAllow = false := ...
```

</details>

---

## 快速开始

> **环境要求：** 安装 [Elan](https://github.com/leanprover/elan)（会根据 [`kernel/lean-toolchain`](kernel/lean-toolchain) 自动拉取 Lean `v4.37.1`）以及 Rust **1.85+**（edition 2024）。

### 1. 一键构建与安装到系统 PATH

```sh
git clone https://github.com/elloray/AgentCode.git && cd AgentCode
./scripts/build.sh

# 可选：把 agent-guard-proxy 和 agent-guard-kernel 一键安装到 ~/.local/bin
./scripts/install.sh

# 可选：打包自包含的发布压缩包 + SHA-256 校验文件到 dist/
./scripts/package-release.sh v0.4.0
```

`scripts/build.sh` 会完成全部 31 个 Lean 4 目标的构建与定理核验（在 macOS ARM64 上自动重签名原生二进制）、运行 Rust 单元测试并构建 release 版 `agent-guard-proxy`。

### 2. 30 秒自然语言 / 零语法接入你的项目（免手写配置）

直接用中文或英文大白话告诉 `agent-guard-proxy draft` 你想要什么限制，它会自动生成规则并**立刻送进 Lean 4 内核跑完自检**（复杂长文也可用 `draft --llm-prompt` 生成大模型专用提示词，再跑 `check-policy` 验真）—— 也可以用 `init` 一键套用官方模板：

```sh
cd /path/to/your/project

# 方式 A：自然语言自动生成规则 + 自动跑 Lean 4 内核自检！
agent-guard-proxy draft \
  "探索阶段只能读代码，锁定只改 src/auth，禁止改 migrations 和 billing，允许运行 cargo check 和 cargo test，先读后写，禁止删除 .sql 文件，查 prod_ 表需要审批，最多改 10 个文件，同一文件连续改超过 4 次熔断，只允许访问 api.github.com" \
  --out AGENTS.md

# 方式 B：自动扫描项目并从预设模板生成 AGENTS.md（coding | db-readonly | ops-strict | minimal）
agent-guard-proxy init --profile coding

# 一键接入 Claude Code（.claude/settings.json）和/或 Cursor（.cursor/mcp.json）
agent-guard-proxy setup-claude --write
agent-guard-proxy setup-cursor --write

# 5 项一键体检（或随时用 `syntax` 打印一屏终端语法速查卡）
agent-guard-proxy doctor
agent-guard-proxy syntax
```

> 完整大白话配方与语法速查： **[使用手册（简体中文）](docs/manual.zh-CN.md)** · **[User Manual (English)](docs/manual.md)**

### 3. 查看官方规则集并静态体检 `AGENTS.md`

```sh
# 列出官方 Lean 4 认证规则集与编译级插件
./proxy/target/release/agent-guard-proxy list-presets

# 编译展开官方规则集，并通过 Lean 4 执行静态策略审计
./proxy/target/release/agent-guard-proxy check-policy --agents-md examples/AGENTS.custom.md
```

### 4. 运行端到端对抗验证 Demo

```sh
# v1.1 全量优化验证（第三方 MCP 分级 + 跨 MCP 防泄密 + 动作配额 + Past-LTL 前置条件 + 子 Agent 衰减 + 证明报告 + 防降级 diff）
./proxy/target/release/agent-guard-proxy demo-v1

# 策略沙盘回放与交互式 REPL
./proxy/target/release/agent-guard-proxy simulate --trace examples/trace.sample.json
./proxy/target/release/agent-guard-proxy repl

# 零业务公理微内核验证（调研 Agent + coding/read-before-overwrite + 人工检查点 + Lean 重放）
./proxy/target/release/agent-guard-proxy demo-microkernel

# 查看全部 20 个原子微内核插件与各自对应的 Lean 4 定理
./proxy/target/release/agent-guard-proxy list-plugins

# 超长流程时序栅栏验证（explore->implement->verify->release 相位门 + lock-scope + 防死循环 + 爆炸半径 + Lean 重放）
./proxy/target/release/agent-guard-proxy demo-long-horizon

# 跨通道实时栅栏验证（零常驻 flock 存储 + Hooks + MCP + SHA-256 离线重放审计）
./proxy/target/release/agent-guard-proxy demo-fence

# 根目录 AGENTS.md 19 项端到端验证
./proxy/target/release/agent-guard-proxy demo

# 三层规则全量验证（官方规则集 + 自定义规则 + finance Lean 4 插件）
./proxy/target/release/agent-guard-proxy demo-layers --agents-md examples/AGENTS.custom.md
```

### 运行时栅栏接入（零常驻进程模式）

LeanAgentGuard **不需要任何后台常驻守护进程**（空闲 **0 进程 / 0 MB 内存**、无并发死锁、修改 `AGENTS.md` 实时热生效）。所有通道——**Coding Agent 内置工具**（Claude Code / Cursor `PreToolUse` Hook）、**外部 MCP Server**（MCP stdio 透明代理）与**人工终端控制面**——统一通过工作区 POSIX `flock` 原子状态快照（`~/.agent-guard/state/<hash>.state.json`）与防篡改 SHA-256 审计日志（`~/.agent-guard/audit/<hash>.jsonl`）实时同步：

```sh
# 1. 一键生成可直接粘贴的 Claude Code `.claude/settings.json` Hook 配置
./proxy/target/release/agent-guard-proxy setup-claude --workspace /path/to/your/repo

# 2. 透明包裹任意 stdio MCP Server（自动接入同一个工作区零常驻 flock 状态存储）
./proxy/target/release/agent-guard-proxy proxy --workspace /path/to/your/repo \
  -- npx -y @modelcontextprotocol/server-filesystem /path/to/your/repo

# 3. 超长流程与日常人工操作员控制命令（在独立终端运行）
./proxy/target/release/agent-guard-proxy phase explore --workspace /path/to/your/repo
./proxy/target/release/agent-guard-proxy phase implement --workspace /path/to/your/repo
./proxy/target/release/agent-guard-proxy lock-scope src/auth tests/auth --workspace /path/to/your/repo
./proxy/target/release/agent-guard-proxy status --workspace /path/to/your/repo
./proxy/target/release/agent-guard-proxy run-test --workspace /path/to/your/repo -- cargo test
./proxy/target/release/agent-guard-proxy phase release --workspace /path/to/your/repo
./proxy/target/release/agent-guard-proxy approve --workspace /path/to/your/repo rule:prod-table-approval
./proxy/target/release/agent-guard-proxy verify-audit --workspace /path/to/your/repo
```

<details>
<summary>标准 <code>.claude/settings.json</code> 与 <code>mcpServers</code> JSON 配置</summary>

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Read|Write|Edit|MultiEdit|NotebookEdit|Bash|WebFetch|LS|Glob|Grep|mcp__.*",
        "hooks": [
          {
            "type": "command",
            "command": "/path/to/AgentCode/proxy/target/release/agent-guard-proxy hook --workspace /path/to/your/repo"
          }
        ]
      }
    ]
  }
}
```

```json
{
  "mcpServers": {
    "guarded-workspace": {
      "command": "/path/to/AgentCode/proxy/target/release/agent-guard-proxy",
      "args": [
        "proxy",
        "--workspace", "/path/to/your/repo",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/path/to/your/repo"
      ]
    }
  }
}
```

</details>

---

## 系统架构

```mermaid
flowchart LR
    Claude["Claude Code / Cursor<br/>(PreToolUse Hook)"] -->|"POSIX flock"| Store["零常驻 Rust FenceStore<br/>(Safe-Exec + 规范化 + 原子状态快照)"]
    MCP["MCP stdio 透明代理"] -->|"POSIX flock"| Store
    Host["操作员 / 可信宿主 CLI<br/>(phase / lock-scope / run-test / approve)"] -.->|"带外 HostEvent"| Store
    Contract["AGENTS.md 策略契约"] -->|"实时热编译 (Fail-Closed)"| Store
    Store -->|"O(1) 快照恢复 + 动作 (NDJSON)"| Kernel["2.7 MB 纯 Init Lean 4 微内核<br/>(96 条定理, 0 sorry, 20 原子插件)"]
    Kernel -->|"Allow / Deny + 新快照"| Store
    Store --> Audit["SHA-256 哈希链审计日志<br/>(崩溃自动重放自愈 + verify-audit)"]
```

- **信任根（TCB）与 Safe-Exec（`proxy/src/canonicalizer.rs`、`proxy/src/safe_exec.rs`）** —— 将不可信 Hook/MCP 参数投影为强类型规范动作：通过 OS `realpath` 消解最深祖先软链、在 Hook 中优先基于 `payload["cwd"]` 解析相对路径并由 Lean 严格校检工作区边界、拒绝 URL userinfo 欺骗、剥离 SQL 注释并标记多语句 SQL，并执行 Fail-Closed 的 Safe-Exec 受限命令解析（堵死 `--no-verify`、管道/分号/命令替换、`rm -rf`、`git -c`、`curl -d @.env`，同时把 `cat .env` 投影为 `FsRead(.env)` 使整个共享会话永久染污）。
- **零常驻 `flock` 状态存储与崩溃自愈审计（`proxy/src/store.rs`、`proxy/src/audit.rs`）** —— **0 后台常驻进程、0 MB 空闲内存、彻底消除单线程并发死锁**。每次调用先加 POSIX `flock`，从原子快照 O(1) 恢复 Lean 4 `MicroRuntimeState`（单次 Hook 完整冷启仅 ~5 ms），写入纯 Rust FIPS 180-4 SHA-256 哈希链审计日志后原子替换快照；若遇断电/异常导致快照缺失，自动校验哈希链并经 Lean 4 重放自愈。
- **纯 `Init` 超轻 Lean 4 微内核（`kernel/AgentGuard/MiniJson.lean`）** —— 零 `import Lean.*` 依赖（体积从 111 MB 压缩至 **2.7 MB**，峰值内存 **4.5 MB**），线上直接执行经 Lean 4 证明的 `composedStep` 微内核。
- **证明驱动反馈（`proxy/src/mcp.rs`、`proxy/src/hook.rs`）** —— 拦截时返回结构化 MCP `isError: true` 或 Claude Code `PreToolUse` `permissionDecision: "deny"` 响应，明确告知违背定理、错误码、审批命令与具体修复建议。

---

## 目录结构

```text
AgentCode/
├── AGENTS.md                         # 本仓库自举的形式化执行契约
├── examples/
│   ├── AGENTS.custom.md              # 完整三层示例（extends + rules + plugins）
│   ├── AGENTS.research.md            # 纯微内核调研 Agent 示例（use:，零强制基础公理）
│   └── trace.sample.json             # `simulate` 策略回放回归脚本示例
├── kernel/                           # Lean 4 形式化策略内核（Lake 5.0 / Lean v4.37.1）
│   ├── AgentGuard/
│   │   ├── Types.lean                # CanonPath、AgentAction（含 fsCreate、mcpTool）、HostEvent、Policy
│   │   ├── Microkernel.lean          # 零业务公理状态隔离微内核 + 0 公理多步轨迹提升主定理
│   │   ├── AtomicPlugins.lean        # 20 个原子带证明插件、独立定理与子 Agent 权限衰减证明
│   │   ├── Semantics.lean            # 兼容层 baseStep、evalCustomRules、auditPolicy
│   │   ├── Presets.lean              # 官方认证预设包与单调合并
│   │   ├── Plugin.lean               # 第 3 层 GuardPlugin 接口与组合元定理
│   │   ├── Examples/FinancePlugin.lean # 带独立领域定理的编译级金融示例插件
│   │   ├── Theorems.lean             # 单步、元定理、规则集与 8 条超长流程 ValidTrace 归纳证明
│   │   ├── MiniJson.lean             # 纯 Init RFC 8259 JSON 编解码（0 libLean 依赖 -> 2.7 MB 内核！）
│   │   └── Codec.lean                # JSON 编解码、无损 MicroRuntimeState 快照与 Fail-Closed 解析器
│   └── Main.lean                     # 2.7 MB 原生 NDJSON 微内核可执行文件（agent-guard-kernel）
├── proxy/                            # 1.8 MB 零常驻 Rust 栅栏存储、Hooks、MCP 代理与编译器
│   └── src/
│       ├── agents_md.rs              # Fail-Closed AGENTS.md 解析器（use/tool_capabilities/quotas/prerequisites）
│       ├── canonicalizer.rs          # 防软链路径、FsCreate/FsWrite、URL、SQL 与第三方 MCP 能力映射
│       ├── cli_ux.rs                 # 零语法 init、setup-claude/setup-cursor --write、doctor 与 syntax 速查卡
│       ├── nl_draft.rs               # 中英文自然语言规则自动形式化 + Lean 4 自动自检
│       ├── policy_diff.rs            # CI 单调策略防降级门禁（对比 base vs head AGENTS.md）
│       ├── report.rs                 # 经 Lean 4 重放验真的执行证明卡生成器（Markdown / HTML）
│       ├── sim.rs                    # 策略回放模拟器（simulate）与交互式沙盘（repl）
│       ├── safe_exec.rs              # Fail-Closed Safe-Exec 解析器 + 可配置 safe_commands 白名单
│       ├── audit.rs                  # 纯 Rust SHA-256 哈希链审计日志与 Lean 4 重放校验器
│       ├── store.rs                  # 零常驻 POSIX flock 状态存储、原子快照与崩溃重放自愈
│       ├── daemon.rs                 # 工作区哈希、审计路径与内核发现工具
│       ├── hook.rs                   # Claude Code / Cursor PreToolUse Hook（支持 cwd 相对路径 + session_id）
│       ├── kernel_client.rs          # 支持 O(1) MicroRuntimeState 恢复的 Lean 4 NDJSON 客户端
│       ├── mcp.rs                    # 透明 MCP JSON-RPC 2.0 代理与修复反馈
│       └── main.rs                   # CLI（draft、simulate、repl、report、policy-diff、spawn-session 等）
└── scripts/
    ├── build.sh                      # 一键 Lean 证明构建 + 签名 + Rust 单测与 Release 构建
    ├── install.sh                    # 一键安装 agent-guard-proxy + agent-guard-kernel 到本地 PATH
    └── package-release.sh            # 打包自包含的 Release tar.gz 与 SHA-256 校验文件
```

---

## 开发与开源协议

```sh
# 重新构建 Lean 4 证明与 Rust Release 二进制并运行单元测试
./scripts/build.sh

# 独立核验核心定理零 `sorryAx`
(cd kernel && lake env lean --stdin <<'EOF'
import AgentGuard
#print axioms AgentGuard.custom_rules_never_weaken_official
#print axioms AgentGuard.trace_no_exfiltration_after_secret_read
#print axioms AgentGuard.trace_no_blind_write
#print axioms AgentGuard.trace_write_blocks_protected_push_until_host_test
#print axioms AgentGuard.plugins_monotonic_hardening
EOF
)
```

基于 [MIT License](LICENSE) 开源，欢迎提交 Issue 与 Pull Request。
