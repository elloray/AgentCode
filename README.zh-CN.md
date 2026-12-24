<div align="center">

# agents.lean

**别再靠 Prompt 祈祷 AI 守规矩——用 Lean 4 给任意 Agent 装上绕不过的硬护栏。**

*上下文再压缩也不丢规则 · 每次调用 100% 数学校验 · 全程可回溯 · 支持 Coding / 浏览器 / 办公 Agent / MCP*

[English](README.md) · **简体中文**

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-2563eb.svg" alt="License: MIT" height="20" /></a>
  <a href="kernel/lean-toolchain"><img src="https://img.shields.io/badge/Lean%204-v4.37.1-7c3aed.svg" alt="Lean 4 v4.37.1" height="20" /></a>
  <a href="proxy/Cargo.toml"><img src="https://img.shields.io/badge/Rust-1.85%2B-ea580c.svg" alt="Rust" height="20" /></a>
  <a href="scripts/verify-proofs.sh"><img src="https://img.shields.io/badge/Lean%204%20%E8%AF%81%E6%98%8E-156%20%E6%9D%A1%E5%AE%9A%E7%90%86%20%7C%200%20sorry-16a34a.svg" alt="156 条定理" height="20" /></a>
  <a href="benchmarks/RESULTS.zh-CN.md"><img src="https://img.shields.io/badge/%E7%A6%BB%E7%BA%BF%E6%A8%A1%E6%8B%9F%E6%BC%8F%E6%94%BE%E7%8E%87-0.0%25%20(208%2F208%20%E6%8B%A6%E6%88%AA)-0891b2.svg" alt="模拟基准 0% 漏放率" height="20" /></a>
  <a href="scripts/fuzz_differential.py"><img src="https://img.shields.io/badge/%E5%B7%AE%E5%88%86%E6%A8%A1%E7%B3%8A%E6%B5%8B%E8%AF%95-10%2C000%20%E6%AC%A1%20%7C%200%20%E5%B7%AE%E5%BC%82-0d9488.svg" alt="10,000 次 0 差异" height="20" /></a>
</p>

[为什么需要它](#为什么需要它) · [实测 Benchmark](#可复现-benchmark-实测数据) · [30 秒上手](#30-秒快速上手) · [通用协议语法](#通用协议语法agent-protocol) · [Python / TS SDK](#零依赖-python--typescript-sdk) · [控场、Git 锚定与审计](#控场git-锚定与离线审计) · [完整手册](docs/manual.zh-CN.md)

</div>

---

## 为什么需要它？

写进 Prompt 或普通 `AGENTS.md` 的规则只是“口头提醒”——聊过几十轮、上下文一压缩，AI 照样**没读就改文件、乱点你的浏览器标签、重复发邮件、无视失败测试直接推代码**。

**agents.lean** 把规则搬出 Prompt，放进卡在工具调用前的 **Lean 4 形式化运行时引擎**（支持 Claude Code / Codex CLI / Cursor / Gemini CLI、MCP 代理、Shell 沙箱与 Python / TypeScript SDK）：

- **领域无关的 5 原语通用规则代数**（[`Protocol.lean`](kernel/AgentGuard/Protocol.lean)）：一套数学内核即可表达**任意领域**的 Agent 规范——`requireSince`（带字段绑定、事件失效、单次消耗 `consume_once` 与 **`valid_for_secs` TTL 时效**的前置条件）、`forbidAfter`（全局与**按字段实体级绑定的污点隔离**）、`workflow`（有限状态机阶段流转）、`limit`（总量 / 去重 / 连续防死循环 / **`sum_of` 数值聚合累计预算**）、`deny`（无状态硬禁止）。
- **经数学证明的 O(1) 状态机 + 全分支并发预占（Reservation）**：运行期通过 `FastState` 做 O(1) 判定（由定理 `checkFast_eq_allowed` 证明与全量历史回放 100% 恒等），并对所有并发在途调用做悲观预占（覆盖无绑定/带绑定/带 TTL 的 `consume_once`、总量、`distinctBy` 爆炸半径、`consecutiveSame` 抗循环与 `sum_of` 聚合预算全部 8 条并发定理），从数学上杜绝并行双花、配额超卖与预算超支；同时内置治理自保护（阻止篡改 `AGENTS.md`/Hook 配置/状态目录）、`$host:*` 信号防伪造与纯协议模式 Safe-Exec Shell 守卫。
- **Lean 4 状态驱动的 OS 级沙箱闭环（`--os-sandbox`）**（[`os_sandbox.rs`](proxy/src/os_sandbox.rs)）：直接把实时 Lean 4 状态（阶段、目录锁、保护路径、敏感污点）编译为 **macOS Seatbelt（`/usr/bin/sandbox-exec`）** 或 **Linux Landlock LSM**（含受保护路径目录减法排除与严格 fail-closed 断网）内核态隔离策略，子进程哪怕调用原生 Python/C 系统调用也绕不过 Lean 判决。
- **对抗上下文压缩 + 对齐物理世界（World-Sync）**：
  - **确定性工作记忆锚点（`context_anchor: true`）**：每次 `PostToolUse` 自动把 Lean 4 `FastState` 摘要注入模型上下文，上下文再怎么压缩也不丢规则状态。
  - **MCP 虚拟只读内省工具（`guard_status` / `guard_checklist`）**：代理任意 MCP Server 时自动向模型暴露只读内省工具，让模型行动前能主动查清单规划，而不是靠猜撞墙。
  - **World-Sync 文件指纹探针**：在 `Edit`/`Write` 前校验文件磁盘 SHA-256；一旦发现外部进程改动了文件，自动写入 `$host:file_changed` 失效信号并由 Lean 4 强制要求重新 `Read`。
- **意图即规约 + 外部密码学锚定**：
  - 写完规则跑 `preview-protocol`，自动构造反例与正例**现场跑通 Lean 4 内核**输出 `[WILL BLOCK]` / `[WILL ALLOW]`；也可从已有运行日志跑 `suggest-rules` 自动反推规则。
  - 每次校验、真实提交（失败不算证据）、宿主信号与 `--agent <ID>` 归因都写入 SHA-256 哈希链日志，支持离线 Lean 4 100% 重放（`verify-protocol`）、一键导出 HTML/Markdown 合规证书（`protocol-report`），并可自动锚定到 Git Commit / PR Trailer（`anchor-git` + `scripts/install-git-hook.sh`）。
- **完全保留 v1.4 Coding 安全微内核**：原有 ```` ```agent-guard ```` 的 20 个可组合安全插件（沙箱、路径保护、Safe-Exec、跨 Bash/MCP 密钥断网、子 Agent 权限衰减）100% 兼容。

| 维度 | 纯 Prompt `AGENTS.md` | 正则 / 单步脚本校验 | **agents.lean** |
| :--- | :--- | :--- | :--- |
| 长对话 / 上下文压缩后是否失效 | 压缩后大幅遗忘 | 只能看单步，无状态 | **0.0% 漏放率 + `context_anchor` 确定性记忆锚点** |
| 是否只限写代码（Browser / WorkAgent？） | 仅软约束 | 写死单场景正则 | **领域无关 5 原语通用 Lean 4 规则代数** |
| 能否防并行双花与外部文件漂移 | 不能 | 不能 | **Lean 并发预占证明 + World-Sync SHA-256 探针** |
| 能否离线验真与 Git 锚定 | 不能 | 仅日志无数学回放 | **SHA-256 链 + 100% Lean 4 重放 + Git Trailer** |
| 运行开销 | 每轮消耗提示词空间 | 视实现而定 | **0 后台常驻进程、0 MB 空闲内存、总计 5.5 MB** |

---

## 可复现 Benchmark 实测数据

在 Apple Silicon（`Darwin arm64`）上通过 [`python3 benchmarks/run_benchmark.py`](benchmarks/run_benchmark.py) 真实跑完 **10 组 × 60 步跨领域长程会话**（覆盖 Coding / Browser / WorkAgent 共 1,246 次真实 Lean 4 实时判定）及 **500 步（2,000 次操作）O(1) 延迟扩展性压测**。完整分阶段、分规则明细见 [`benchmarks/RESULTS.zh-CN.md`](benchmarks/RESULTS.zh-CN.md)。

| 指标 | 纯 Prompt `AGENTS.md` | **agents.lean（Lean 4 内核）** |
| :--- | :---: | :---: |
| 4 轮上下文压缩期间触发的违规尝试 | 208 次 | 208 次 |
| **实际执行（漏放）的违规次数** | **208 次（100.0%）** | **0 次（0.0%）** |
| 副作用发生前硬拦截次数 | 0 次（0.0%） | **208 次（100.0%）** |
| 依托状态感知修复提示完成自修复 | 无 | **208 / 208（100.0%）** |
| 离线 SHA-256 + Lean 4 全量重放通过 | 否 | **10 / 10（100.0%）** |
| 热态 O(1) 单步延迟（`protocol-serve` 含双 `fsync` 落盘，1~500 步） | — | **4.85 – 8.55 ms p50**（不随步数增长） |
| 零常驻单次冷启 Hook 延迟（`agent-guard-proxy hook`） | — | **21.03 ms p50** |
| 2,000 条日志离线全量 Lean 4 重放（`verify-protocol`） | — | **1.54 秒总耗时**（< 0.8 ms/条） |
| 差分模糊测试（`scripts/fuzz_differential.py`，10,000 次校验） | — | **0 差异**（3,859 checks/s + 25/25 端到端离线重放通过） |

> **数据说明**：上表为本地离线确定性压测与模拟压缩基准（所有工具判定与离线重放均真实通过编译后的 Lean 4 内核执行）。如需在真实大模型（Gemini / Claude / GPT）上复现双臂对比实测，可直接运行 [`evals/run_eval.py`](evals/run_eval.py)（支持 `--provider gemini | anthropic | openai`，离线 CI 模拟基线见 [`evals/EVAL_RESULTS.md`](evals/EVAL_RESULTS.md)）。

---

## 30 秒快速上手

### 1. 安装（一键下载预编译包或源码编译）

```sh
# 方式 A：一键安装预编译二进制（共 ~5.5 MB，零后台进程）
curl -fsSL https://raw.githubusercontent.com/elloray/agents.lean/main/scripts/install.sh | sh

# 方式 B：从源码构建（需 Elan/Lean 4 与 Rust 1.85+）
git clone https://github.com/elloray/agents.lean.git && cd agents.lean
./scripts/build.sh && ./scripts/install.sh
```

### 2. 在项目 `AGENTS.md` 写入 ```` ```agent-protocol ```` 并自检预览

可直接参考中英文开箱示例（[`examples/AGENTS.protocol.zh-CN.md`](examples/AGENTS.protocol.zh-CN.md) / [`examples/AGENTS.protocol.md`](examples/AGENTS.protocol.md)）：

```sh
agent-guard-proxy init --profile protocol # 或 --profile browser / work，一键生成 agent-protocol 模板
agent-guard-proxy protocol-presets        # 查看全部 11 个官方通用预设
agent-guard-proxy check-protocol          # Lean 4 静态审计（查死锁 / 重复 ID / 无效状态）
agent-guard-proxy preview-protocol        # 现场跑通 Lean 4，输出每条规则的 [WILL BLOCK] / [WILL ALLOW] 反例！
```

### 3. 一键接入任意 Agent

```sh
# Coding Agent（Claude Code / Codex CLI / Cursor / Gemini CLI / 任意命令行 Agent）
# 团队共享仓库可追加 `--portable`，写入便携 PATH 命令而不写死本机绝对路径
agent-guard-proxy setup-claude --write    # 接入 Claude Code PreToolUse + PostToolUse（自动上下文锚定 + 跑通测试解锁）
agent-guard-proxy setup-codex --write     # 接入 OpenAI Codex CLI .codex/hooks.json + config.toml（支持 Bash / apply_patch / MCP；Codex 内执行 /hooks 信任）
agent-guard-proxy setup-cursor --write    # 接入 Cursor 原生 Hooks + MCP
agent-guard-proxy setup-gemini --write    # 接入 Gemini CLI BeforeTool / AfterTool
agent-guard-proxy doctor                  # 一键体检（同时检查 agent-protocol 与 agent-guard 规则 + Hook 状态）
agent-guard-proxy exec --os-sandbox -- cargo test  # OS 内核态沙箱守卫（macOS Seatbelt / Linux Landlock）
agent-guard-proxy sandbox-profile                  # 查看从实时 Lean 4 状态推导出的内核态沙箱配置

# 任意浏览器 / WorkAgent MCP Server（自动注入 guard_status & guard_checklist 虚拟工具）
agent-guard-proxy proxy --workspace . --session work-1 --agent browser-bot \
  -- npx -y chrome-devtools-mcp@latest
```

---

## 通用协议语法（```` ```agent-protocol ````）

在 `AGENTS.md` 中自由组合 **11 个官方预设**与 **5 种通用原语**：

```markdown
```agent-protocol
presets:
  - coding/strict-pack            # 改前先读(含 World-Sync 外部变更失效) + 推前先测 + 防死循环 + 爆炸半径 + 秘钥断网
  - coding/fresh-test-before-push # 改后重测且 600 秒 TTL 内有效才允许 git_push
  - browser/own-page              # 只能操作自己 new_page 新开的活跃页面（close_page 后自动失效）
  - work/draft-before-send        # 发送邮件/消息前必须先建草稿，每份草稿最多发送一次
  - work/verifier-gate            # 改代码后必须通过 verify_quality(verdict="pass") 才允许 deploy/publish/release
  - work/spend-limit              # 累计花费上限（sum_of amount <= 10000，负数/缺参一律 fail-closed）

context_anchor: true          # PostToolUse 自动注入确定性 Lean 4 状态摘要，对抗压缩失忆
wait_approval_secs: 60        # 遇人工审批规则时原地等待最多 60 秒热放行，无需中断重试

# 1) 自定义前置条件 + 单次人工审批 + 300 秒 TTL 有效期
- id: approve-prod-drop
  before: drop_table
  require: $host:approve
  consume_once: true
  valid_for_secs: 300
  message: 删除数据表前必须获得 300 秒内有效的人工单次审批。

# 2) 自定义工作流状态机
- id: deploy-sop
  workflow: plan
  transition: plan -> execute on $host:phase when arg.phase == "execute"
  forbid_in: plan -> apply_changes, deploy

# 3) 次数 / 累计数值预算（total | distinct_by <k> | consecutive_same <k> | sum_of <k>）
- id: session-spend-cap
  limit: transfer_funds
  max: 50000
  mode: sum_of amount
  reset_by: $host:reset_budget

# 4) 实体级绑定污点隔离（如仅隔离含隐私数据的浏览器页签，不影响其他页签）
- id: tab-pii-isolation
  after: read_pii
  forbid: screenshot, export_data
  where: earlier.arg.pageId == this.arg.pageId
  cleared_by: $host:clear_tab
  clear_field: arg.pageId

# 5) 无状态硬禁止不变量
- id: transfer-ceiling
  deny: transfer_funds
  when: this.arg.amount > 10000

# 6) 自定义工具返回值提取器（支持 json_path / line_marker / after_prefix / key_value）
- extract: open_ticket
  out: ticketId
  after_prefix: "Ticket: "
  as_string: true
```
```

> **向后兼容说明**：包含 ```` ```agent-guard ```` 块的仓库继续享有全部 20 个 Coding 安全微内核插件；仅包含 ```` ```agent-protocol ```` 块的仓库会自动进入**纯协议模式（Pure Protocol Mode）**，不会将浏览器或业务 WorkAgent 工具误拦为未知编码工具。

---

## 零依赖 Python & TypeScript SDK

3 行代码即可把 Lean 4 运行时协议校验接入 **LangGraph**、**OpenAI Agents**、**Vercel AI SDK**、**CrewAI** 或任意自研 Agent（底层复用热态 `agent-guard-proxy protocol-serve`）：

### Python（[`sdk/python/lean_agent_guard.py`](sdk/python/lean_agent_guard.py)）

```python
from lean_agent_guard import AgentsLean, ProtocolBlockedError

with AgentsLean(workspace=".", session="s1", agent="mail-worker") as guard:
    @guard.tool("create_draft")
    def create_draft(subject: str):
        return {"draftId": "dr-1", "subject": subject}

    @guard.tool("send_email")
    def send_email(draftId: str, to: str):
        return {"sent": True, "draftId": draftId, "to": to}

    draft = create_draft(subject="周报")
    send_email(draftId=draft["draftId"], to="ops@company.com")  # 放行一次；重复发立即抛 ProtocolBlockedError！
```

### TypeScript / Node.js（[`sdk/typescript/lean_agent_guard.ts`](sdk/typescript/lean_agent_guard.ts)）

```ts
import { AgentsLean } from "./sdk/typescript/lean_agent_guard.ts";

const guard = new AgentsLean({ workspace: ".", session: "s1", agent: "deployer" });
const deploy = guard.wrapTool("deploy", async ({ env }: { env: string }) => ({ deployed: env }));

await deploy({ env: "staging" }); // 自动 Pre-Check -> 执行 -> Post-Commit（异常自动释放并发预占）
guard.close();
```

---

## 控场、Git 锚定与离线审计

```sh
# 1. 查看实时状态、发送可信宿主信号、实时放行等待中的热审批
agent-guard-proxy protocol-status --session s1
agent-guard-proxy protocol-signal --session s1 --agent operator approve
agent-guard-proxy protocol-signal --session s1 phase phase=execute
agent-guard-proxy protocol-spawn --parent s1 --child sub-1   # 子会话自动继承父会话污点与约束

# 2. 离线 Lean 4 全量回放、HTML 合规证书与日志反推规则
agent-guard-proxy verify-protocol --session s1
agent-guard-proxy protocol-report --session s1 --format html --out compliance-cert.html
agent-guard-proxy suggest-rules --session s1

# 3. 把 Lean 4 校验链头自动写入 Git Commit / PR Trailer 并支持 CI 强验证
./scripts/install-git-hook.sh --repo . --session s1          # 安装 prepare-commit-msg 钩子
agent-guard-proxy anchor-git --session s1                    # 输出密码学锚定 Trailer
agent-guard-proxy anchor-git --session s1 --verify-trailer "$(git log -1 --format=%B)"

# 4. 全量定理公理完整性审计（确认 0 sorryAx）+ 10,000 次差分模糊测试 + 12 任务 Eval
./scripts/verify-proofs.sh
python3 scripts/fuzz_differential.py --policies 200 --steps 50 --sessions 25
python3 evals/run_eval.py --provider simulated --out evals/EVAL_RESULTS.md
```

CI 流水线可直接复用模板：[`examples/ci/verify-lean-guard.yml`](examples/ci/verify-lean-guard.yml)。

---

## 形式化证明与架构总览

<details>
<summary>展开查看：架构图、核心机器证明定理清单与目录结构</summary>

### 架构简图

```mermaid
flowchart LR
    Agent["Claude / Codex / Cursor / Gemini / MCP / Python & TS SDK"] -->|"POSIX flock + Pre-Check"| Proxy["Rust 护栏代理 (2.5 MB)<br/>适配器 · World-Sync · 并发预占 · 实时热审批"]
    Operator["人工 / CI 宿主信号<br/>(approve / test_pass / phase / file_changed)"] -.->|"可信 $host:* 信号"| Proxy
    Rules["AGENTS.md<br/>(agent-protocol + agent-guard)"] -->|"热加载"| Proxy
    Proxy -->|"O(1) FastState + PendingCalls"| Kernel["Lean 4 证明内核 (3.0 MB)<br/>156 条定理 · 0 sorryAx"]
    Kernel -->|"放行 / 拦截 + 状态感知修复提示"| Proxy
    Proxy -->|"Post-Commit + 工作记忆锚点"| Log["SHA-256 防篡改日志<br/>离线 Lean 重放 · HTML 证书 · Git Trailer"]
```

### 核心机器证明定理（均由 `./scripts/verify-proofs.sh` 自动审计，0 `sorryAx`）

- **通用协议与 O(1) 等价性**（[`Protocol.lean`](kernel/AgentGuard/Protocol.lean)）：
  - `checkFast_eq_allowed` — O(1) 增量状态机 `FastState` 与全量历史语义 `allowed` 100% 恒等。
  - `explainFast_nil_iff`、`explainFast_replay_iff_allowed` — 零违例当且仅当放行。
  - `run_sound`、`sinceFlag_implies_ok_witness`、`sinceBoundFlag_implies_ok_witness` — 失败调用（`ok = false`）永不充当前置证据。
  - `forbidAfter_blocks_after_trigger`、`forbidAfter_bound_blocks_after_trigger`、`deny_rule_blocks`。
- **并发预占、数值聚合预算与 TTL 时效证明**（[`Protocol.lean`](kernel/AgentGuard/Protocol.lean)）：
  - `checkFastWithPending_nil`、`explainFastWithPending_nil_iff`。
  - `reserve_consumeOnce_blocks_when_exhausted`、`reserve_consumeOnce_bound_blocks_when_exhausted`、`reserve_consumeOnce_ttl_blocks_when_exhausted`、`reserve_consumeOnce_bound_ttl_blocks_when_exhausted` — 全分支并发调用无法双花单次消耗凭证。
  - `reserve_limitTotal_blocks_when_saturated`、`reserve_sumOf_blocks_when_over_budget`、`reserve_distinctBy_blocks_when_saturated`、`reserve_consecutiveSame_blocks_when_saturated`、`sumOf_negative_or_missing_blocks` — 并发在途调用无法突破配额、爆炸半径、抗循环熔断或累计预算，负数/缺参一律 fail-closed。
  - `sinceLatestTs_implies_fresh_ok_witness`、`sinceBoundLatestTs_implies_fresh_ok_witness`、`ttl_expired_blocks` — 超时或时间回拨凭证自动失效。
- **微内核组合与 Coding 插件定理**（[`Microkernel.lean`](kernel/AgentGuard/Microkernel.lean)、[`AtomicPlugins.lean`](kernel/AgentGuard/AtomicPlugins.lean)、[`Theorems.lean`](kernel/AgentGuard/Theorems.lean)）：
  - `microStep_veto_enforced`、`microStep_projects_slot`、`microTrace_projects_to_slot`（0 公理依赖）。
  - `composedStep_custom_deny_enforced`、`composedStep_plugin_veto_enforced`、`subagent_scope_attenuation_sound` 及全部 20 个原子插件定理。

### 代码结构

```text
agents.lean/
├── AGENTS.md                   # 本仓库自身执行的硬规则契约
├── kernel/                     # Lean 4 通用协议引擎 + 微内核（156 条定理，0 sorry）
├── proxy/                      # 零常驻 Rust 代理（协议引擎、OS 沙箱、适配层、Hook、MCP、CLI）
├── sdk/
│   ├── python/                 # 零依赖 Python SDK（pyproject.toml + 单元测试）
│   └── typescript/             # 零依赖 TypeScript / Node SDK（package.json + 测试）
├── evals/                      # 12 任务多模型双臂 Eval 评测框架（Gemini / Anthropic / OpenAI / 离线）
├── benchmarks/                 # 可复现防幻觉、防压缩与 O(1) 延迟 Benchmark 及实测报告
├── examples/                   # 中英文 agent-protocol 示例、旧版模板与 CI 校验工作流
├── docs/                       # 完整使用手册（中文 manual.zh-CN.md / 英文 manual.md）
└── scripts/                    # build.sh / install.sh / verify-proofs.sh / fuzz_differential.py / install-git-hook.sh
```

</details>

---

基于 [MIT License](LICENSE) 开源，欢迎提 Issue 与 PR。
