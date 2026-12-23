<div align="center">

# LeanAgentGuard

**领域无关、由 Lean 4 形式化证明驱动的 AI Agent 运行时协议与可回溯审计引擎。**

*从根本上消除模型幻觉与上下文压缩失真导致的规则丢失、不可验证、不可回溯问题——覆盖 Coding、Browser、Office/WorkAgent、MCP 与多 Agent 协作。*

[English](README.md) · **简体中文**

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-2563eb.svg" alt="License: MIT" height="20" /></a>
  <a href="kernel/lean-toolchain"><img src="https://img.shields.io/badge/Lean%204-v4.37.1-7c3aed.svg" alt="Lean 4 v4.37.1" height="20" /></a>
  <a href="proxy/Cargo.toml"><img src="https://img.shields.io/badge/Rust-1.85%2B-ea580c.svg" alt="Rust" height="20" /></a>
  <a href="scripts/verify-proofs.sh"><img src="https://img.shields.io/badge/Lean%204%20%E8%AF%81%E6%98%8E-130%20%E6%9D%A1%E5%AE%9A%E7%90%86%20%7C%200%20sorry-16a34a.svg" alt="130 条定理" height="20" /></a>
  <a href="benchmarks/RESULTS.md"><img src="https://img.shields.io/badge/%E5%8E%8B%E7%BC%A9%E6%BC%8F%E6%94%BE%E7%8E%87-0.0%25%20(208%2F208%20%E6%8B%A6%E6%88%AA)-0891b2.svg" alt="0% 漏放率" height="20" /></a>
</p>

[解决什么根本问题](#解决什么根本问题) · [实测 Benchmark](#可复现-benchmark-实测数据) · [30 秒上手](#30-秒快速上手) · [通用协议语法](#通用协议语法agent-protocol) · [Python / TS SDK](#零依赖-python--typescript-sdk) · [控场、Git 锚定与审计](#控场git-锚定与离线审计) · [完整手册](docs/manual.zh-CN.md)

</div>

---

## 解决什么根本问题

传统 `AGENTS.md` 和系统提示词只是写给大模型看的“概率性软建议”——执行 20~50 步、或者经历一次上下文压缩后，模型照样会忘掉前置条件、产生状态幻觉：盲改没读过的文件、误操作用户已有浏览器标签页、重复发送同一封草稿邮件、无视失败的质量检查直接发布。

**LeanAgentGuard** 把确定性规范**彻底移出概率性的 Prompt，编译进运行在工具边界上的 Lean 4 形式化内核**（接入 Claude Code / Cursor / Gemini CLI Hook、双向 MCP 代理、Shell 守卫或 Python / TypeScript SDK）：

- **领域无关的 5 原语通用规则代数**（[`Protocol.lean`](kernel/AgentGuard/Protocol.lean)）：一套数学内核即可表达**任意领域**的 Agent 规范——`requireSince`（带字段绑定、事件失效与单次消耗 `consume_once` 的前置条件）、`forbidAfter`（污点隔离与因果禁止）、`workflow`（有限状态机阶段流转）、`limit`（总量 / 去重 / 连续防死循环上限）、`deny`（无状态硬禁止）。
- **经数学证明的 O(1) 状态机 + 并发预占（Reservation）**：运行期通过 `FastState` 做 O(1) 判定（由定理 `checkFast_eq_allowed` 证明与全量历史回放 100% 恒等），并对并发在途调用做悲观预占（`reserve_consumeOnce_blocks_when_exhausted`、`reserve_limitTotal_blocks_when_saturated`），从数学上杜绝并行调工具导致的单次凭证双花与配额超卖。
- **对抗上下文压缩 + 对齐物理世界（World-Sync）**：
  - **确定性工作记忆锚点（`context_anchor: true`）**：每次 `PostToolUse` 自动把 Lean 4 `FastState` 摘要注入模型上下文，上下文再怎么压缩也不丢规则状态。
  - **MCP 虚拟只读内省工具（`guard_status` / `guard_checklist`）**：代理任意 MCP Server 时自动向模型暴露只读内省工具，让模型行动前能主动查清单规划，而不是靠猜撞墙。
  - **World-Sync 文件指纹探针**：在 `Edit`/`Write` 前校验文件磁盘 SHA-256；一旦发现外部进程改动了文件，自动写入 `$host:file_changed` 失效信号并由 Lean 4 强制要求重新 `Read`。
- **意图即规约 + 外部密码学锚定**：
  - 写完规则跑 `preview-protocol`，自动构造反例与正例**现场跑通 Lean 4 内核**输出 `[WILL BLOCK]` / `[WILL ALLOW]`；也可从已有运行日志跑 `suggest-rules` 自动反推规则。
  - 每次校验、真实提交（失败不算证据）、宿主信号与 `--agent <ID>` 归因都写入 SHA-256 哈希链日志，支持离线 Lean 4 100% 重放（`verify-protocol`）、一键导出 HTML/Markdown 合规证书（`protocol-report`），并可自动锚定到 Git Commit / PR Trailer（`anchor-git` + `scripts/install-git-hook.sh`）。
- **完全保留 v1.4 Coding 安全微内核**：原有 ```` ```agent-guard ```` 的 20 个可组合安全插件（沙箱、路径保护、Safe-Exec、跨 Bash/MCP 密钥断网、子 Agent 权限衰减）100% 兼容。

| 维度 | 纯 Prompt `AGENTS.md` | 正则 / 单步脚本校验 | **LeanAgentGuard v1.5** |
| :--- | :--- | :--- | :--- |
| 长对话 / 上下文压缩后是否失效 | 压缩后大幅遗忘 | 只能看单步，无状态 | **0.0% 漏放率 + `context_anchor` 确定性记忆锚点** |
| 是否只限写代码（Browser / WorkAgent？） | 仅软约束 | 写死单场景正则 | **领域无关 5 原语通用 Lean 4 规则代数** |
| 能否防并行双花与外部文件漂移 | 不能 | 不能 | **Lean 并发预占证明 + World-Sync SHA-256 探针** |
| 能否离线验真与 Git 锚定 | 不能 | 仅日志无数学回放 | **SHA-256 链 + 100% Lean 4 重放 + Git Trailer** |
| 运行开销 | 每轮消耗提示词空间 | 视实现而定 | **0 后台常驻进程、0 MB 空闲内存、总计 5.5 MB** |

---

## 可复现 Benchmark 实测数据

在 Apple Silicon（`Darwin arm64`）上通过 [`python3 benchmarks/run_benchmark.py`](benchmarks/run_benchmark.py) 真实跑完 **10 组 × 60 步跨领域长程会话**（覆盖 Coding / Browser / WorkAgent 共 1,246 次真实 Lean 4 实时判定）及 **500 步（2,000 次操作）O(1) 延迟扩展性压测**。完整分阶段、分规则明细见 [`benchmarks/RESULTS.md`](benchmarks/RESULTS.md)。

| 指标 | 纯 Prompt `AGENTS.md` | **LeanAgentGuard（Lean 4 内核）** |
| :--- | :---: | :---: |
| 4 轮上下文压缩期间触发的违规尝试 | 208 次 | 208 次 |
| **实际执行（漏放）的违规次数** | **208 次（100.0%）** | **0 次（0.0%）** |
| 副作用发生前硬拦截次数 | 0 次（0.0%） | **208 次（100.0%）** |
| 依托状态感知修复提示完成自修复 | 无 | **208 / 208（100.0%）** |
| 离线 SHA-256 + Lean 4 全量重放通过 | 否 | **10 / 10（100.0%）** |
| 热态 O(1) 单步延迟（`protocol-serve` 含双 `fsync` 落盘，1~500 步） | — | **4.85 – 8.55 ms p50**（不随步数增长） |
| 零常驻单次冷启 Hook 延迟（`agent-guard-proxy hook`） | — | **21.03 ms p50** |
| 2,000 条日志离线全量 Lean 4 重放（`verify-protocol`） | — | **1.54 秒总耗时**（< 0.8 ms/条） |

---

## 30 秒快速上手

### 1. 安装（一键下载预编译包或源码编译）

```sh
# 方式 A：一键安装预编译二进制（共 ~5.5 MB，零后台进程）
curl -fsSL https://raw.githubusercontent.com/elloray/AgentCode/main/scripts/install.sh | sh

# 方式 B：从源码构建（需 Elan/Lean 4 与 Rust 1.85+）
git clone https://github.com/elloray/AgentCode.git && cd AgentCode
./scripts/build.sh && ./scripts/install.sh
```

### 2. 在项目 `AGENTS.md` 写入 ```` ```agent-protocol ```` 并自检预览

可直接参考中英文开箱示例（[`examples/AGENTS.protocol.zh-CN.md`](examples/AGENTS.protocol.zh-CN.md) / [`examples/AGENTS.protocol.md`](examples/AGENTS.protocol.md)）：

```sh
agent-guard-proxy protocol-presets        # 查看全部 9 个官方通用预设
agent-guard-proxy check-protocol          # Lean 4 静态审计（查死锁 / 重复 ID / 无效状态）
agent-guard-proxy preview-protocol        # 现场跑通 Lean 4，输出每条规则的 [WILL BLOCK] / [WILL ALLOW] 反例！
```

### 3. 一键接入任意 Agent

```sh
# Coding Agent（Claude Code / Cursor / Gemini CLI / 任意命令行 Agent）
agent-guard-proxy setup-claude --write    # 接入 PreToolUse + PostToolUse（自动上下文锚定 + 跑通测试解锁）
agent-guard-proxy setup-cursor --write    # 接入 Cursor 原生 Hooks + MCP
agent-guard-proxy setup-gemini --write    # 接入 Gemini CLI BeforeTool / AfterTool
agent-guard-proxy exec -- cargo test      # Codex / Aider / CI 通用包装器

# 任意浏览器 / WorkAgent MCP Server（自动注入 guard_status & guard_checklist 虚拟工具）
agent-guard-proxy proxy --workspace . --session work-1 --agent browser-bot \
  -- npx -y chrome-devtools-mcp@latest
```

---

## 通用协议语法（```` ```agent-protocol ````）

在 `AGENTS.md` 中自由组合 **9 个官方预设**与 **5 种通用原语**：

```markdown
```agent-protocol
presets:
  - coding/strict-pack        # 改前先读(含 World-Sync 外部变更失效) + 推前先测 + 防死循环 + 爆炸半径 + 秘钥断网
  - browser/own-page          # 只能操作自己 new_page 新开的活跃页面（close_page 后自动失效）
  - work/draft-before-send    # 发送邮件/消息前必须先建草稿，每份草稿最多发送一次
  - work/verifier-gate        # 改代码后必须通过 verify_quality(verdict="pass") 才允许 deploy/publish/release

context_anchor: true          # PostToolUse 自动注入确定性 Lean 4 状态摘要，对抗压缩失忆
wait_approval_secs: 60        # 遇人工审批规则时原地等待最多 60 秒热放行，无需中断重试

# 1) 自定义前置条件 + 单次人工审批
- id: approve-prod-drop
  before: drop_table
  require: $host:approve
  consume_once: true
  message: 删除数据表前必须获得人工单次审批。

# 2) 自定义工作流状态机
- id: deploy-sop
  workflow: plan
  transition: plan -> execute on $host:phase when arg.phase == "execute"
  forbid_in: plan -> apply_changes, deploy

# 3) 次数 / 限流 / 防循环（total | distinct_by <key> | consecutive_same <key>）
- id: max-transfers
  limit: transfer_funds
  max: 3
  mode: total

# 4) 无状态硬禁止不变量
- id: transfer-ceiling
  deny: transfer_funds
  when: this.arg.amount > 10000

# 5) 自定义工具返回值提取器（支持 json_path / line_marker / after_prefix / key_value）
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
from lean_agent_guard import LeanAgentGuard, ProtocolBlockedError

with LeanAgentGuard(workspace=".", session="s1", agent="mail-worker") as guard:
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
import { LeanAgentGuard } from "./sdk/typescript/lean_agent_guard.ts";

const guard = new LeanAgentGuard({ workspace: ".", session: "s1", agent: "deployer" });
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

# 4. 全量定理公理完整性审计（确认 0 sorryAx）
./scripts/verify-proofs.sh
```

CI 流水线可直接复用模板：[`examples/ci/verify-lean-guard.yml`](examples/ci/verify-lean-guard.yml)。

---

## 形式化证明与架构总览

<details>
<summary>展开查看：架构图、核心机器证明定理清单与目录结构</summary>

### 架构简图

```mermaid
flowchart LR
    Agent["Claude / Cursor / Gemini / MCP / Python & TS SDK"] -->|"POSIX flock + Pre-Check"| Proxy["Rust 护栏代理 (2.5 MB)<br/>适配器 · World-Sync · 并发预占 · 实时热审批"]
    Operator["人工 / CI 宿主信号<br/>(approve / test_pass / phase / file_changed)"] -.->|"可信 $host:* 信号"| Proxy
    Rules["AGENTS.md<br/>(agent-protocol + agent-guard)"] -->|"热加载"| Proxy
    Proxy -->|"O(1) FastState + PendingCalls"| Kernel["Lean 4 证明内核 (3.0 MB)<br/>130 条定理 · 0 sorryAx"]
    Kernel -->|"放行 / 拦截 + 状态感知修复提示"| Proxy
    Proxy -->|"Post-Commit + 工作记忆锚点"| Log["SHA-256 防篡改日志<br/>离线 Lean 重放 · HTML 证书 · Git Trailer"]
```

### 核心机器证明定理（均由 `./scripts/verify-proofs.sh` 自动审计，0 `sorryAx`）

- **通用协议与 O(1) 等价性**（[`Protocol.lean`](kernel/AgentGuard/Protocol.lean)）：
  - `checkFast_eq_allowed` — O(1) 增量状态机 `FastState` 与全量历史语义 `allowed` 100% 恒等。
  - `explainFast_nil_iff`、`explainFast_replay_iff_allowed` — 零违例当且仅当放行。
  - `run_sound`、`sinceFlag_implies_ok_witness`、`sinceBoundFlag_implies_ok_witness` — 失败调用（`ok = false`）永不充当前置证据。
  - `forbidAfter_blocks_after_trigger`、`deny_rule_blocks`。
- **并发预占安全性**（[`Protocol.lean`](kernel/AgentGuard/Protocol.lean)）：
  - `checkFastWithPending_nil`、`explainFastWithPending_nil_iff`。
  - `reserve_consumeOnce_blocks_when_exhausted` — 并发调用无法双花单次消耗凭证。
  - `reserve_limitTotal_blocks_when_saturated` — 并发在途调用无法突破配额上限。
- **微内核组合与 Coding 插件定理**（[`Microkernel.lean`](kernel/AgentGuard/Microkernel.lean)、[`AtomicPlugins.lean`](kernel/AgentGuard/AtomicPlugins.lean)、[`Theorems.lean`](kernel/AgentGuard/Theorems.lean)）：
  - `microStep_veto_enforced`、`microStep_projects_slot`、`microTrace_projects_to_slot`（0 公理依赖）。
  - `composedStep_custom_deny_enforced`、`composedStep_plugin_veto_enforced`、`subagent_scope_attenuation_sound` 及全部 20 个原子插件定理。

### 代码结构

```text
AgentCode/
├── AGENTS.md                   # 本仓库自身执行的硬规则契约
├── kernel/                     # Lean 4 通用协议引擎 + 微内核（130 条定理，0 sorry）
├── proxy/                      # 零常驻 Rust 代理（协议引擎、适配层、Hook、MCP、CLI）
├── sdk/
│   ├── python/                 # 零依赖 Python SDK（pyproject.toml + 单元测试）
│   └── typescript/             # 零依赖 TypeScript / Node SDK（package.json + 测试）
├── benchmarks/                 # 可复现防幻觉、防压缩与 O(1) 延迟 Benchmark 及实测报告
├── examples/                   # 中英文 agent-protocol 示例、旧版模板与 CI 校验工作流
├── docs/                       # 完整使用手册（中文 manual.zh-CN.md / 英文 manual.md）
└── scripts/                    # build.sh / install.sh / verify-proofs.sh / install-git-hook.sh / package-release.sh
```

</details>

---

基于 [MIT License](LICENSE) 开源，欢迎提 Issue 与 PR。
