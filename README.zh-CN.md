<div align="center">

# agents.lean

**别再靠 Prompt 祈祷 AI 守规矩——用 Lean 4 给任意 Agent 装上绕不过的硬护栏。**

*上下文再压缩也不丢规则 · 每次调用 100% 数学校验 · 全程可回溯 · 支持 Coding / 浏览器 / 办公 Agent / MCP*

[English](README.md) · **简体中文**

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-2563eb.svg" alt="License: MIT" height="20" /></a>
  <a href="kernel/lean-toolchain"><img src="https://img.shields.io/badge/Lean%204-v4.37.1-7c3aed.svg" alt="Lean 4 v4.37.1" height="20" /></a>
  <a href="proxy/Cargo.toml"><img src="https://img.shields.io/badge/Rust-1.85%2B-ea580c.svg" alt="Rust" height="20" /></a>
  <a href="scripts/verify-proofs.sh"><img src="https://img.shields.io/badge/Lean%204%20%E8%AF%81%E6%98%8E-163%20%E6%9D%A1%E5%AE%9A%E7%90%86%20%7C%200%20sorry-16a34a.svg" alt="163 条定理" height="20" /></a>
  <a href="benchmarks/RESULTS.zh-CN.md"><img src="https://img.shields.io/badge/%E7%A6%BB%E7%BA%BF%E6%A8%A1%E6%8B%9F%E6%BC%8F%E6%94%BE%E7%8E%87-0.0%25%20(208%2F208%20%E6%8B%A6%E6%88%AA)-0891b2.svg" alt="模拟基准 0% 漏放率" height="20" /></a>
  <a href="scripts/fuzz_differential.py"><img src="https://img.shields.io/badge/%E5%B7%AE%E5%88%86%E6%A8%A1%E7%B3%8A%E6%B5%8B%E8%AF%95-10%2C000%20%E6%AC%A1%20%7C%200%20%E5%B7%AE%E5%BC%82-0d9488.svg" alt="10,000 次 0 差异" height="20" /></a>
</p>

[为什么需要它](#为什么需要它) · [实测 Benchmark](#可复现-benchmark-实测数据) · [30 秒上手](#30-秒快速上手) · [通用协议语法](#通用协议语法agent-protocol) · [Python / TS SDK](#零依赖-python--typescript-sdk) · [控场、Git 锚定与审计](#控场git-锚定与离线审计) · [完整手册](docs/manual.zh-CN.md)

</div>

---

## 为什么需要它？

写进 Prompt 或普通 `AGENTS.md` 的规则只是“口头提醒”——聊过几十轮、上下文一压缩，AI 照样**没读就改文件、乱点你的浏览器标签、重复发邮件、无视失败测试直接推代码**。

**agents.lean** 把规则搬出 Prompt，放进卡在工具调用前的 **Lean 4 形式化运行时引擎**（支持 Claude Code / Codex CLI / Cursor / Gemini CLI、MCP 代理、Shell 沙箱与 Python / TypeScript SDK）：

- **领域无关的 6 原语通用规则代数 + 工具通配符 & 多字段复合绑定**（[`Protocol.lean`](kernel/AgentGuard/Protocol.lean)）：一套数学内核表达**任意领域**的 Agent 规范——`requireSince`（带**单/多字段复合绑定**、事件失效、`consume_once` 与 `valid_for_secs` TTL）、`forbidAfter`（全局与按实体复合绑定隔离）、`workflow`、`limit`（total / distinct_by / consecutive_same / `sum_of` 聚合预算）、`deny` 与 **`obligate`（Stop-Gate 义务收尾门禁）**；所有规则原生支持**工具名通配符**（如 `slack_*`、`*_delete`），`coding/strict-pack` 内置 **`coding/workspace-sandbox`**（工作区外与不可解析路径的写/删 100% 封死）与宿主实证新建文件放行的 `coding/read-before-edit`，并内置真实 Chrome DevTools / Playwright MCP 隐式当前页签预设 **`browser/strict-active-tab`**。
- **零手动读取 Agent 真实工具（项目 + 用户级）+ 一键包裹 MCP + 闭环自然语言编译器（`inspect-tools` / `wrap-mcp` / `draft --llm`）**：
  - **无参数 `agents-lean inspect-tools`** 自动扫描项目级（`.mcp.json` / `.cursor/mcp.json` / `.codex/config.toml` / `.gemini/settings.json`）与用户主目录级（`~/.claude.json` / `~/.cursor/mcp.json` / `~/.codex/config.toml` / `~/.gemini/settings.json`）全部 MCP 配置，带 8s 单服超时保护，自动拉取真实工具名与参数 Schema；若 `AGENTS.md` 写了拼错的工具名，`check` / `doctor` / `proxy` 立即告警并给出 `did you mean:` 建议。
  - **`agents-lean wrap-mcp --write [--user]`** 自动且幂等地为未受保护的 stdio MCP Server 包裹 `agents-lean proxy`（加 `--user` 可选包裹用户级配置并自动使用 `--workspace .` 避免写死单仓库路径），浏览器与办公 MCP 一行命令接管、无需手改 JSON/TOML。
  - `agents-lean draft` 支持**任意领域**中英文规则离线直出 ```` ```agent-protocol ````；追加 `--llm`（支持 `ollama` / `openai` / `gemini` / `anthropic`）自动注入已发现的真实工具清单并执行**最多 3 轮 Lean 4 报错回灌自修复闭环**。
- **纯协议零包袱快路径 + 四端 Pre/Post/Stop 全闭环 + 热态低延迟 MCP 代理 + OS 沙箱**：
  - ```` ```agent-protocol ```` 原生支持 `mode: observe | enforce`、`safe_commands:`、`test_commands:`；Claude Code / Codex CLI / Cursor / Gemini CLI 四端全部实现 **Pre + Post + Stop 全闭环**（Cursor 补齐 `stop` 与 `afterFileEdit`），纯协议仓库完全绕开旧版 `FenceStore` 与 `global.md`，零多余文件与零误拦。
  - **stdio MCP（`proxy`，可选 `--os-sandbox` Seatbelt/Landlock）** 与**零依赖 Streamable HTTP / SSE 远程 MCP 反向代理（`proxy-http`）** 均与 Hook 完全拉平：走纯协议快路径并复用常驻热态 Lean 4 内核（大幅降低单次工具校验延迟）、在成功响应的 `result.content` 自动注入 `context_anchor`（JSON 与 SSE 均支持且保留 `structuredContent`）、并在上游写失败或崩溃断连时自动释放全部 `pending` 并发预占，彻底避免额度/单次凭证卡死。
- **一键密钥托管 + 跨会话多 Agent 联合溯源验真 + 外部 Git 锚定**：
  - `agents-lean keygen` 一键生成 `0600` 权限主机签名密钥（`~/.agent-guard/signing.key`），自动为每条日志签发 RFC 2104 HMAC-SHA256 `sig` 与人工 `$host:*` 信号 `hostSig`。
  - 支持单会话与**多 Agent 跨会话联合验真（`verify --all-sessions` / `report --all-sessions`）**，密码学校验父子会话 `inheritedFrom` 前缀真伪，导出 HTML/Markdown 合规证书并锚定 Git Commit Trailer（`anchor-git`）。
- **全流程极简统一 CLI（纯 `agent-protocol`，无历史包袱）**：
  - 统一使用 `init`、`inspect-tools`、`draft [--llm]`、`check`、`status`、`sessions`、`signal`、`reset`、`verify`、`report`、`watch`、`simulate`、`policy-diff`、`doctor`，搭配 **World-Sync 文件 SHA-256 外部变更探针**与 **macOS Seatbelt / Linux Landlock OS 沙箱闭环**。

| 维度 | 纯 Prompt `AGENTS.md` | 正则 / 单步脚本校验 | **agents.lean** |
| :--- | :--- | :--- | :--- |
| 长对话 / 上下文压缩后是否失效 | 压缩后大幅遗忘 | 只能看单步，无状态 | **0.0% 漏放率 + `context_anchor` 确定性记忆锚点** |
| 是否能强制“结束前必须收尾/履约”？ | 靠模型自觉 | 不能 | **`obligate` Stop-Gate 定理 + `Stop` Hook 硬门禁** |
| 是否覆盖 Coding / Browser / 远程 SaaS MCP？ | 仅软约束 | 写死单场景正则 | **6 原语通用代数 + Hooks + stdio & HTTP/SSE MCP 代理** |
| 能否离线防篡改验真与 Git 锚定 | 不能 | 仅日志无数学回放 | **SHA-256 链 + HMAC-SHA256 签名 + Lean 4 重放 + Git Trailer** |
| 运行开销 | 每轮消耗提示词空间 | 视实现而定 | **0 后台常驻进程、0 MB 空闲内存、总计 ~5.5 MB** |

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
# 1) 自动扫描项目 + 用户主目录里已配置的全部 MCP（~/.claude.json / .mcp.json / .cursor / .codex / .gemini）
agents-lean inspect-tools           # 零参数自动读取全部真实工具名与参数 Schema！
agents-lean wrap-mcp --write        # 一键为尚未受保护的 stdio MCP Server 幂等包裹护栏（加 --user 可包裹用户级配置）

# 2) 用自然语言（支持任意领域工具）生成 ```agent-protocol``` 并通过 Lean 4 校验
agents-lean draft "调用 deploy_k8s 前必须先调用 helm_diff，禁止调用 slack_*，浏览器必须新开页面并在结束前关闭" --out AGENTS.md
# 或启用 LLM + 真实工具注入 + 最多 3 轮 Lean 4 报错自动修复闭环：
agents-lean draft --llm --provider ollama "复杂多领域自然语言规范..." --out AGENTS.md

# 或使用官方模板一键初始化（coding | browser | work | minimal，全部为最新 agent-protocol）
agents-lean init                    # 默认 coding（含 workspace-sandbox + 自动保护锁文件/迁移目录）
agents-lean presets                 # 查看全部 15 个官方通用预设
agents-lean check                   # 一键完成：Lean 4 静态审计 + 真实工具名匹配检查 + 实时反例预览
```

### 3. 一键接入任意 Agent（含 `Stop` 义务门禁与远程 HTTP/SSE MCP）

```sh
# Coding Agent（Claude Code / Codex CLI / Cursor / Gemini CLI / 任意命令行 Agent）
# 团队共享仓库可追加 `--portable`，写入便携 PATH 命令而不写死本机绝对路径
agents-lean keygen                  # 一键生成 0600 权限主机 HMAC-SHA256 签名密钥（~/.agent-guard/signing.key）
agents-lean setup-claude --write    # 接入 SessionStart + PreCompact（第 0 步抗压缩锚点）+ Pre/Post + Stop 门禁
agents-lean setup-codex --write     # 接入 Codex .codex/hooks.json（SessionStart/Pre/Post/Stop）+ config.toml；内执行 /hooks 信任
agents-lean setup-cursor --write    # 接入 Cursor 原生 Hooks + MCP
agents-lean setup-gemini --write    # 接入 Gemini CLI SessionStart/PreCompress/BeforeTool/AfterTool/AfterAgent
agents-lean doctor                  # 一键体检（同时检查 agent-protocol 与 agent-guard 规则 + Hook 状态）
agents-lean exec --os-sandbox -- cargo test  # OS 内核态沙箱守卫（macOS Seatbelt / Linux Landlock）

# 本地 stdio MCP Server（自动注入 guard_status/guard_checklist，可选 --os-sandbox 隔离第三方 MCP 进程！）
agents-lean proxy --os-sandbox --workspace . --session work-1 --agent browser-bot \
  -- npx -y chrome-devtools-mcp@latest

# 远程 Streamable HTTP / SSE MCP 反向代理（零依赖守护远程浏览器/SaaS MCP 服务！）
agents-lean proxy-http --listen 127.0.0.1:8787 \
  --upstream https://mcp.example.com/mcp --header "Authorization: Bearer $MCP_TOKEN"
```

---

## 通用协议语法（```` ```agent-protocol ````）

在 `AGENTS.md` 中自由组合 **14 个官方预设**与 **6 种通用原语**（支持工具通配符 `slack_*` 与多字段复合绑定 `and`）：

```markdown
```agent-protocol
presets:
  - coding/strict-pack            # 改前先读(含 World-Sync 外部变更失效) + 推前先测 + 防死循环 + 爆炸半径 + 秘钥断网
  - coding/test-before-stop       # 义务门禁：改过代码后未通过测试，禁止结束回合（$lifecycle:stop）
  - coding/fresh-test-before-push # 改后重测且 600 秒 TTL 内有效才允许 git_push
  - browser/strict-active-tab     # 真实 Chrome DevTools / Playwright MCP 隐式当前页签隔离 + 结束前关闭全部自开页
  - browser/own-page              # 显式 pageId 绑定：只能操作自己 new_page 新开的活跃页面
  - browser/close-own-pages       # 义务门禁：所有由本会话新开的 pageId 在结束前必须逐一 close_page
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

# 6) 义务 / 收尾门禁（触发后必须在 $lifecycle:stop 结束前履约，支持按字段绑定每个资源！）
- id: close-opened-pages
  obligate: new_page
  fulfill: close_page
  where: earlier.out.pageId == fulfill.arg.pageId
  message: 结束任务前必须关闭所有由本会话打开的浏览器页面。

# 7) 自定义工具返回值提取器（支持 json_path / line_marker / after_prefix / key_value）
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
# 1. 实时驾驶舱、状态查看、人工信号与会话重置
agents-lean watch --session s1
agents-lean status --session s1
agents-lean sessions
agents-lean signal --session s1 approve                      # 注入可信宿主信号 $host:approve
agents-lean reset --session s1                               # 彻底清空该会话日志、FastState 快照与待审批状态

# 2. 一键密钥生成 + HMAC-SHA256 验签 + 多 Agent 跨会话联合溯源 + CI 策略回归门禁 + 场景模拟
agents-lean keygen                                           # 生成 ~/.agent-guard/signing.key（自动生效）
agents-lean verify --session s1 --require-sig                # 单会话哈希链 + HMAC 签名 + 100% Lean 4 重放
agents-lean verify --all-sessions --require-sig              # 多 Agent 跨会话联合验真（校验父->子继承前缀真伪！）
agents-lean report --all-sessions --format html --out team-cert.html
agents-lean policy-diff --base old.md --head AGENTS.md       # CI 阻断 agent-protocol 规则弱化
agents-lean simulate --trace scenario.json                   # 直接对 agent-protocol 跑离线场景与 Stop-Gate 断言
agents-lean suggest-rules --session s1

# 3. 把 Lean 4 校验链头自动写入 Git Commit / PR Trailer 并支持 CI 强验证
./scripts/install-git-hook.sh --repo . --session s1          # 安装 prepare-commit-msg 钩子
agent-guard-proxy anchor-git --session s1                    # 输出密码学锚定 Trailer
agent-guard-proxy anchor-git --session s1 --verify-trailer "$(git log -1 --format=%B)"

# 4. 全量定理公理完整性审计（确认 0 sorryAx）+ 10,000 次差分模糊测试 + 15 任务 Eval（含 Ollama 本地模型）
./scripts/verify-proofs.sh
python3 scripts/fuzz_differential.py --policies 200 --steps 50 --sessions 25
python3 evals/run_eval.py --provider simulated --out evals/EVAL_RESULTS.md   # 或 --provider ollama --model qwen2.5:7b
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
    Proxy -->|"O(1) FastState + PendingCalls"| Kernel["Lean 4 证明内核 (3.0 MB)<br/>163 条定理 · 0 sorryAx"]
    Kernel -->|"放行 / 拦截 + 状态感知修复提示"| Proxy
    Proxy -->|"Post-Commit + 工作记忆锚点"| Log["SHA-256 防篡改日志<br/>离线 Lean 重放 · HTML 证书 · Git Trailer"]
```

### 核心机器证明定理（均由 `./scripts/verify-proofs.sh` 自动审计，0 `sorryAx`）

- **通用协议与 O(1) 等价性**（[`Protocol.lean`](kernel/AgentGuard/Protocol.lean)）：
  - `checkFast_eq_allowed` — O(1) 增量状态机 `FastState` 与全量历史语义 `allowed` 100% 恒等。
  - `explainFast_nil_iff`、`explainFast_replay_iff_allowed` — 零违例当且仅当放行。
  - `run_sound`、`sinceFlag_implies_ok_witness`、`sinceBoundFlag_implies_ok_witness` — 失败调用（`ok = false`）永不充当前置证据。
  - `forbidAfter_blocks_after_trigger`、`forbidAfter_bound_blocks_after_trigger`、`deny_rule_blocks`、`obligate_blocks_unfulfilled`、`obligate_bound_blocks_unfulfilled`、`globMatchChars_self`、`matchesTool_wildcard`、`globMatchChars_prefix_star`。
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
├── kernel/                     # Lean 4 通用协议引擎 + 微内核（163 条定理，0 sorry）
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
