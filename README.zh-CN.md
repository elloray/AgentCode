<div align="center">

# agents.lean

**别再靠 Prompt 祈祷 AI 守规矩——用 Lean 4 给任意 Agent 装上绕不过的硬护栏。**

*上下文再压缩也不丢规则 · 每次调用 100% 数学校验 · 全程可回溯 · 一条命令接入日常工作流*

[English](README.md) · **简体中文**

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-2563eb.svg" alt="License: MIT" height="20" /></a>
  <a href="kernel/lean-toolchain"><img src="https://img.shields.io/badge/Lean%204-v4.37.1-7c3aed.svg" alt="Lean 4 v4.37.1" height="20" /></a>
  <a href="proxy/Cargo.toml"><img src="https://img.shields.io/badge/Rust-1.85%2B-ea580c.svg" alt="Rust" height="20" /></a>
  <a href="scripts/verify-proofs.sh"><img src="https://img.shields.io/badge/Lean%204%20%E8%AF%81%E6%98%8E-35%20%E6%9D%A1%E6%A0%B8%E5%BF%83%E5%8D%8F%E8%AE%AE%E5%AE%9A%E7%90%86%20%7C%200%20sorry-16a34a.svg" alt="35 条核心协议定理" height="20" /></a>
  <a href="evals/EVAL_RESULTS.md"><img src="https://img.shields.io/badge/%E5%A4%9A%E9%A2%86%E5%9F%9F%20Eval-15%2F15%20%7C%200%20%E6%BC%8F%E6%94%BE-0891b2.svg" alt="Eval 15/15 0 漏放" height="20" /></a>
  <a href="scripts/fuzz_differential.py"><img src="https://img.shields.io/badge/%E5%B7%AE%E5%88%86%E6%A8%A1%E7%B3%8A%E6%B5%8B%E8%AF%95-10%2C000%20%E6%AC%A1%20%7C%200%20%E5%B7%AE%E5%BC%82-0d9488.svg" alt="10,000 次 0 差异" height="20" /></a>
</p>

[为什么需要它](#为什么需要它) · [30 秒上手](#30-秒快速上手) · [通用协议语法](#通用协议语法agent-protocol) · [SDK 与审计](#sdk控场与离线审计) · [实测数据](#实测数据) · [完整手册](docs/manual.zh-CN.md)

</div>

---

## 为什么需要它？

写进 Prompt 或普通 `AGENTS.md` 的规则只是“口头提醒”——聊过几十轮、上下文一压缩，AI 照样**没读就改文件、乱点你的浏览器标签、重复发邮件、无视失败测试直接结束任务**。

**agents.lean v3.0.0** 彻底去掉历史包袱，只保留**一套纯 `agent-protocol` Lean 4 内核**（总计 **~5.0 MB**：2.3 MB Rust 代理 + 2.7 MB Lean 4 内核，0 后台常驻进程，0 MB 空闲内存）：

- **任意领域一套 Lean 4 规则代数（6 种原语）**：用 [`Protocol.lean`](kernel/AgentGuard/Protocol.lean) 表达 Coding、浏览器、办公/业务或任意 MCP Agent 的规范——`requireSince`（前置依赖 + 单/多字段复合绑定 + TTL + 单次消耗）、`forbidAfter`（污点隔离）、`workflow`（状态机）、`limit`（次数 / 按维度 `total per` / 去重 / 连续防循环 / `sum_of` 与 `sum_of per` 分组预算）、`deny`（含多通配符 `matches`）与 `obligate`（Stop-Gate 结束前收尾门禁）。
- **一条命令接好你的日常环境（`agents-lean setup --write`）**：自动生成 `AGENTS.md`（检测锁文件/迁移目录与 `cargo check`/`clippy`/`tsc`/`ruff`/`go vet`/`lake build` 等日常检查命令）、只读扫描项目与用户级 MCP 真实工具、幂等包裹未受保护的 **stdio 与远程 HTTP/SSE** MCP Server（零常驻 `proxy --upstream-url` 桥接，请求头安全走 `env`）、自动挂载检测到的 Claude Code / Codex CLI / Cursor / Gemini CLI 项目级钩子，并完成 Lean 4 静态审计与工具名拼写检查。
- **真实浏览器 & 四端防绕过 + 抗压缩**：直接适配真实 `chrome-devtools-mcp`（含 `structuredContent.pages` 前后台页签、`pageId` 越权拦截、`take_snapshot`/`take_screenshot`/`upload_file`/`handle_dialog` 与分页 `pageIdx` 隔离）及 Playwright MCP；Claude / Codex / Cursor / Gemini 四端全量支持 `SessionStart` + `PreCompact` / `PreCompress` + `Pre` + `Post` + `Stop` 门禁与 `context_anchor` 工作记忆锚点；Safe-Exec 拦截 `grep -r` 绕过，并支持 macOS Seatbelt / Linux Landlock OS 级沙箱。
- **可回溯、可验真**：每条决策写入 SHA-256 哈希链日志（可选 `agents-lean keygen` 启用 HMAC-SHA256 防伪签名），随时用 `agents-lean verify` 全量 Lean 4 重放并导出 HTML/Markdown 合规证书或锚定 Git Commit Trailer。

---

## 30 秒快速上手

```sh
# 1. 安装预编译二进制（~5.0 MB，零后台进程）
curl -fsSL https://raw.githubusercontent.com/elloray/agents.lean/main/scripts/install.sh | sh

# 2. 一条命令自动初始化 AGENTS.md + 发现真实 MCP 工具 + 包裹 MCP + 接入本机 Agent + Lean 4 审计
agents-lean setup --write           # 可加 --profile coding|browser|work|minimal，或 --user 扫描用户级 MCP

# 3. 检查体检状态（或用自然语言直接生成规则）
agents-lean doctor
agents-lean draft "调用 deploy_k8s 前必须先调用 helm_diff，禁止调用 slack_*，浏览器必须新开页面并在结束前关闭" --out AGENTS.md
# 也支持 LLM + 真实工具注入 + 最多 3 轮 Lean 4 报错自修复：
agents-lean draft --llm --provider ollama "复杂多领域规范..." --out AGENTS.md
```

<details>
<summary>展开查看：手动分步接入 stdio MCP / 远程 HTTP MCP / OS 沙箱 / 单独 IDE</summary>

```sh
agents-lean init --profile browser   # 或 coding | work | minimal
agents-lean inspect-tools            # 零参数扫描项目 + 用户级全部 MCP 配置并缓存真实工具 Schema
agents-lean wrap-mcp --write         # 加 --user 可包裹用户级配置（自动使用 --workspace .）
agents-lean check                    # Lean 4 静态审计 + 工具名匹配检查 + 实时反例预览
agents-lean presets                  # 查看全部内置预设
agents-lean setup-claude --write     # 或 setup-codex / setup-cursor / setup-gemini（可加 --portable）

# 本地 stdio MCP（自动注入 guard_status / guard_checklist，可选 --os-sandbox 隔离第三方 MCP）
agents-lean proxy --os-sandbox --workspace . -- npx -y chrome-devtools-mcp@latest

# 远程 Streamable HTTP / SSE MCP 反向代理（零依赖）
agents-lean proxy-http --listen 127.0.0.1:8787 \
  --upstream https://mcp.example.com/mcp --header "Authorization: Bearer $MCP_TOKEN"

# 单条命令 OS 级沙箱执行（macOS Seatbelt / Linux Landlock）
agents-lean exec --os-sandbox -- cargo test
```

</details>

---

## 通用协议语法（```` ```agent-protocol ````）

```markdown
```agent-protocol
presets:
  - coding/strict-pack            # 工作区沙箱 + 改前先读(新文件放行/World-Sync) + 推前先测 + 防死循环 + 爆炸半径 + 秘钥断网
  - coding/test-before-stop       # 义务门禁：改过代码未通过测试，禁止结束回合（$lifecycle:stop）
  - browser/strict-active-tab     # 真实 Chrome DevTools / Playwright MCP 页签隔离（含后台页签与显式 pageId 校验 + 结束关闭）
  - work/draft-before-send        # 发邮件/消息前先建草稿，每份草稿最多发一次
  - work/verifier-gate            # 改后须经 verify_quality(verdict="pass") 才能发布
  - work/spend-limit              # 累计花费上限（sum_of amount <= 10000，负数/缺参 fail-closed）

mode: enforce                     # observe 仅记录不拦截，方便首日零阻力试用
context_anchor: true              # 自动注入确定性 Lean 4 状态锚点对抗压缩失忆
safe_commands: ["cargo check", "cargo clippy"]
wait_approval_secs: 60            # 遇人工审批规则原地等待热放行

- id: approve-prod-drop
  before: drop_table
  require: $host:approve
  consume_once: true
  valid_for_secs: 300
  message: 删除数据表前必须获得 300 秒内有效的人工单次审批。

- id: close-opened-pages
  obligate: new_page
  fulfill: close_page
  where: earlier.out.pageId == fulfill.arg.pageId
  message: 结束任务前必须关闭所有由本会话打开的浏览器页面。
```
```

---

## SDK、控场与离线审计

### 零依赖 Python & TypeScript SDK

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
    send_email(draftId=draft["draftId"], to="ops@company.com")  # 第 2 次调用立即抛 ProtocolBlockedError
```

```ts
import { AgentsLean } from "./sdk/typescript/lean_agent_guard.ts";

const guard = new AgentsLean({ workspace: ".", session: "s1", agent: "deployer" });
const deploy = guard.wrapTool("deploy", async ({ env }: { env: string }) => ({ deployed: env }));
await deploy({ env: "staging" });
guard.close();
```

### 日常命令

```sh
agents-lean watch --session s1                               # 实时驾驶舱（y 审批 / t 测试通过 / c 解除循环 / d 去污 / s 状态）
agents-lean status --session s1                              # 查看 Lean 4 状态摘要
agents-lean sessions                                         # 列出所有会话（支持 s-<12hex> 直接回传无二次哈希）
agents-lean signal --session s1 approve                      # 注入可信宿主信号 $host:approve
agents-lean repl                                             # 交互式试跑任意领域规则（call / signal / stop / reset）
agents-lean simulate --trace scenario.json                   # 离线场景回归断言
agents-lean policy-diff --base old.md --head AGENTS.md       # CI 阻断规则与 mode/safe_commands/test_commands 弱化
agents-lean keygen                                           # 生成 0600 权限主机 HMAC-SHA256 签名密钥
agents-lean verify --all-sessions --require-sig              # SHA-256 链 + HMAC 签名 + Lean 4 全量重放验真
agents-lean report --all-sessions --format html --out cert.html
agents-lean anchor-git --session s1                          # 锚定到 Git Commit Trailer
agents-lean reset --session s1                               # 清空指定会话日志、快照与待审批状态
```

---

## 实测数据

| 验证项 | 结果 |
| :--- | :---: |
| Lean 4 形式化证明（`./scripts/verify-proofs.sh`） | **35 条核心协议定理 · 0 `sorryAx`**（19 jobs） |
| 真实 `chrome-devtools-mcp@1.17.0` 在线代理拦截 | **40 个工具自动发现 · 5 类越权操作全部硬拦截** |
| 多领域 Eval（[`evals/EVAL_RESULTS.md`](evals/EVAL_RESULTS.md)，15 任务） | **15 / 15 完成 · 0 / 18 违规漏放 · 15 / 15 离线重放通过** |
| 差分模糊测试（[`scripts/fuzz_differential.py`](scripts/fuzz_differential.py)） | **10,000 次 0 差异（3,577 checks/s）· 25 / 25 会话重放通过** |
| 热态 O(1) 单步延迟（[`benchmarks/RESULTS.zh-CN.md`](benchmarks/RESULTS.zh-CN.md)） | **4.85 – 8.55 ms p50**（含 `fsync` 落盘，1~500 步恒定） |
| 二进制体积 / 后台常驻 | **~5.0 MB 总计（2.3 MB 代理 + 2.7 MB 内核）· 0 后台进程** |

---

基于 [MIT License](LICENSE) 开源，欢迎提 Issue 与 PR。
