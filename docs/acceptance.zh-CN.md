# AgentCode 本地回归与宿主集成记录

本文记录早期离线基线。真实模型、线上文档和实际工作簿的验收请用 [独立的 --live 入口](live-acceptance.zh-CN.md)。两组结果分别统计。

本轮基线为 `9fafa13`。以下数据来自 2026 年 12 月 25 日 Apple M4 的本地运行。正式判定范围是声明的规则、宿主提交的事实和已接管的操作。样例结果不能外推为所有工作环境的误拦率或覆盖率。

## 复现

```sh
bash scripts/acceptance.sh
export CODEX_BIN=/absolute/path/to/codex
export CHROME_MCP_JS=/absolute/path/to/chrome-devtools-mcp.js
bash scripts/acceptance.sh --full
```

基础命令会标明未提供的宿主。完整命令要求两项本机依赖，任意一项跳过都会失败。每轮结果写入新的 `proxy/target/acceptance.*`，包括工作流逐项结果和计时、模拟评测、差分检查与基准。签名材料在隔离目录生成，分享时只带日志和报告。

当前 `bash scripts/acceptance.sh` 会另行测试 L1 专用内核。macOS 上的 `--full` 会再从受审源码构建独立的 [L1 受管发行包](l1-runtime.zh-CN.md)，复核两份证明导出，并在真实受限工作进程及私有 Git 接收端上执行故障验证。[样本证明](l1-runtime.zh-CN.md#真实样本的独立证明)另行核对实际文件、Git 内容和独立回放的每条回复。这些结果与下面的早期基线分开计数。

## 真实宿主与本地业务路径

| 范围 | 已执行 | 本轮观测 |
| --- | --- | --- |
| Coding | 真实 Codex CLI、隔离主目录和本地响应服务。先发现宿主信任状态，再实际执行读、补丁、单测和 Stop。 | 拦截 1 次盲写，读后改动 1 个真实文件。Stop 拒绝后运行测试并重试成功。耗时 1154.14 ms。 |
| 常用命令 | 生成钩子并以真实子进程执行 12 条常见命令，含 `node --version` 和 `python3 -m unittest`。 | 接入 29.19 ms，命令含前后钩子中位耗时 59.14 ms。无意外拦截。编辑前的失败测试未取得凭据。 |
| Chrome | DevTools MCP 1.17.0，文本与结构化回执分别测前台和后台。两轮以开页为首个业务请求，代理自动列页。 | 4 轮均点击本地按钮并读到 Saved，关页后签名回放。每轮对 38 个上游工具中要求 pageId 的 36 个逐一做外来页预检，全部拒绝。真实执行的是开页、选页、快照、点击、关页等子集。 |
| WorkAgent | SQLite 保存两名负责人的审批和唯一归档，邮件对象写入本地发件箱。 | 归档 1 次，入队 1 次，外发 0 次。归档流程 250.37 ms，发件流程 669.42 ms。 |
| 自定义冻结 | [按文档冻结及维护窗口](../examples/records-hold.md)通过工具契约、两条 Meta 与正反样例控制本地 SQLite 写入。 | 发布 B 和已正确解冻的 A，拦截 3 次，包含错对象解除及维护状态。耗时 288.93 ms。 |
| HTTP 与 SSE | 本地反向代理真实写入接收记录，另测标准输入输出到 HTTP 的转发及页签自动列页。 | JSON 与 SSE 各成功 1 次。错误请求 ID 保持未决，后续写入禁止。独立补交测试只有一次上游派发。 |

本机没有调用线上模型或企业办公服务。浏览器实测使用隔离 Chrome 和本地数据页。Playwright、Claude、Cursor、Gemini 采用受控回执或钩子输入。Codex 工具调用由本地响应服务提供，实际执行由 Codex CLI 完成。

## 验收数字

- `scripts/verify-proofs.sh` 检查 47 个内核定理和 20 个 Lean 回归命题的传递公理，无 `sorryAx`。Rust 测试 59 项、Python SDK 7 项和 TypeScript 运行测试通过。`cargo fmt --check` 已列为验收步骤。
- [复核回归](../scripts/review_regression.py)共 18 组参数化测试，[工作流](../scripts/workflow_acceptance.py)共 16 组，无跳过。默认差分检查 10,000 次，25 个随机会话回放。另用 `python3 scripts/fuzz_differential.py --policies 1000 --steps 100 --sessions 100 --seed 134297` 完成 100,000 次差分检查和 100 个会话回放，差异为零。
- [脚本评测](../evals/EVAL_RESULTS.md)完成 15/15 项，拦截 18 次，实际重试通过 15 次。[长程基准](../benchmarks/RESULTS.zh-CN.md)拦截 208/208 次，其中 156 次重试成功，52 次放弃请求或避免重复发送。每步 4 次预检或提交，500 个每步均值的中位数为 17.13 ms/操作，20 次冷启动 p50 为 46.63 ms，离线回放耗时 4773.70 ms。原始计时在 `benchmark.json` 中。

## 反例到回归

| 报告中的缺口 | 当前检查 |
| --- | --- |
| P0 配置缺失、空白、旧格式、重名字段、错误预设、转义与行尾注释 | `Workflow.test_config`、`test_current_policy_and_isolated_logs`、`test_coding`，双来源冲突直接拒绝。 |
| P0 未接管动作、盲写、伪造测试、审批越权 | `test_projection`、`test_verified_test_provenance`、`test_codex_inventory`、`test_meta` 和 `test_work`。 |
| P0 外来页、漏管工具、后台误认、缺少 ID 和关闭义务 | `test_chrome`、`test_page_inventory`、`test_audit_and_recovery` 以及 [ScopeChecks](../kernel/ScopeChecks.lean)。 |
| P0 业务失败、错误版本和重复派发 | `test_work`、`test_http_and_sse`、`test_unknown_dispatch_and_contract_identity` 及两个 SDK 的测试。 |
| P1 两人复核、起草人回避、条款遗漏、删除禁止项 | [自定义示例](../examples/review-policy.md)、`test_meta`、`test_draft_and_diff`。无法表达的自然语言留给策略作者，不生成貌似可用的弱规则。 |
| P1 同任务绑定、签名但未完成、观察与模拟隔离 | `test_coding`、`test_audit_and_recovery`、`test_current_policy_and_isolated_logs`，Python 正常退出执行 Stop。 |
| P2 真实接入与日常操作 | [工作流脚本](../scripts/workflow_acceptance.py) 使用带空格、中文及单引号的临时路径。实际宿主信任与文件配置分别检查。 |

## 本次复核新增回归

| 范围 | 用例与判定 |
| --- | --- |
| P0 Meta 证明强度 | `test_forbid_meta_covers_triggers_and_restricts_clears` 与 `test_workflow_meta_needs_an_executable_history` 拒绝同名或通配解除、触发缺项、错误谓词、断图、顺序遮蔽及禁止入口。`test_custom_hold_and_workflow` 验证正确解除与错误解除。 |
| P0 参数与浏览器 | `test_argv_evidence_identifies_exactly_the_read_file` 对照相似文件。`test_stable_id_and_inventory_receipts`、`test_playwright_indices_are_not_chrome_ids` 及两种 MCP 传输测试核对增量、并发、关闭、重复 ID 和真实来源。 |
| P1 补丁与引擎 | `test_patch_receipts_bind_to_every_postimage` 覆盖纯文本、结构化、错误文件、无改动、部分成功与多文件。`test_signed_sessions_pin_the_launched_engine` 构建第二个真实 Lean 内核并分开验证严格回放和跨构建诊断。 |
| P2 契约、状态与计数 | 对四种钩子、CLI 和常驻状态、布尔判定、整数范围、中英文模板、空分母、等长等时间替换、跨适配器取消和只补交不重派分别回归。 |

## 保证边界

- Lean 的 `checkFast_eq_allowed` 给出无待处理调用时快速判定与历史语义的等价性。`pending_blocks_stop` 限制有预占时的结束。`effect_requires_witness` 保证声明分组的每个工具在展开后都有相应规则。`covered_clause_decisions` 和 `covered_clause_facts` 校验已声明样例和事实。参见 [内核](../kernel/AgentGuard/Protocol.lean)。
- 版本号标识本地契约。接入方需要核实服务端身份、权限、实际工具版本和事实来源，按需固定 `source`。规则不自动证明服务或自然语言的真实性。将代理作为唯一具备实际操作权限的入口。原始凭据、直接工具、测试签发权、日志和策略写权限应由受信任的进程隔离。能任意修改宿主或读取签名材料的主体不在保证范围内。
- `status --json` 的 `pending` 列出需核实的调用。在原适配器使用原工具、输入、代理身份及 `toolUseId` 补交。已签名强制会话中的 MCP 结果可由受信任操作员按[手册](manual.zh-CN.md)核实后补交。只在确定未派发时释放预占。无法确认的结果会保留阻塞。签名和重放验证已记录事件，无法证明宿主之外没有动作。若需检测整体截断须独立保存可信日志头。
- 属于模拟的基准和评测独立记录。场景生成器和修复均为脚本。不能把它们当成模型行为统计或真实工作流完成证明。
