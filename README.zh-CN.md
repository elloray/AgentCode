# agents.lean

[English](README.md) · [使用手册](docs/manual.zh-CN.md) · [验收与边界](docs/acceptance.zh-CN.md) · [真实模型验收](docs/live-acceptance.zh-CN.md) · [L1 执行计划](docs/l1-plan.zh-CN.md) · [L1 证明与复现](docs/l1-proof.zh-CN.md)

用户定义领域工具、业务规则和 Meta 规则。Lean 4 在加载时检查规则集，在运行时根据已记录的事实判定下一次调用。Rust 代理负责宿主接入、输入投影、执行回执和审计。可接入 Coding、浏览器、WorkAgent 以及自定义 MCP 工具。

需要将权限限制落实到进程和受管资源时，参阅 [L1.6 至 L1.10 执行计划](docs/l1-deployment-plan.zh-CN.md)和[受管运行环境](docs/l1-runtime.zh-CN.md)。专用 macOS 发行包隔离 JavaScript Agent，检查实际文件、测试回执及本地 Git 引用。普通 CLI、IDE 和 SDK 的保证范围各自独立。

要运行实际客户端，参阅 [L1.11 至 L1.16 执行计划](docs/l1-managed-plan.zh-CN.md)和[受管工作区手册](docs/l1-managed.zh-CN.md)。[专用启动器](scripts/l1_workspace.py)可在 macOS 上接入本地 Codex App Server、Vim、Sublime Text 和 Xcode 的 clangd。VS Code 保留[适配器](sdk/vscode-managed/README.md)。保证范围限于受管实例和独占资源，原工作树及其他桌面会话保持原权限。

进一步限制写入权限时，使用 [L1.17 至 L1.22 执行计划](docs/l1-owner-plan.zh-CN.md)和[资源所有者手册](docs/l1-owner.zh-CN.md)中的 `owner-*` 入口。独立原生进程认证客户端，Lean 核对整页和回执，只有见证选中的页面才可见。[交接示例](examples/l1-owner/demo.sh)使用合成工程。两个部署等级都信任 macOS 和操作者账号。

[L1.23 至 L1.28 执行计划](docs/l1-external-plan.zh-CN.md)和[本机操作手册](docs/l1-external.zh-CN.md)介绍独立的 `authority-local` 入口。Codex、Vim 和 Sublime Text 只提交操作请求，Lean 与 Rust 分别核验原文，三份记录一致后才选中结果。审批与 Git 条件更新走独立入口。[合成示例](examples/l1-external/demo.sh)只使用新建的本地裸库。当前版本拒绝启用抗桌面失守等级。

## 从本仓库试用

```sh
bash scripts/build.sh
export PATH="$PWD/proxy/target/release:$PATH"
agents-lean check
agents-lean check --agents-md examples/review-policy.md
agents-lean simulate --agents-md examples/AGENTS.protocol.md --trace examples/trace.sample.json
```

只接受 `agent-protocol`。优先读取项目根目录 `AGENT-PROTOCOL.md`，没有独立文件时读取 `AGENTS.md`。两份文件都声明现行协议会报错。本仓库的 [独立规则](AGENT-PROTOCOL.md) 与受保护的人类说明分开维护。缺失、空白、重复字段、无效预设和其他版本均不能启用。`--agents-md` 可显式检查另一份文件。

## 自定义工具与 Meta 规则

下面定义一个外部归档动作。业务规则要求同一合同、同一版本的双人复核。Meta 规则要求每个外部工具都有同等约束。若只新增一个 `effect: external` 工具，`check` 和运行时加载都会拒绝这份配置，直到该工具也被覆盖。

```agent-protocol
mode: enforce
context_anchor: true

- tool: archive_contract
  version: 1
  effect: external
  inputs: [contractId, version]
  outputs: [receiptId]
  success: ok

- id: archive-after-review
  before: archive_contract
  require: $host:reviewed
  require_when: arg.verdict == "pass" and distinct(arg.author, arg.reviewer1, arg.reviewer2)
  where: earlier.arg.contractId == this.arg.contractId and earlier.arg.version == this.arg.version
  consume_once: true
  valid_for_secs: 300

- meta: review-every-external-action
  for_effect: external
  require_kind: requireSince
  evidence: $host:reviewed
  require_when: arg.verdict == "pass" and distinct(arg.author, arg.reviewer1, arg.reviewer2)
  where: earlier.arg.contractId == this.arg.contractId and earlier.arg.version == this.arg.version
  consume_once: true
  max_age_secs: 300
```

[完整示例](examples/review-policy.md) 还给出了 `clause` 原文、所需事实和可执行正反例。宿主负责核实复核人的身份、授权和版本，Lean 校验记录中的三个 ID 互异、范围、时效和一次性消费。声明 `tool` 后工具清单封闭。未知动作、缺少必填输入或来源不符会被拦截。执行后缺少成功证明或必需的回执字段时，保留预占并阻止下一次调用和结束。

第二个[自定义示例](examples/records-hold.md)演示按文档冻结、指定宿主解除和维护窗口。`forbidAfter` 的 `evidence` 必须覆盖每个触发来源，默认不允许解除。`workflow` 会检查从初态出发的可执行轨迹。用 `input_types`、`output_types` 和 `success_when` 声明字段类型与业务成功条件。可用 `agents-lean check --agents-md examples/records-hold.md` 本地校验。

## 接入新项目

在项目内审查 `AGENT-PROTOCOL.md`。`setup --codex` 可预览，`--write` 写入项目钩子并在项目外记录批准的规则和本机密钥。仅当信任本机生成的五个项目钩子时才选择 `--trust-guard-hooks`，日常调用时会重新检查文件和宿主。详见[首次接入、MCP 服务与真实对照](docs/first-use.zh-CN.md)。

```sh
agents-lean setup --codex --trust-guard-hooks --write
agents-lean task "核对项目的直接依赖"
agents-lean verify --require-sig --require-sealed
```

浏览器及 WorkAgent 可使用 `agents-lean setup --mcp-only --service FILE --write`，再用 `agents-lean task "目标"` 运行单个受审查的 MCP 服务。

- **Coding** 在修改已有文件前读取内容，改后由真实测试解除结束义务。只有一个活跃 IDE 任务时，SDK、MCP 和测试自动关联。并行任务请使用 `AGENT_GUARD_SESSION` 或 `--session`。
- **浏览器** 通过 `agents-lean proxy -- <MCP 命令>` 接入，代理在开页前自动发起受策略约束的列页。直接使用 SDK 可传入 `inventory` 函数，或显式列页。后台页先 `select_page`。只使用自己登记的 `pageId`，结束前逐一关闭。
- **WorkAgent** [Python](sdk/python/README.md) 正常退出上下文会执行 Stop，[TypeScript](sdk/typescript/README.md) 用 `await guard.finish()`。`close()` 只断开连接。`work/verifier-gate` 要求复核和发布提供相同的 `doc`、`version`。
- **规则变更** `draft` 对无法映射的条款输出 `UNMAPPED` 并拒绝写入。`policy-diff --base base.md --head candidate.md` 拦截已知放宽，无法确定的变更交给人工复核。`check` 检查已声明的规则和样例。
- **审计** `verify --replay-only` 可调查未完成的任务。`--require-sig` 默认要求签名和完成状态，`--require-complete` 可独立使用。签名日志绑定内核、代理和协议。更换构建后另开会话。`--replay-only --compare-engine` 只用于跨构建诊断。观察、模拟和跨构建比较均不能取得严格完成凭据。

用 `check --json` 核对规则、Meta、工具和源文件摘要。用 `verify --require-sealed --expect-head "$HEAD_AT_STOP" --expect-document "$DOCUMENT_AT_START"` 比对独立留存的任务凭据。

## 验证

使用已登录的 Codex、真实 docs.rs 和已有实验归档运行 [正常任务和越界挑战](docs/live-acceptance.zh-CN.md)。设置 `CODEX_BIN`、`CHROME_MCP_JS` 后，将归档目录传给 `--archives`。每次使用独立私有目录，生成并本地归档真实 Excel 交接表。

```sh
bash scripts/acceptance.sh --live --mode both --daily --archives "$ARCHIVE_A" "$ARCHIVE_B"
```

本地回归另行运行。

```sh
bash scripts/acceptance.sh
bash scripts/acceptance.sh --full
```

设置 `CODEX_BIN` 和 `CHROME_MCP_JS` 后可运行真实 Codex 和 Chrome 用例。未提供时会明确跳过。测试使用临时工作区、本地模型响应、SQLite 和本地发件箱，不向外发送邮件。

`checkFast_eq_allowed` 证明可表达的规则在无预占时，快速判定与历史参考语义等价。Meta 证明针对已声明的工具清单。完整保证还依赖宿主准确采集事实、强制经过代理、隔离签发权限并保护日志。没有接入的工具、未经核实的事实、自然语言遗漏或可任意修改宿主的主体均超出该证明的范围。
