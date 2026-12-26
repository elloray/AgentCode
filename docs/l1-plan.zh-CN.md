# L1 数学证明与生产接入执行计划

后续执行计划见 [L1.6 至 L1.10 权限与部署验证](l1-deployment-plan.zh-CN.md)和 [L1.11 至 L1.16 受管工作区](l1-managed-plan.zh-CN.md)。[Codex 与编辑器接入手册](l1-managed.zh-CN.md)提供实机步骤。

[L1.17 至 L1.22 执行计划](l1-owner-plan.zh-CN.md)继续缩小资源所有者、实际执行程序与系统的可信边界。[资源所有者手册](l1-owner.zh-CN.md)提供隔离启动、恢复与实测证明的独立复核步骤。

[L1.23 至 L1.28 执行计划](l1-external-plan.zh-CN.md)继续收紧数据入口、持久决定、机器指令和接收端。[本机操作手册](l1-external.zh-CN.md)说明两路裁决、受管应用、独立验收与未放行的抗桌面失守等级。

开始于 2026 年 12 月 25 日。开发基线为 `9fafa13` 加开始时的本地工作树。保留已有工作，不改受保护的策略、工作流、迁移或锁文件。

[数学命题、复现示例和可信边界](l1-proof.zh-CN.md) · [Lean 总定理](../kernel/AgentGuard/L1/Closed.lean) · [宿主测试](../scripts/l1_acceptance.py)

## 交付命题

对已确认的形式化策略，任意可达执行前缀中，每一项受控派发都满足派发前的独立规则语义。没有回执的派发也必须受此约束。正常结束须满足相应的门禁。是否最终完成业务任务另列，不作为 L1 前提。

先证明判定的充要条件，再证明执行器、宿主记录与判定间的联系。将实际 I/O、事实签发、时钟、持久化和编译工具链的信任假设逐项列明。记录哪些入口拥有派发权，哪些只能接收外部宿主报告。禁止把模拟、观察或事后回放结果当成真实派发证明。

## 分项计划

| 进度 | 工作项 | 交付物与验收标准 |
| --- | --- | --- |
| 证明通过 | L1.1 独立语义 | 在 Lean 为六类规则定义命题语义，证明快速判定与任意历史的语义等价。单独为项目九项约束给出按事件解释的断言和等价证明。 |
| 证明通过 | L1.2 执行不变量 | 建立可执行的预占、派发、回执、不确定、核实、释放、恢复和结束状态机。对任意前缀证明派发合规、授权单次使用、缓存等于重放、未知结果不能释放。 |
| 证明与接入通过 | L1.3 宿主接入 | 将生产请求和回执接入同一 Lean 迁移函数。证明可执行宿主模型到抽象状态的对应，明确真实宿主承担的精确义务。拒绝伪造或不匹配的身份、通道和参数。 |
| 专项与全量验收通过 | L1.4 真实派发与恢复 | 对受控派发串行化，派发前复核时间与状态。未确认结果须阻塞，按原票据核实。验证竞争、过期、错绑、断线、重启和重复提交。 |
| 独立证明通过 | L1.5 策略与证明交付 | 核验编译输入与展开结果的对应，固定已审查策略、执行身份和记录范围。给出可重建的证明清单、公理检查、正反例、接入说明与可信边界。 |
| 证明与接口测试通过 | 独立接口 | 只提供最小只读状态及版本标识。内核不加载 L2 到 L5 的运行模块，扩展不持有派发、签发、改写策略或修改历史的能力。保留项目已有的加载检查。 |

## 证明和验证入口

| 工作项 | 源码 | 直接验收 |
| --- | --- | --- |
| L1.1 | [命题语义](../kernel/AgentGuard/L1/Semantics.lean) · [判定等价](../kernel/AgentGuard/L1/Equivalence.lean) · [九项断言](../kernel/AgentGuard/L1/Workspace/Intent.lean) | 任意历史的 `fast_iff_meaning` 与 `workspace_iff` |
| L1.2 | [状态迁移](../kernel/AgentGuard/L1/Machine.lean) · [派发和回执](../kernel/AgentGuard/L1/Ledger.lean) | `invariant`、`ticket_once`、`balance`、`chronological`、`settled` |
| L1.3 | [驱动器](../kernel/AgentGuard/L1/Driver.lean) · [原始日志](../kernel/AgentGuard/L1/Audit.lean) · [原始行的直接解释](../kernel/AgentGuard/L1/Trail.lean) | `durable_refines`、`session_dispatch`、`every_record`，真实 I/O 的前提见证明说明 |
| L1.4 | [代理桥接](../proxy/src/l1.rs) · [专项验收](../scripts/l1_acceptance.py) | 竞争、重启、未结回执、审批、时限、签名、作用域和真实适配器 |
| L1.5 | [策略](../kernel/AgentGuard/L1/Policy.lean) · [封存检查](../kernel/AgentGuard/L1/Seal.lean) · [总定理](../kernel/AgentGuard/L1/Closed.lean) · [独立导出](../scripts/verify_l1.py) | `validated_iff`、`certified_log`、`workspace_all`、`workspace_history`、`sealed_log`、`workspace_seal` 与三个检查器 |
| 独立接口 | [数据结构](../kernel/AgentGuard/L1/Interface.lean) · [只读查询](../kernel/AgentGuard/L1/View.lean) | `read_only`、`no_authority`、`no_payload` 与精确字段白名单 |

## 验收路径

1. 在隔离副本留存工作区原始状态，记录变更和实测环境。先运行既有证明与测试，区分既有失败和本次回归。
2. 按上述依赖顺序接入 Lean 和 Rust。每步检查有意义的放行路径及其对应拒绝路径，避免以拒绝全部操作满足安全命题。
3. 执行 `bash scripts/verify-proofs.sh`，核对公开定理及其传递公理。独立重放导出的证明。运行真实本地协议服务、SDK、受控工具和故障恢复测试。
4. 执行 `bash scripts/acceptance.sh` 的项目回归，记录宿主依赖、未执行项和原因。验证归档解压与重建。交付结论区分机器证明、可复现实测和外部假设。

## 本轮复核记录

- 在原工作树快照上先核对了 50 个协议定理、22 个范围检查和 62 项 Rust 测试。开发期间保留了同一工作树中其他正在进行的更改。计数反映被测版本，不能用于归因。
- 本轮 [封存总定理](../kernel/AgentGuard/L1/Closed.lean) 为 `AgentGuard.L1.Closed.workspace_seal`。共导出 307 个公开定理入口，包括 232 个 L1 定理、51 个协议定理和 24 个范围检查。三个检查器都接受同一份导出物。入口数不等于独立规则数。没有引入额外公理。
- 本次 `proofs.ndjson` 的 SHA-256 为 `0e406806b8b60cfd50a643b8be6e6366af41a9ec351e833bd3228ac13575bd24`。只适用于本次导出。请将摘要与受信源码一同独立保管。
- [验证指令](l1-proof.zh-CN.md#独立验证)覆盖源码构建、证明导出与重放、真实本地工具派发、断线恢复及拒绝反例。全量运行使用 `bash scripts/acceptance.sh --full`。Codex 使用本机程序与本地模拟模型回复。未向在线模型提交项目内容。
- 对会话级保证，首次操作前固定引用。验收时用 `verify --require-sealed --l1-reference workspace --expect-head <独立留存的日志头>`。宿主签名、时间、外部效果和未绕过入口的前提见[可信边界](l1-proof.zh-CN.md#可信边界与只读扩展)。

## 明确排除的范围

本次不实现新的业务可达性搜索、后果分类、规划器或业务目标验收。不会自动合并、发布、安装或向外部服务提交内容。
