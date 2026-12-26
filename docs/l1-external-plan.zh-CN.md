# L1.23 至 L1.28 执行计划与验收

[上一阶段](l1-owner-plan.zh-CN.md) · [本机运行与恢复](l1-external.zh-CN.md) · [Lean 入口](../kernel/AgentGuard/L1/External/Bundle.lean) · [分项前提](../scripts/l1_external/contract.json) · [验收程序](../scripts/l1_external_acceptance.py)

基线为 `67b217b`。本轮只推进 L1。目标是让受管 Agent 即使提交错误、恶意或过时的提案，也只能通过已经形式化的状态转换推进受保护资源。允许拒绝和停止。证明不承诺每个任务都能完成。

**部署决策**　只接受 `authority-local`。桌面管理员与当前平台可以控制同机的进程、文件和时钟，因此本机缺少抗桌面失守所需的独立根。`host-compromised` 在 CLI、发行包检查和 Lean 准入中都被拒绝。多进程、两块卷、两种编译语言和本机自报的凭证都不能更改这个决定。没有远端写入或自动降级。

## 先做权限、状态和两路检查

| 阶段 | 项目内实现与验收依据 | 尚需外部建立的事实 |
| --- | --- | --- |
| **L1.23　控制权限** | [控制关系](../kernel/AgentGuard/L1/External/Control.lean)和[准入](../kernel/AgentGuard/L1/External/Admission.lean)检查 30 条必要关系、未知角色、重复、缺边、危险转交与错误等级。[数据入口](../scripts/l1_external/guard.py)在处理输入前核对继承描述符、两个独立子进程映像，收回启动、网络、Git 和管理记录权限。[记录类型证明](../kernel/AgentGuard/L1/External/SessionPort.lean)约束可接受的新增记录。 | 要证明真实部署满足 `Coverage`，必须清点每个实际控制根及随时间发生的转交。尤其包括同步、CI、后台自动化、备份、运维、恢复、固件更新和接收端管理员。 |
| **L1.24　独占登记与换代** | [登记](../kernel/AgentGuard/L1/External/Registry.lean)、[中断模型](../kernel/AgentGuard/L1/External/Journal.lean)和[三份日志](../scripts/l1_external/journal.py)共同约束递增代际、同一位置、一次回复和恢复前缀。操作重放、并发撤销、断开连接、记录截断、只剩一份新记录、全部回退与独立检查点都要测。 | 独占锁、持久写、文件身份和读取必须可信。至少保留一份不可倒退的完整记录或独立保存的新检查点。缺失副本时本机冻结，不从单份记录自动修复。 |
| **L1.25　相同原文的两路裁决** | [冻结输入](../kernel/AgentGuard/L1/External/Protocol.lean)包含旧页、候选、连接、原始请求、观测、指令与回复。[Lean A](../kernel/ExternalMain.lean)与[Rust B](../proxy/src/bin/authority_vote/main.rs)通过各自管道返回带来源前缀的原文。B 从初始状态独立重放。两票均须与冻结字节相同。重新打开时再次判定历史选择和发布。测试包含单路错误批准、缺票、换票、错位、旧连接、伪造回复和两份一致的错误记录。 | 每笔至少一条检查链对该记录实现正确语义。跨时间不分叉还需要每槽持续不双投的持久见证。共享操作系统和编译依赖仍可同时影响两端。 |

## 再做实际执行、接收端与分级验收

| 阶段 | 项目内实现与验收依据 | 尚需外部建立的事实 |
| --- | --- | --- |
| **L1.26　最小执行片段** | [Permit](../kernel/AgentGuard/L1/External/Permit.lean)在明确的 AArch64 子集上证明 11 条指令、44 字节的返回条件和寄存器影响。[本机执行](../scripts/l1_external/selector.py)核对 Lean 发出的字节、独立汇编、整个动态库、加载后的代码和返回值。[步骤顺序](../kernel/AgentGuard/L1/External/Program.lean)与[执行精化](../kernel/AgentGuard/L1/External/DeviceStep.lean)覆盖前缀失败、先消费后发送和所有可见对象。 | 仍信任 ABI、加载、寄存器来源、指令模型、控制流和持久 I/O。编译器可以给出任意候选，但选择器只接受指定映像。整套 Lean、Rust、Python、Git 及其运行库尚无机器码级等价证明。 |
| **L1.27　测试、审批和发布** | 只支持显式文本断言。每次测试绑定登记、策略、工具、依赖、完整文件版本、随机挑战和全部用例。[发布判定](../kernel/AgentGuard/L1/External/PublicationGate.lean)与[一次性接收](../kernel/AgentGuard/L1/External/ReceiverStep.lean)约束精确候选、批准、旧引用和两次时间读取。[接收实现](../scripts/l1_external/receiver.py)在新建的本地 SHA-256 裸库中核对树和提交，先占用批准，再条件更新固定引用。 | 需要可信的审批入口、真实旧引用、发令时钟、独占 Git 接收端和完整对象读取。时效检查截止于发令时，Git 引用操作自身不检查时钟。 |
| **L1.28　验收与拒绝越级** | [验收报告](../scripts/l1_external_acceptance.py)绑定构建、证明、测试程序和各项结果。[实测证明](../scripts/l1_external_proof.py)只从固定合成样本构造数据，按原始字节核对四次交互和发布凭证。更改报告、改写证据、虚构高等级或缺少前提均不放行。 | **独立设备验收未完成。** 必须有桌面失守后仍可信的保管、签发、显示和观察渠道。只有独立接收端能实施真实效果。真实掉电、设备撤销、备份还原、网络分区、失联重连与旧设备复活仍待实机验证。 |

## 数学结论如何对应运行

1. **权限投影**　若真实控制根和每一步控制转交都被覆盖，`Control.protected_asset` 排除桌面获得关键能力，`Control.surviving_voter` 给出仍独立的一端。已声明图能被检查，图外能力不存在需要外部证据。
2. **选中一页**　`Protocol.voted` 将原文判定接到已有的 `Owner.Machine.cas`。`Refinement.durable_selection` 结合确认的写入前缀、投票来源和选择器返回，推出输入、指令和新状态的一致性。[表示关系](../kernel/AgentGuard/L1/External/Refinement.lean)明确区分磁盘观测与抽象状态。
3. **任意长运行**　`DeviceStep.every_object` 对每个可见对象给出同键前身。若内容或版本发生变化，则该键可写、版本恰增一，并存在先读、交付读结果、再改的严格顺序。这些事件在同一代际的连续连接内。`DeviceStep.protectedKey` 保持受保护对象及大小写唯一性。`Registry.durable_and_bounded` 限制预算。
4. **生效与未知**　`SessionPort.administration_retained` 说明在已有前缀不可改、只能创建数据记录且记录被正确解码的条件下，任意数据追加都保持管理记录。`ReceiverStep.issued` 把发令接到指定审批、测试过的对象、匹配的旧引用和有效时间窗。占用之后即使结果未知也不能再发一次。
5. **非空与反例**　[可执行合法样本](../kernel/AgentGuard/L1/External/Native.lean)证明允许真实变化并能撤销。[故障样本](../kernel/AgentGuard/L1/External/Witnesses.lean)和 `Journal.whole_restore` 说明为何单次正确不代表长期不分叉、全体回退无法仅靠自身识别、存在旁路写口就无法推出完整中介。

上述命题以已定义的对象、测试和效果为边界。`AGENT-PROTOCOL.md` 的固定版本和显式导入清单确定本通道的语义。自然语言规则是否完整表达人的意图、任务最终是否成功，以及机器所有其他进程的行为，都不在该量词范围内。

## 交付与复核清单

- [x] 将 L1.23 至 L1.25 纳入 Lean 根清单、独立发行包与本机回归。故障后拒绝复用旧票或旧连接。
- [x] [真实受保护文件验收](../examples/l1-external/protected.py)只读导入协议、规则、锁文件和 CI 工作流。实际 Vim 的 17 次违规请求与 3 次保护空位登记均被拒绝，9 次合法操作通过。原始字节未变。
- [x] 将 L1.26 的选择器和步骤表接到实际数据路径，核对最终映像、运行时字节和行为。
- [x] 接入 L1.27 本地接收端，实测过期、错库、错误对象、竞争更新、中断、回执丢失和禁止再次执行。
- [x] 实现 L1.28 的本机验收和独立复核入口。缺少外部环境时保持 `hostCompromise=false`、`verifiedExecutable=false`、`remotePublication=false`。
- [ ] 取得独立环境与真实权限清单。移除桌面、桌面管理员和等效代理对权威资源、发布密钥、恢复入口、第二检查链和接收端的控制。
- [ ] 在机外完成启动映像、不可回退状态、独立显示与签发、故障恢复、发布和接收端巡检。更新前提与证据格式并另行证明准入。当前二进制没有启用该等级的开关。

本轮不修改 L2 至 L5。新增能力应另设验证入口，不能从低等级的测试报告推导高等级许可。
