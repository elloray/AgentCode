# L1.6 至 L1.10 执行计划

开始于 2026 年 12 月 25 日。基线为 `9fafa13` 及开始时工作树的本地修改。前置工作见 [L1.1 至 L1.5](l1-plan.zh-CN.md)。本轮只处理 L1，保留原只读接口。

本页保留这一阶段的验收数据。最新阶段见 [L1.11 至 L1.16 执行计划](l1-managed-plan.zh-CN.md)及[受管工作区手册](l1-managed.zh-CN.md)。

## 目标命题

任给受限进程的任意策略、输入和运行长度，对任意可达前缀，发生在受管资源上的每次可见变化都有唯一对应的合法授权。包括恶意请求、伪造宿主消息、并发、重放、断线和进程被杀的情况。逐次在**效果发生前**判定。拒绝、未知和正常结束分开处理。保存可以复查的实现、证明和部署证据。

将证明分成三个问题。哪些行为在策略下合法，哪些操作在指定执行系统中实际可达，生产中的哪个机制使这些前提成立。最后一项要逐项说明实际验证了什么以及仍依赖什么。禁止从日志合规直接推出没有隐藏操作。

## 按依赖顺序实施

| 阶段 | 交付与验收 |
| --- | --- |
| L1.6 权限闭包 | 定义对象身份、直接权限和可转授权限。证明可执行检查与不可达的等价关系。证明额外直写能力导致不可能获得精化证书。保留正例和最小反例。 |
| L1.7 独占执行 | 将文件、测试、发布、网络和审批拆成有类型的入口。通过单独的真实受限进程验证访问边界。无隔离时拒绝启动。必须有实际读、写、测试和结束的成功用例。 |
| L1.8 强绑定与恢复 | 将操作绑定到部署、会话、连接、当前版本、完整内容与前一状态。验证同一资源的争用、断线、重复、陈旧请求、同时回退检测的条件以及不确定结果的封锁。 |
| L1.9 实现精化 | 对执行中实际调用的 Lean 函数证明任意前缀、逐项授权与效果对应。验证宿主观察与精化关系，单列编译及物理 I/O 假设。用逐字段替换和真实拒绝用例验证宿主。 |
| L1.10 部署核验 | 隔离重建，固定策略、证明清单、程序、启动选项和平台。检查独立保存的引用，拒绝错配和降级。导出证明并独立重放，执行全量回归及开发包恢复验证。 |

## 实现位置与判据

同一条证明分三部分复核。先看 [九条规则的数学表达](../kernel/AgentGuard/L1/Workspace/Intent.lean)，再看[权限能否传到不可信进程](../kernel/AgentGuard/L1/Mediation/Authority.lean)，最后从[实际观察到的文件差异](../kernel/AgentGuard/L1/Runtime/Resources.lean)反推出执行许可。可直接运行的命令见[受管环境操作说明](l1-runtime.zh-CN.md#从源码复现)。

| 项目 | 机器检查的证明 | 实现和现场验收 |
| --- | --- | --- |
| L1.6 | [`check_iff`](../kernel/AgentGuard/L1/Mediation/Authority.lean)、[`certificate_iff`](../kernel/AgentGuard/L1/Runtime/HostProof.lean)、[`no_path_alias`](../kernel/AgentGuard/L1/Runtime/Names.lean) | 逐项撤销文件、网络、Git、控制台、继承句柄、进程、可信头的隔离证据。每项缺失都拒绝启动。另测冲突名称、父目录、链接和保护文件。 |
| L1.7 | [`credit_origin`、`no_guest_force`](../kernel/AgentGuard/L1/Runtime/Supervisor.lean)将强制更新次数限制在真实控制台通道的审批数内 | [工作进程](../proxy/worker/isolated.c)先核对句柄并隔离，再接收程序。[监管程序](../proxy/src/deployment/process.rs)向两个进程分发不同的私有管道。拒绝伪造宿主操作、扩大参数、超时后继续。 |
| L1.8 | [`unique_effects`、`reconnect_needs_read`、`no_rollback`](../kernel/AgentGuard/L1/Runtime/Recovery.lean)、[`ambiguous_crash`](../kernel/AgentGuard/L1/Runtime/HostProof.lean) | [账本和恢复器](../proxy/src/deployment/ledger.rs)串行化资源与可信头。四个竞争进程最多一个成功。本地 Git 引用已更新但尚未记账时杀进程，验证恢复拒绝重发。 |
| L1.9 | [`serialized_dispatch`、`serialized_receipt`](../kernel/AgentGuard/L1/Runtime/Wire.lean)、[`rust_injective`、`commit_exact`](../kernel/AgentGuard/L1/Runtime/Program.lean)、[`all_signals`](../kernel/AgentGuard/L1/Runtime/Supervisor.lean) | [Lean 专用入口](../kernel/L1Main.lean)实际执行证明过的函数。逐字节比对[生成的 Rust 事务顺序](../proxy/src/deployment/ledger/program.rs)。[物理操作](../proxy/src/deployment/ledger/transaction.rs)由独立预期值、回读与故障测试约束。**仍以原语符合模型为前提**。 |
| L1.10 | [`exact_installation`、`changed_artifact`](../kernel/AgentGuard/L1/Runtime/Installation.lean)和[`measured_boot`](../kernel/AgentGuard/L1/Runtime/Wire.lean) | [构建与启动器](../scripts/l1_deploy.py)校验外部保管的发行摘要、源码、实际平台、程序和两份证明导出。[运行中身份](../proxy/src/deployment/release.rs)在启动后再核对。 |

## 如何判读数学结论

将一次成功启动解释为固定的设置 `b` 和权限检查报告 `r`。对任意有限信号序列 `xs`，取 `s = Supervisor.execute b xs`。下一次信号产生的状态为 `t`。若资产观测发生变化，即文件、读结果、HTTPS 派发或 Git 引用变化，则下式必须成立。

```text
Δ(s.device, t.device)
  ⇒ 存在唯一的待执行操作 f
     grant(b, s.current, f) = some(t.current)
     f.base 未在既往操作中使用
     t.trace = s.trace ++ [f]
     t.device = physical(s.device, f)
     t.volume = backend(s.volume, f.source)
     Permitted(此前历史, f 对应的实际调用)
```

这个蕴含关系在操作生效时成立，不要求随后成功记账。归纳步骤包括任意顺序的信号、无效消息、重复确认、失去连接和未完成事务。并发的实际运行依赖同一组排他锁把写者排成这个模型中的顺序。控制台与 Agent 通道的归属由宿主提供。有限探针无法证明操作系统没有遗漏的权限通道。

[具体正反例](../kernel/AgentGuard/L1/Runtime/Witness.lean)使用合成启动报文。先拒绝盲写，再读、改、拒绝过早发布与停止、确认测试、更新 `main` 并正常结束。保留前面的操作、去掉测试回执时，对任意后缀均保持冻结。这里使用内核归约验证具体命题，机器上的实际启动和停止另行测试。

## 复验顺序

1. 在可信副本运行 `bash scripts/verify-proofs.sh`。对照 [部署说明](l1-runtime.zh-CN.md)，把发行包构建到仓库之外，独立保留 `build` 和每次会话返回的 `head`。
2. 核对完整证明与专用运行通道的两份独立导出。检查 [内核测试](../scripts/l1_kernel_acceptance.py) 的逐次响应及 [部署测试](../scripts/l1_runtime_acceptance.py) 的真实文件和 Git 引用。后者默认不访问外部站点。
3. 从新的受管目录执行[示例程序](../examples/l1-runtime/agent.js)，核对 `revision = 5`、`spent = 3`、`stopped = true` 和导出内容。随后执行 `bash scripts/acceptance.sh --full`。原有 Codex 和浏览器工作流是兼容性回归。
4. 将发布所用源码、原始结果、变更、运行工具、摘要和复现步骤一起归档。在另一目录实际解包，验证清单、从补丁恢复源码、重建与重放证明，再运行部署验收。

## 本轮实测与交付

实测环境为 Apple M4、macOS 27.0.1（26A434）、Lean 4.37.1、Rust 1.93.1 和 Xcode 27.3。这里的发行标识适用于本轮受审源码及该平台。不同版本须重新构建、独立验收并由操作者重新确认引用。

| 验收项 | 结果与解释 |
| --- | --- |
| 通用证明 | 共 568 个公开定理入口，其中运行通道 118 个。两份导出均经 Nanoda、Lean 内核及 Lean4Lean 检查。传递公理只用 `Classical.choice`、`propext` 和 `Quot.sound`。完整导出的旧兼容协议仍有不透明定义，专用通道单独核对依赖。 |
| 内核及真实部署 | 内核 14 组、部署 21 组。内核对照覆盖 32 个会话和 9,782 条回复。额外 11 个源码、证明和事务替换案例均拒绝。 |
| 故障及竞争 | Git 引用已可见而账本还未落盘时中断进程，额外 10 轮均保留 `pending` 并拒绝再次执行。四个写者竞争同一旧头，额外 10 轮均只有一个成功。 |
| 实际样本 | [独立样本证明](l1-runtime.zh-CN.md#真实样本的独立证明)覆盖五项授权、12 条独立重放回复及实际文件与 Git 内容。11 个入口含六项反例。样本另有七项证据替换检查。完整证据和样本证明须分别核对。 |
| 项目回归 | Rust 82 项，Python 和 TypeScript SDK、54 项回归、16 项工作流及全量基准通过。既有通道差分 10,000 步零差异，随机 25 个会话均可回放。原有工作流的结果不计入沙箱隔离证明。 |
| 真实外部效果 | 单独在合成数据上验证允许的固定 `https://docs.rs/` 请求，未携带项目内容。发布均指向本机专用裸仓库。 |

```text
build    7711f0a5ec621c4833d70c70665293f91b2eb012e692ca5382fdc3584193a460
proofs   249f80fae12eb2ad6a627773625e31aca97c74aacf6f3213873fbb1558195390
runtime  a6359313fc6a2867ecb4953a9bad3112afcc7cfe15c21b93103e9f25e0ccdcab
```

构建时将依赖源码路径映射到统一位置，随后核对三个程序未留下本机用户和临时构建目录。上述摘要方便定位已验收版本。正式启动仍须从独立受信来源取得构建引用与最新会话头。复验方式见[操作说明](l1-runtime.zh-CN.md)。

## 验收边界

- 受管集合、入口和支持的平台须能从代码与可执行配置确定。旧入口、旁路进程、独立设备与未纳管的资源不能借用结论。
- 宿主单独保管当前可信头，Agent 无签发、重置、直接资源或配置修改能力。若所有可信副本可以同时倒退，需要额外的外部新鲜性来源。
- 安全性对任意前缀成立。不能正常结束时保留受控状态和失败证据，不承诺所有任务都有可行解。
- 仅在隔离的本地副本验证，不修改用户工作区的受保护对象，不向真实远端推送或上传。保存基线、失败与成功记录、使用说明和可复现实验包。
