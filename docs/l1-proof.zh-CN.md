# L1 如何证明每次受控派发都合规

[L1.17 至 L1.22](l1-owner-plan.zh-CN.md)把对象变更关联到原始请求、已认证连接和唯一生效页。[Machine.no_bypass](../kernel/AgentGuard/L1/Runtime/OwnerTrace.lean)说明任意有效选择轨迹里必须先有同一连接的实际读取。[操作手册](l1-owner.zh-CN.md)给出部署假设和真实回执的离线核对方法。

本文记录 L1.1 至 L1.5。后续的[受管运行环境](l1-runtime.zh-CN.md)和[权限与部署计划](l1-deployment-plan.zh-CN.md)把部分假设落实到单独的受限进程、真实文件和发布后端。

[执行计划](l1-plan.zh-CN.md) · [总定理](../kernel/AgentGuard/L1/Closed.lean) · [生产入口](../kernel/AgentGuard/L1/Wire.lean) · [真实宿主验收](../scripts/l1_acceptance.py)

假设一次请求已交给工具，连接随后中断。工具是否写入成功仍然未知。此时 L1 要能回答两件事。派发当时，这条请求是否满足已确认的形式化规则？重启后，系统是否还记得它尚未结清？

对于从初态成功重放的任意有限前缀，Lean 证明每次派发都满足派发前的独立规则语义，即使尚未收到回执。系统保留在途票据，阻止释放、重发、开始下一次操作和正常结束。需要原操作的真实回执才能继续。缺少回执时会持续阻塞。**L1 保证的是执行安全性。任务能否完成须另行评估。**

[L1.11 至 L1.16](l1-managed-plan.zh-CN.md)进一步核对客户连接、跨文件快照、项目测试、本地发布以及七段真实客户端会话。受管历史的组合结论见 [Chain.end_to_end 和 publication_provenance](../kernel/AgentGuard/L1/Runtime/Chain.lean)，同一版本在整个会话中只能用作一次变更的前值，证明见 [Serial.unique_change 和 one_use](../kernel/AgentGuard/L1/Runtime/Serial.lean)。实机范围见[接入手册](l1-managed.zh-CN.md)。

## 从本仓库复现

下面的例子在仓库根目录执行。它使用新建的临时宿主目录和独立密钥，读取本仓库的 README，正常结束并按刚取得的日志头重验。示例不会安装钩子或替换已有密钥。临时目录含测试密钥，请按私有数据保管。

```sh
bash scripts/build.sh
(
  set -eu
  export AGENT_GUARD_HOME="$(mktemp -d)"
  unset AGENT_GUARD_SIGNING_KEY_FILE AGENT_GUARD_SIGNING_KEY AGENT_GUARD_SIMULATION
  export AGENT_GUARD_PROXY="$PWD/proxy/target/release/agent-guard-proxy"
  export AGENT_GUARD_KERNEL="$PWD/kernel/.lake/build/bin/agent-guard-kernel"
  export AGENT_GUARD_L1_REFERENCE=workspace
  export PYTHONPATH="$PWD/sdk/python"
  "$AGENT_GUARD_PROXY" keygen
  "$AGENT_GUARD_PROXY" check
  python3 -B - <<'PY'
from pathlib import Path
from lean_agent_guard import AgentsLean

g = AgentsLean(workspace=".", session="l1-demo", agent="reader")
try:
    @g.tool("Read")
    def read(path):
        return {"ok": True, "content": Path(path).read_text()}

    assert read("README.md")["content"]
    head = g.finish()["chainHead"]
    print(g.verify(require_sealed=True, l1_reference="workspace", expected_head=head))
finally:
    g.close()
PY
  "$AGENT_GUARD_PROXY" l1-snapshot --session l1-demo
)
```

成功输出应包含 `L1 verification: PASS`，封存标记为 `true`，只读视图的 `phase` 为 `stopped`。示例把结束时的日志头直接传回验证器。实际部署应让独立可信的保管方留存任务标识、预期文档摘要、执行引擎身份和最新日志头，再通过 `--expect-document`、`--expect-head` 校验。仅从待验日志本身取得头无法发现整套本地文件同时被换回旧版本。

## 先决定证明对象

本项目的运行策略为 [AGENT-PROTOCOL.md](../AGENT-PROTOCOL.md)。人读的 [AGENTS.md](../AGENTS.md) 仍然约束开发工作。其中的旧 `agent-guard` 块没有自动转成下列证明。宿主首先把现行 `agent-protocol` 投影成预设名、规则、声明和元规则。Lean 对可执行规则展开、校验和判定。

| 配置 | 预先核对的对象 | 使用条件 |
| --- | --- | --- |
| `AGENT_GUARD_L1_REFERENCE=workspace` | 人工单独编写的[九项策略](../kernel/AgentGuard/L1/Workspace/Equivalence.lean) | 本仓库的规则体、顺序、编号、消息必须精确一致 |
| `AGENT_GUARD_L1_REFERENCE=review` | [双人复核示例](../examples/review-policy.md)对应的[类型化输入](../kernel/AgentGuard/L1/Examples/Contract.lean) | 核对一个指定合同版本的复核凭据、有效期和一次消费 |
| `AGENT_GUARD_L1_REFERENCE=typed` | 宿主解析出的带类型程序 | 支持自定义规则。需要由策略负责人核对原文、工具映射和展开产物 |
| 未显式固定 | 受控入口在每次派发前仍调用 Lean，其他适配器可继续报告外部证据 | 单次结论以宿主交来的历史为前提。不得直接推出整段运行从初态都受控 |

固定模式要求在新会话第一次动作前配置签名密钥，选择会写入签名策略头。重启、丢失缓存或清除环境变量都不能对已有记录解除固定。生产时只由可信宿主持有密钥。把密钥交给不可信代理会破坏事实来源假设。具有专属策略工作区的受监督 Codex 入口在未另选引用时使用 `typed`。

- `verify --require-l1` 要求单个签名、完整、有成功 Stop 的会话。会复验策略和引擎、核对调用与回执、从创世记录重放全部可认证迁移。未显式固定的历史只有在满足这些条件时才可通过。
- `verify --require-sealed --l1-reference workspace` 另要求签名头已有固定引用且最终 Stop 永久封存。显式指定 `workspace` 或 `review` 会核对相应的独立参考。单用 `--l1-reference` 可以在事后比较。与 `--require-sealed` 同用时，指定的 `workspace` 或 `review` 必须从会话开始就已固定。
- `report` 同样支持这些参数。只做 `check`、`status`、`l1-snapshot` 或单看退出码无法给出完整凭证。普通 Stop 探测与固定模式的永久封存不同。对已封存会话重复 Stop 只读取原结果。
- 正常受控路径包括 `exec`、`run-test`、通过代理转发的 MCP 工具、具有真实预检和回执的 IDE 钩子、单文件原生补丁以及 Python 和 TypeScript 包装器。普通 `preCheck` 只是预占，`issued=false`，不得据此执行。固定会话拒绝手动预占、模拟和观察模式、未接管的多文件补丁及父子会话导入。手工报告的事后结果不能补造一次派发。
- Python 使用 `@g.tool` 或显式 `pre_check(..., dispatch=True, tool_use_id=...)`。TypeScript 使用 `wrapTool` 或 `preCheck(..., {dispatch:true, toolUseId:...})`。低层调用者须检查 `allow` 和 `issued` 同时为真，立即执行同一请求，按原会话、主体和 ID 提交真实回执。`close()` 只断开连接。Python 的正常上下文退出或显式 `finish()`、TypeScript 的 `await guard.finish()` 会检查 Stop。

## 五步推导与可检查的证据

记 `P` 为确认过的带类型程序，`R` 为展开结果，`h` 为派发前的事件历史，`a` 为当时的请求。内核内部按新到旧排列历史，线上 JSON 数组按旧到新排列。时间取宿主给出的整秒。票据包含单调编号、主体、通道、原始请求绑定和规范化调用。

### L1.1 独立语义与判定

[Semantics.lean](../kernel/AgentGuard/L1/Semantics.lean) 直接定义事件上哪些命题为真。`deny` 排除目标，`requireSince` 查找有效凭据，`forbidAfter` 排除仍在生效的禁令，`workflow` 按声明顺序选择第一个状态迁移，`limit` 对指定范围计数或求和，`obligate` 在门禁处检查所有未清义务。缺失字段不等同于任意值。失效截断更早的证据，时间有效区间包含两端，一次性额度逐次消费。

[Equivalence.lean](../kernel/AgentGuard/L1/Equivalence.lean) 逐层证明原子、布尔谓词、事件模式、单条规则及整组规则的充要条件。对任意有限历史，包括原本不合法的历史，均有

```text
checkFast R (replayFast R h) a = true  ↔  Spec.Permitted R h a
```

这个等价式只适用于由同一策略和历史得到的状态。它同时检验允许与拒绝两个方向。宿主可以因身份缺失、时间不可信或结果未明而另行拒绝。

[Glob.lean](../kernel/AgentGuard/L1/Glob.lean) 以可为空的任意片段定义星号含义。[Keys.lean](../kernel/AgentGuard/L1/Keys.lean) 证明同宽复合键相等可推出各分量的类型、顺序和值完全相同。单个字符串可以恰好写成另一个组合的编码，安装时因此拒绝宽度不一致的绑定。[Tokens.lean](../kernel/AgentGuard/L1/Tokens.lean) 证明按对象拆分的带时限凭据模型与运行时的混合记录一致。

### L1.2 状态机和回执

[Machine.lean](../kernel/AgentGuard/L1/Machine.lean) 从空状态归纳。每个可达状态都保持缓存与完整重放一致，每份已登记结果都满足原决策时的许可。派发重新核对整张票据、时间和规则。已派发的票号严格递增。

| 当前状态 | 合法变化 | 约束 |
| --- | --- | --- |
| `free` | 预占、加入可信事实、正常结束 | 只允许宿主提供 `$host:` 事实 |
| `held` | 用同一票据派发或释放 | 预占不能产生工具指令 |
| `sent` | 核对原回执或转为未知 | 不能释放、重发或越过未结操作 |
| `unknown` | 按原票据核实 | 再次收到不确定答复时保留原状态 |
| `stopped` | 只读检查或等价重建 | 不再产生派发 |

[Ledger.lean](../kernel/AgentGuard/L1/Ledger.lean) 给出任意前缀的等式。按新到旧排列，所有派发票据恰好等于当前在途票据加上全部已确认票据。在途数为零或一。结束时两侧一一对应，未结结果为零。每个结果时间不早于派发时间，下一笔动作不早于上一笔记录。取消、拒绝及缓存重建不能产生回执。该结论约束日志，不保证外部服务对一次调用只产生一次效果。

### L1.3 宿主、入口和真实动作

[Refinement.lean](../kernel/AgentGuard/L1/Refinement.lean) 要求宿主初态、可观察记录和状态变化对应抽象机。其每一步要么只改变内部数据，要么与发出相同指令的迁移一致。`observed_effect` 由这些条件推出真实派发合规。条件没有预先假设宿主合规。[Driver.lean](../kernel/AgentGuard/L1/Driver.lean) 为可执行的完整日志驱动器构造了这一对应关系。重放不发指令。

[Wire.dispatch](../kernel/AgentGuard/L1/Wire.lean) 作用于内核实际使用的命令路由。对于选中两条派发路径之一且应答为 `issued=true` 的输入行，存在成功解码的请求和可重建的预占，返回绑定就是这张票据的绑定，且刷新时间后的调用满足 `Policy.Means`。[Boundary.lean](../kernel/AgentGuard/L1/Boundary.lean) 允许兼容入口从既有事件开始。[Closed.live_to_full](../kernel/AgentGuard/L1/Closed.lean) 证明，若既有事件确实来自同一策略下已认证且空闲的前缀，按此前缀重新起算与完整重放对新动作的结果一致。未知状态不能作为空闲前缀重新起算。

固定会话使用更强的 `protocolL1Session`。Rust 在锁内提供原始记录和对应操作。[Audit.lean](../kernel/AgentGuard/L1/Audit.lean) 独立检查策略头、引用、顺序、作用域、通道、请求、票据与各次回执，再从记录还原操作序列。两边必须逐步相同。对尚未发出的下一笔派发，只能多一条与该请求完全一致的临时预占。另一条[直接读取原始记录的路径](../kernel/AgentGuard/L1/Trail.lean)忽略内部状态，只提取可见派发和已记录事件。它必须与重放中的可见顺序一致。

`Closed.session_dispatch` 从固定入口返回授权推出新票号、派发流程开始前的空闲状态、原绑定和原始记录前缀上的许可。实际只读入口 `protocolL1Audit` 在 `protocolL1Snapshot` 的模型上另加原始记录核对。`Closed.certified_log` 验证两条历史和版本头，`Closed.every_record` 对原始记录中每一条带派发票据的行证明，之前已确认的事件满足该行的派发条件。可直接从这些定理入手审计，签名和记录交付的完整性仍由宿主保证。

### L1.4 真实派发、互斥和恢复

[Rust 桥接](../proxy/src/l1.rs) 在会话锁内复核记录链、引擎身份、原文和规则展开。受控请求先完成参数规范化和宿主检查，再按当前整秒向 Lean 提交预占和派发。内核返回的票号、阶段、缓存和请求绑定须与宿主一致。授权写入日志并同步后才交给调用方。等待审批期间释放锁，获批后重新读取文件、对象状态、时间和策略。未固定模式不会替外部历史补造派发。

同一会话最多一笔受控操作在途。未收到结果时先用 `status --json` 和 `l1-snapshot` 确认状态。MCP 的可信操作员可用 `reconcile-mcp --session ID --from-file RECEIPT.json` 提交原操作的真实回执。SDK 需在同一会话用原身份、原 ID 和原参数提交结果。工具抛出异常时按未知处理，包括读取时的 I/O 错误。已知失败可直接返回明确的失败回执。TypeScript 包装器要求参数能经 JSON 传输保持不变。已经签发的票据不能通过 `releasePending` 撤销。无法查实效果时保持阻塞，不能拿伪造失败回执或重新执行充当恢复。签名校验或磁盘写入失败也可能需要人工核实。

### L1.5 策略保义与全程证明

[Policy.lean](../kernel/AgentGuard/L1/Policy.lean) 按预设组和单条规则给出 `Means`，证明编译展开前后的命题等价。安装时要求非空，核对源项、常规加载器、传入展开及选定参考的规则列表。针对一般 `typed` 规则，Markdown 解析和业务含义仍须人审。契约、Meta 与正反例有独立加载检查，六类动作原语的定理不会自动证明任意业务声明的语义。

[Closed.certified_line](../kernel/AgentGuard/L1/Closed.lean) 从基础只读路由的成功答复推出 `Certified`。对任意切分 `later ++ dispatch t now :: earlier`，都存在由 `earlier` 重放得到的状态 `prior`，其阶段为 `held t`，并且

```text
Policy.Means P (events prior.journal) (t.fresh now).req.call
```

因此一次违规若发生，取到该派发为止的有限前缀就会与定理矛盾。该推导不要求未来有回执。`Closed.sealed_receipts` 另证明已结束会话的票据与回执一一对应。`Closed.workspace_all` 和 `Closed.workspace_history` 连接九项独立断言、已提交历史与预算。

### 从封存成功直接推出项目结论

`verify --require-sealed`、相同选项的 `report` 和受监督的 Codex 结束核验均进入 [`protocolL1Sealed`](../kernel/AgentGuard/L1/Seal.lean)。它从原始策略头核实预选引用，要求最后一行带有批准和封存标记，要求停止调用参数为空，要求重放恰好在该时刻停止。运行中允许读取快照，快照成功本身不能证明上述条件。

核对 [`Closed.workspace_seal`](../kernel/AgentGuard/L1/Closed.lean) 只需给出选中这一入口的请求行、成功答复、该行对应的 JSON 以及请求指定的 `workspace` 引用。通过这些前提，Lean 推出以下结论。

1. 签名记录所承载的规则与九项独立参考一致。在每张派发票据处截断原始记录，严格早于该票据的已确认事件足以满足九项断言。
2. 从原始记录直接提取的用户调用序列与派发调用序列逐项同序相等，票号严格递增。每一张完整票据都能在回执中找到唯一对应项。失败也有回执。
3. 已确认事件逐项合规，计量成功事件不超过 100。原始末行的停止调用满足结束条件。

通用版本 `Closed.sealed_log` 对任意已校验的程序给出同样的派发、回执和停止保证。100 次预算只来自本仓库的具体规则。上述请求行是宿主送给内核的输入。检查签名、确保输入没有遗漏并保证工具实际只按该授权执行，仍是宿主职责。

## 本仓库逐条核对

下列内容以[结构化事件上的独立定义](../kernel/AgentGuard/L1/Workspace/Intent.lean)为准。[等价证明](../kernel/AgentGuard/L1/Workspace/Equivalence.lean)和[派发证明](../kernel/AgentGuard/L1/Workspace/Dispatch.lean)将本表关联到实际核验器。

| 规则 ID | 已证明的要求 | 依赖的事实 |
| --- | --- | --- |
| `coding:workspace-sandbox` | 受限写操作有路径，规范路径不以斜杠开头 | 宿主正确解析目录、符号链接和外部路径 |
| `coding:read-before-edit` | 非已知新文件要有同路径内容读取，之后没有该文件的变化信号 | 元数据读取不算内容，文件变更须被及时报告 |
| `coding:test-before-stop` | 最近一次已记录修改后须有通过测试的事实才能正常结束 | 工具是否真的测试了当前版本由宿主确认 |
| `immutable` | 匹配保护前缀或文件名的编辑、写入和删除被拒绝 | 前缀匹配也会覆盖同前缀名称 |
| `protected-push` | 保护分支及缺失分支信息的推送需要最近修改后的测试 | 分支名称和成功修改记录准确 |
| `force-push` | 未明确为非强推的请求需要同分支、尚未消费的批准 | 签发者真实获权，按成功事件消费 |
| `secret-egress` | 成功读取敏感后缀后禁止列举的外发调用，含推送 | 覆盖机器规则列举的读取及外发路径 |
| `allowed-hosts` | 列举的网络工具仅可指向两个允许的域名 | 目标规范化、实际连接与重定向需由宿主控制 |
| `session-budget` | 历史中 15 个计量工具的成功事件总数不超过 100 | 失败、宿主事实与未列出的其他活动不计入 |

## 可信边界与只读扩展

Lean 已验证规则语义、可执行迁移、日志驱动器和所列输入路由。以下各项由部署和验收承担，未给出整个 Rust 程序、SDK、IDE 或操作系统满足 `Refines` 的一般数学证明。

1. 代理不能另取凭证、换会话绕过准入、直接调用外部服务或更改签发器。工具名、别名、参数、身份、不可变对象版本与实际动作必须相符。单文件补丁的外层预告仅在宿主确保随后由原生钩子执行时成立。
2. 宿主诚实签发测试、审批、文件变化和回执。失败、部分成功与超时须如实区分。观察不到的动作或事实不能靠对同一份日志再验一次排除。
3. 内核中的时间是可信派发决策时刻。外部队列、同步写盘、调度及远端执行可能发生在稍后。若有效期须覆盖远端生效时刻，下游必须按版本和截止时间再次做原子校验。独立会话共享对象也需外部串行或版本约束。
4. 锁、同步写入、签名密钥、外部日志头、解析器、Lean 编译器和真实运行二进制须可信。实现会核对身份摘要。摘要相同本身不能证明编译器正确。每次严格派发会重读历史并重放，耗时随会话增长。

给 L2 到 L5 的唯一新增接口是 [Interface.Snapshot](../kernel/AgentGuard/L1/Interface.lean) 和 [View.query](../kernel/AgentGuard/L1/View.lean)。通过 `l1-snapshot`、`g.l1_snapshot()` 或 `await guard.l1Snapshot()` 读取。模式版本为 1，字段只有 `ok`、`schema`、`version`、`serial`、`phase` 和 `rules`。`version` 含 `policy`、`engine`、`session`、`head` 四个标识。`serial` 计预占编号，不能直接当作成功工具次数。相同版本、规则、阶段名和编号得到相同输出。没有授权、回执内容、主体、工具参数或可写句柄。版本摘要和规则名本身可关联历史，传给扩展之前仍须判断可见范围。只给扩展这份数据，不能同时把完整宿主命令通道交给它。L1 不依赖也不执行后续层。

## 独立验证

```sh
bash scripts/verify-proofs.sh
python3 -B scripts/verify_l1.py --export /path/to/a/new/proof-directory
python3 -B scripts/verify_l1.py --replay /path/to/a/new/proof-directory \
  --expect-sha256 "$PROOF_SHA256" --expect-runtime-sha256 "$RUNTIME_SHA256"
bash scripts/acceptance.sh
```

使用 [Lean 工具链](../kernel/lean-toolchain)、Rust、Python 3 和支持直接执行 TypeScript 的 Node。`--export` 的目标目录必须尚不存在。第三条命令用于复核已有包，`PROOF_SHA256` 和 `RUNTIME_SHA256` 是另行保管的 `proofs.ndjson` 与 `runtime.ndjson` 摘要。第二份是专用受管部署的证明子集。重放会比对本地 Lean 源码清单、定理入口和导出物，再用本地生成的检查器配置核验。自行保管摘要可以检测替换，源码与证明的一致性仍应通过可信源码重新导出来核对。额外重放需要 `lake env` 下能找到 `leanexport`、`nanoda_bin`、`leanchecker` 和 `lean4lean`。输出含源位置、完整定理名、传递公理、导出文件、摘要和各检查器日志。验证脚本只允许 `propext`、`Classical.choice`、`Quot.sound`。显式提供本地 `CODEX_BIN` 和 `CHROME_MCP_JS` 后运行 `bash scripts/acceptance.sh --full` 可加入本地宿主、浏览器和基准。此模式使用本地服务与模拟模型回复。
