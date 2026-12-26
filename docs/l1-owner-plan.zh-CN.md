# L1.17 至 L1.22 · 资源所有者与执行边界

[上一阶段](l1-managed-plan.zh-CN.md) · [操作与恢复](l1-owner.zh-CN.md) · [形式化入口](../kernel/AgentGuard/L1/Runtime/OwnerTrace.lean) · [实际提交路径](../proxy/src/deployment/owner/channel.rs)

下一阶段见 [L1.23 至 L1.28 执行计划](l1-external-plan.zh-CN.md)和[本机运行手册](l1-external.zh-CN.md)。新入口采用独立登记、数据进程降权和两路检查，与本阶段的卷和批准格式隔离。

本轮只推进 L1。验收对象是以 `owner-*` 启动的会话、显式导入的对象、外部见证和指定本地接收库。基线为 `71f6e3d`。旧版命令保留独立格式，新命令失败就停止。禁止在失败后切到旧宿主写入。L2 至 L5 继续独立。

## 要证明什么

设一次执行从合法的空历史开始。在任意第 `i` 步，若两个相邻的**已选页面**中同一个键的对象不同，则必须能找出两份实际收到的原始包。

1. 先前的包在同一条连续连接上读取了该对象的当时版本。所有者在写入之前向该连接交付了精确的文件回复，包括空槽标记。
2. 后一份包在仍然有效的连接内被接受。它精确解释变化的键、旧版本和新内容。受保护的键不能变化，新版本恰好增加一。同一旧版本至多被消费一次。
3. 页面内的请求、帧、预算和测试状态可由完整前缀重新计算。新连接没有继承旧连接的已读权限。无论客户怎样提议、重连、拒绝或中断，已选历史都满足 100 次计量上限。

[登记对象的覆盖证明](../kernel/AgentGuard/L1/Runtime/OwnerClosure.lean)先排除偷偷增删键、改变顺序、大小写别名和丢失记录。`Machine.no_bypass` 对任意输入序列证明同连接读取、受保护键、版本与预算。`Machine.read_before_change` 再找出读取提交与写入提交之间实际消耗的唯一输出令牌。交付指所有者在受控通道上发出一次回复。内核和传输实现符合约定仍是前提。精确动作、唯一性和意图许可由 `Slot.every_visible`、`Slot.once` 与 `Machine.refinement` 给出。测试和发布单独证明。攻击者仍可主动发出合法的读取和修改，也可以停滞。L1 不推导出任务必然完成、用户意图或代码语义正确。

## 执行顺序与验收

| 阶段 | 做到哪一步才算通过 | 项目入口 |
| --- | --- | --- |
| **L1.17　资源所有者** | 原始包经系统认证的本地端点直接到唯一写者。工作进程只能提供候选。拒绝伪造前缀、替换包、错误帧、伪造状态和旧授权。真实 Codex、Vim、Sublime Text 读写可审计。 | [Owner](../kernel/AgentGuard/L1/Runtime/Owner.lean) · [Ingress](../kernel/AgentGuard/L1/Runtime/Ingress.lean) · [原生入口](../proxy/src/deployment/owner/channel.rs) |
| **L1.18　隔离与交接** | 引导器交接后丢弃原始权限。接收请求的所有者在读客户数据前再次降权，固定启动器只认四个工具编号。按文件、网络、Git、控制、继承、进程、见证七项复核根和转交。核对进程实像、亲缘和沙箱，缺失即关闭。零成功请求的连接也重新分配物理标识。 | [权限图](../scripts/l1_managed/owner-layout.json) · [双重检查](../kernel/AgentGuard/L1/Runtime/OwnerWire.lean) · [进程观测](../proxy/src/deployment/owner/platform.rs) |
| **L1.19　单一提交位置** | 对象、完整历史和测试证据在同一不可变页。唯一提交点是在独立见证目录排他创建下一序号。验收并发、借用旧头、卷回退、缺失见证、读回替换、边界退出和已提交但丢失回执。 | [存储](../proxy/src/deployment/owner/register.rs) · [表示关系](../kernel/AgentGuard/L1/Runtime/OwnerMachine.lean) · [任意轨迹](../kernel/AgentGuard/L1/Runtime/OwnerTrace.lean) |
| L1.20　受限执行 | 指令带前值、序号、后值、完整页和唯一回执。接受时编解码往返且解释唯一。由 Lean 输出直线程序，构建逐字对照 Rust 输入，拒绝遗漏和重排。 | [指令](../kernel/AgentGuard/L1/Runtime/OwnerCode.lean) · [核对](../kernel/AgentGuard/L1/Runtime/OwnerGate.lean) · [生成器](../kernel/AgentGuard/L1/Runtime/OwnerProgram.lean) · [实际程序](../proxy/src/deployment/owner/program.rs) |
| L1.21　测试、公开数据和发布 | 文本在 Lean 内判定。外部结果绑定快照、工具、依赖、用例及挑战。逐类限定可发出的数据。仅批准的本地接收库、固定引用、测试过的完整树和单一父提交可更新，超时或重用冻结。 | [用例](../kernel/AgentGuard/L1/Runtime/OwnerTests.lean) · [受限测试器](../proxy/src/deployment/owner/trials.rs) · [发布器](../proxy/src/deployment/owner/publication.rs) |
| L1.22　部署证据 | 固定构建、安装、策略、配置和部署等级。核实真实客户端、证明导出、反例、重放和离线还原。等级缺失就拒绝，不能自动降级。 | [安装度量](../scripts/l1_managed/installation.py) · [启动器](../scripts/l1_managed/owner.py) · [证明清单](../scripts/verify_l1.py) |

## 如何把数学结论接到一次保存

`Machine.Rep` 关联字节页面与抽象状态，包含已选请求序号、解码对象、当前连接和已认可的历史。`Machine.init` 从合法初始页建立关系。`stage_rep` 和 `stage_private` 说明私有暂存不改变可见对象。`Wire.only_selected`、`Gate.exact_step`、`Gate.no_relabel` 检查入口、页面、候选、回复和历史后继。`primitive_refines` 将一次成功的条件选择对应到一次合法转换，`simulates` 处理没有效果的步骤、交接和中断。归纳得到 `refinement`，再由 `earlier_ingress` 和 `live_interval` 找回同一物理连接上的读取。

选择指令只交给所有者。编译进发行包的 [六步程序](../proxy/src/deployment/owner/program.rs) 依次暂存、读回、核对、条件选择、复查、交付。每一步消费前一步的令牌。`Program.ordered` 限制任一中断前缀。`Machine.one_successor` 排除紧接着从同一前值再次提交。`Machine.once` 与 `post_crash` 限制一次性交付，结果不确定时不能凭旧页重发。

### 任意长的后续执行

[持久性与回执来源](../kernel/AgentGuard/L1/Runtime/OwnerDurability.lean)把相邻步骤的结论推广到任意两个时刻。这里的页面包含完整原文和标识，两者都要保留。

1. `durable_prefix` 归纳证明序号单调，所有已选行逐字不变。在同一序号下，待发回执只能保留或消失。`slot_origin` 给每行找到一次实际提交事件，`one_installation` 排除另一事件占用同一序号。
2. `durable_choice` 证明无论中间有多少次暂存、失败、断开和重启，从该前值或更早位置提出的提交都被拒绝。该性质依赖同一份未被整体回退的见证。
3. `release_origin` 为每个成功交付找到原始提交、连接、完整页面、核准指令和校验过的回复。`release_once` 证明相继交付的成功回执必定消费不同序号。允许在中断时丢失回执，不保证恰好收到一次。
4. `attested` 将七类原始权限的部署检查与任意时刻的所选页面连在一起，包含策略不变、序号等于已接受请求数量、最多 1024 个请求、帧基址不重复和计量不超过 100。拒绝、请求、帧和计量分别统计。

[现场交接证明](../scripts/l1_owner_observation.lean.in)中的 `contiguous` 使用 `local_selection` 和 `run_selection` 将五次独立读回的提交串成从初始页到关闭的同一条轨迹。`blocked` 检查交接后那次被拒绝的原始请求和回执，轨迹中该步对受管状态无影响。`observed_change` 用保存前后的实际对象实例化先读后写定理，确定回执发给了 Vim。`persisted_save` 在后续测试、封存和断开之后复核保存页。`attested_run` 用现场部署输入实例化整条轨迹的不变量。

### 从文件名到可见写入

- `snapshot_at` 与 `fixed_inventory` 把每个可见页还原为原始登记表在某个有效状态的投影。`registered` 给出任意两个时刻之间已登记键的唯一对应，包含暂时没有内容的槽。`protected_forever` 对任意时刻推出受保护对象等于初始对象。
- `pending_step` 与 `must_drain` 排除了在连续连接上静默清除待发送回执。`read_output` 核对接收者、请求号、版本和原文。`total_coverage` 从任意后继对象出发，推出它保持原样或存在严格更早的匹配回执。连接中断允许丢弃回执，同时撤销本连接的读权限。
- `Trial.fixed_cases`、`Machine.genesis_scope` 和 `Machine.selected_test` 约束整个测试表及每一个结果。测试套件的等长替换不能绕过固定范围。正确的 Python 或 clangd 返回值仍依赖实际运行器。
- [启动协议](../kernel/AgentGuard/L1/Runtime/OwnerTools.lean)限制请求处理进程可以让固定启动器执行的动作。`Tools.sealed` 和 `Tools.no_extra` 证明完整交互恰好由角色字节及结束字节组成。`Tools.unfinished` 拒绝末尾残缺的调用。[角色表](../proxy/src/deployment/owner/tool_ops.rs)与上述六步选择程序都由 Lean 输出并逐字比较。

### 实际进程分工

受信启动阶段测量部署，分派端点并检查进程。引导器丢弃原始权限。独立的[请求处理进程](../proxy/src/deployment/owner/channel.rs)在接收客户端帧之前安装[服务沙箱](../scripts/l1_managed/owner-service.sb)，禁止自行派生和执行程序、向远端发送、重新打开已提交记录写入、删除已选页或创建发布凭据。用例也检查直接改权限、覆盖、重新绑定端口和修改见证。写权限限于两个登记根内的私有暂存和排他安装路径。代码先关闭可写句柄再读回和重命名。不能从文件名约束推出操作系统会撤销既有句柄。

本机无法对已受限进程的子进程重复应用同类沙箱。因而保留独立的[固定工具启动器](../proxy/src/deployment/owner/tools.rs)。启动器没有工作区、见证、客户路径或命令行片段输入。控制管道只收角色和结束字节，数据经每次新建的本地套接字直接交给独立受限的进程。它核对所有者 PID，所有者另行核对启动器及每个实际进程。该启动器仍保留系统启动权，是可信基的一部分。初始化、导出、审批以及接收库操作单独走受信操作者路径。

## 数学证明在哪里结束

| 条件 | 本轮处理 | 仍需信任或验证 |
| --- | --- | --- |
| 执行者交来的候选和回复 | 不假设其正确。Lean 逐项核对，回复从公开投影构造。 | 真实字节传输、解析器实现和 ABI 服从说明。 |
| 客户没有原始能力 | 对给定的所有权和转交语义，任意多次请求都不能获得七类原始权力。 | 操作系统执行进程隔离，文件描述符和系统服务没有额外代办通道。有限观测不能证明权限盘点没有遗漏。 |
| 存储全局不分叉 | 从单一递增条件选择推导不可重用和恢复规则。 | 目录句柄、排他重命名、锁、同步、外部检查点与摘要绑定有效。进程退出不等于断电试验。 |
| 目标程序执行了正确动作 | 证明受限动作、程序顺序和每步表示关系，构建核对生成片段。 | 固定工具启动器、Rust 系统调用封装、编译器、链接器、运行时、加载器、硬件和启动链。没有通用机器码正确性证明。 |
| 测试与批准 | 文本精确比较，外部证据与当前对象和索引绑定。发布前检查一次性批准和有效期。 | Python 及 clangd 的实际语义、测试充分性、操作者身份、时钟、Git 接收端与系统持久性。 |
| 信息披露 | 文件读取、测试数、拒绝和保存回执按类型限制。受管服务没有远端发布和通用网络命令。 | 客户已获得的明文、允许的本地协议以及时间、资源和界面侧信道。 |

`local` 使用单机同一 UID 下的独立受限进程和不同私有目录。`split-volume` 再要求两根目录的设备号不同。两种等级都信任桌面系统和独立保留的最新见证。任何能以同一 UID 任意启动未受限进程的人、管理员或能同时恢复全部存储的人仍在范围外。当前机上没有第二个独立管理的执行域。独立身份、独立设备或已验证的内核不能从这两个等级推断。需要这些条件的部署必须拒绝启动。

## 验证记录

本次核验在 Apple M4、macOS 27.0.1（26A434）上完成。使用 Lean 4.37.1、Rust 1.93.1 和 Python 3.14.3。现场客户端为已安装的 Codex CLI 0.180.0-alpha.5.1、Vim 9.1 和 Sublime Text 4200。模型复用本机共享 Qwen3.5-2B-Q4_K_M。VS Code 只运行既有 Node 契约测试。没有修改桌面配置或远程仓库。

| 复核对象 | 结果与解释 |
| --- | --- |
| [定理清单](../scripts/verify_l1.py) | 共核对 846 个公开定理入口。其中 396 个属于运行时，运行时中又有 146 个属于资源所有者。Lean 全新重放通过。Nanoda、leanchecker 和 Lean4Lean 分别接受两份导出。仅使用 `propext`、`Quot.sound`、`Classical.choice` 三个标准公理。运行时清单保留 `Lean.opaqueId` 和 `String.Internal.append` 两个不透明定义。 |
| 原生及项目回归 | Rust 97 项通过，其中资源所有者 9 项。`bash scripts/acceptance.sh --full` 通过，独立构建得到相同发行摘要。10,000 步差分比较无差异，另有 25 个随机会话共 424 次操作离线重放通过。`cargo fmt --all -- --check` 通过。严格 `cargo clippy --offline --locked --all-targets -- -D warnings` 仍有 147 条基线诊断，按消息和出现次数比较没有新增。 |
| 旧版接入回归 | `--managed` 28 项通过，8 个受管会话、43 次通过、7 次拒绝和 46 帧。36 个观测证明入口通过复核，拒绝 17 份改动后的证据。 |
| [新版验收](../scripts/l1_owner_acceptance.py) | `--owner` 覆盖 13 组测试。12 个工程会话里，17 份客户端汇总的连接标识互不重复，记录了 143 次接受和 23 次拒绝。单独检查 93 项负例和 40 份拒绝记录，部分与表内场景重叠。核对七类权限和 15 项部署度量。 |
| 实际任务 | Codex 在本机完成 Python 修复和跨文件改名，并与 Vim 交接。两组仓库案例分别对 Python 模块和 TypeScript 配置的隔离副本操作，原检出和未编辑的配套文件逐字未变。Vim 和 Sublime Text 保存前后的 clangd 错误数都从 1 变为 0。 |
| 存储、发布和预算 | 同一前值竞争只有一次选择。16 处真实子进程退出后重开存储检查。跨卷回退、漏页、缺见证时拒绝。双卷改名产生 7 条请求、8 帧、6 次计量。100 次计量后同一连接和新连接的第 101 次尝试均拒绝。仅对隔离本地库执行批准后的条件更新，重复使用批准被拒。 |
| [保护规则示例](../examples/l1-owner/verify_protected.py)与重复交接 | 四个真实保护对象和一个普通文件只读导入。17 次违规动作、3 份受保护空槽定义被拒，正常修改和 6 个断言通过。另行重复 20 轮双 Vim 连接交接，40 个连接互不相同，每轮先拒绝盲写再成功完成。与 13 组验收分开计数。 |
| [本次交接的证明](../scripts/l1_owner_observation.lean.in) | 50 个观测输入，22 个证明入口。独立复核六页、五条选择指令、五份成功回复和一次拒绝。拒绝 50 种被修改的请求、候选、测试和输出，以及 38 份改动后的现场证据。在导出副本中分别改动保存序号、执行工具角色，leanchecker 和 Lean4Lean 均在对应声明处报告类型错误。逐项改变 15 份部署材料，原始凭证均失效。现场证明仅覆盖该次交接。通用性质由任意轨迹定理给出。 |
| [逐页复核](../examples/l1-owner/replay_cases.py) | 12 个工作区共 145 次选择和 147 帧。143 次能核对请求和回复的摘要，另有 2 次属于刻意丢失汇总的场景。再计入 20 轮双 Vim 交接中的 100 次选择，合计重算 245 次。更换连接、回复、保存内容、见证或删除事件等 10 个反例均被拒绝。 |

**一次中断及处理。** 本轮早期验收中，改名后的第五次推理未能返回。启动器只报告断连。第 4 条见证与失败日志的写入时间相差 92.312 秒。只读恢复核实两次读取、一次改名和一次测试，确认 `tested=true`、`stopped=false`。用同一 2,100 字节输入单独重测，模型在 153.225 秒后才给出 `stop` 提议，超过原 90 秒限时。该探针没有发送任何工作区请求。将单次提议的上限从 90 秒调到 180 秒，保留整轮、单帧和 100 次计量限制。增加五项迟到、超时及中继异常检查。更新适配器后旧安装凭证被拒，重新登记并使用全新目录验收。

**重放时使用独立保留的摘要。** 下列值对应这次核验。新登记或新采集会引入新会话和随机标识。重放原始观测必须匹配原摘要。再次核验新记录时，应独立保存新的值。

| 记录 | SHA-256 |
| --- | --- |
| 发行 | `07fc440ed5f9b6867e048364e6c790d0d495b5f0e46d789c5117691e23ee77af` |
| 实际运行的 Lean 内核（独立重编译后逐字相同） | `743c4a9147101e8b93b077678ecf581fd36a5e45d2b891605632f2054fe5c0e0` |
| 全部定理导出 | `d7053e0e3efe3d45511e703ef636cb03fbb1c886c1468b1a92483a11021ad0db` |
| 运行时导出 | `e656e5f6c3d26b200f33deb7b34e78616e2b9741aaee3c71a1e7866fdf7e26cb` |
| 全客户端安装 | `05e0735df18e19494c5437d39b9ee75ee1dbe7866ccadca4baa5de40f8811ff8` |
| `Owner results` | `9f4fa1a8162e0c21e6b720e20b33dac3098d8714ea841a61a70cb522e7077ebb` |
| `Owner evidence` | `c24f642c897ef417f8676075badc998376e47cb8c9a0ab32816abb0bb01d8f6b` |
| 本次实际交接的证明导出 | `03ac447ec2ea096197f168099f67f7edce05fcc70d479b1d6a7a0f7ea9812c9d` |
| `Owner validation` | `942b6b94f262cabc055eacab42622a16f7fae5a56b904919535c2241ac05b597` |
| `Owner cases`（含 20 轮附加交接） | `f2f0d7f1eb124e7c8c19e8fbd0c47fab3af2ea132c99df9ee3b2015e33e18880` |
| 旧版受管接入证据 | `ffe8d46f92f613970401d92c1b319dcc92d2f3af83c74b9dfaf822dd9bba3af0` |
| 独立原生部署证据 | `287ced4c27ad126c86b93d9dadd2e6034d3e38ba0ffc8c0b1a44ad3c0eb966d9` |
