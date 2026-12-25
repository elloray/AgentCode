# L1 客户端接入实验

[接入设计与执行计划](../../docs/l1-host-integration.zh-CN.md) · [原发行包的边界与依赖](../../docs/l1-runtime.zh-CN.md)

只在新目录中构建和运行，数据为固定的 `work.txt`。不安装扩展，不接入个人账号、真实模型、外部站点或远程仓库。保留原受管程序的源码和运行规则。请将实验与生产配置分开。

## 复现

实测环境为 Apple M4、macOS 27.0.1 (26A434)、Xcode 27.3、Lean 4.37.1、Rust 1.93.1、Python 3.14.3、Homebrew Node 25.5.0、系统 Vim 9.1 和 Codex CLI 0.180.0-alpha.5.1。需要原 L1 构建依赖与离线 Cargo 缓存。三个 `.sb` 文件只适用于实测 macOS 接口，本机 Codex 可执行文件和 Node 动态库布局需要匹配。测试目录须为新路径。以下从仓库根执行。

```sh
set -eu
home="$(mktemp -d /private/tmp/agentcode-check-XXXXXXXX)"
codex_bin="/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex"
python3 -I -B examples/l1-host-lab/run_lab.py \
  --source "$PWD" --codex "$codex_bin" --out "$home/result"
cat "$home/result/results.json"
```

`run_lab.py` 先核对受审基线，把相同输入复制到新目录，仅对该副本应用 [补丁](overlay.patch) 和三个独立源码文件。然后重建实验包、重放证明、运行客户端、原有的部署回归和三份样本证明，最后运行四项交接记录变更检查。目录中保留完整构建和各项日志。不要把此实验生成的构建值当作真实部署的独立信任起点。

已有可信实验包时可另外传入 `--release DIR --pin SHA256`。`--quick` 只跳过独立证明重放、部署回归、三份样本证明和交接记录变更检查，仍核对发行包、运行客户端及边界用例。若基线已变化，请用本轮归档的对应源码。不要删除校验来兼容其他版本。

## 实测与覆盖

| 实验 | 实际运行的部分 | 预期结果 |
| --- | --- | --- |
| [Codex](codex_lab.py) | 真实 App Server、实验性动态工具、自建回环 Responses SSE 服务、隔离进程和受管存储 | 盲写、审批、测试前停止被拒绝。读、编辑、测试、停止获准。模型服务确实收到上一条工具回执。共 7 次调用、4 条提交、2 次计入预算的动作 |
| [独立文件 API](control_probe.py) | 同一 Codex 二进制和沙箱，测试宿主 `fs/readFile` 和 `fs/writeFile` | 临时盘读写成功。对受管卷、账本、控制目录与原始样本的 4 次读取、4 次新建均遭拒。各次写测试只针对事先确认不存在的试验文件 |
| [Vim](vim_lab.py) | `/usr/bin/vim` 无界面运行，真实 `edit`、`write`、Unix 套接字和对端 PID 核对 | 读写经过专用通道，不能直接创建受管文件或连接额外的本机端口。测试前停止失败 |
| [交接](handoff.py) | Codex 读完交还控制权，Vim 接管同一卷和历史 | Vim 不能沿用 Codex 的读取。重新读取后可编辑。5 条提交的端口为 `0,1,1,1,1`，累计计量 3 次 |
| [VS Code 模块](vscode-provider.cjs) | Node 进程中使用[注册接口替身](provider-test.cjs)，真实调用相同监管器 | 非预期 URI、未读先写、并发调用、错误编码、二次保存和过早停止均被拒绝。未实际安装、启动 VS Code |
| [边界检查](negative.py) | 真实连接、独占锁、历史和受管对象 | 33 项通过。含伪造字段、版本变化、断线、旧头、协议截断、不可变文件和跨连接预算 |
| 既有回归 | Rust、内核 JSON 测试、独立 macOS 部署回归 | 82 项 Rust 测试、14 项内核测试、21 项部署测试 |
| [证明入口](Client.lean)与[权限图](Topology.lean) | 原 568 个根新增 15 个，完整集合 583 个，其中 133 个属于运行时 | Lean 新环境复核、Nanoda、leanchecker、Lean4Lean 均接受，仅依赖标准公理 |
| [两份单客户端检查](observe.py) | 为 Codex、Vim 分别从请求、回执、真实文件和账本重建提交，使用 [Lean 模板](Observed.lean.in) | 每份另有 8 个证明根，检查 4 次提交、9 行独立重放回复、导出内容、换端口、换请求、替换成审批和零测试回执 |
| [交接证明](handoff-proof/Handoff.lean.in)和[正反对照](handoff-proof/negative.py) | 另有 8 个证明根。直接从真实日志取出 9 个请求，用 Lean 独立重算所有响应和 5 条提交。对照包括沿用旧通道与改用新通道 | 4 次拒绝和 5 次接受与记录完全匹配。将拒绝改成允许、将实际测试数改为零、替换连接、替换导出时分别证明失败 |

这组样本中 `revision` 统计已成功提交的次数。`spent` 只计原策略规定的受预算约束动作。`test` 检查固定快照和精确内容，`stop` 检查停止条件。两者不扣本例预算。新会话的 epoch 和实测样本证明摘要会变化。

## 怎样查证

- [`stage.py`](stage.py)固定基线、补丁和实验输入摘要。新增 [`client.rs`](client.rs) 只为独立副本增加操作者长连接。第二个客户端不能与活跃连接共用持锁会话。拒绝不自动补读。持久化成功后仅把 `reply` 交还不可信进程。
- [`Client.lean`](Client.lean)校验入口真正编入实验版 `L1Main`。[`Topology.lean`](Topology.lean)是对任意权限清单及其覆盖假设的证明。现实权限清单尚未自动提取或取代启动探针。
- 使用长连接的实验以 `host/exchange.ndjson` 记录交给监管器的字节字符串和响应。`host/managed/ledger.json` 仅含已提交操作。`codex_proof` 和 `vim_proof` 分别保存重放输入、证明导出及检查日志。独立重放核对由这些记录构造的消息，不等于抓取原进程的所有内部字节或系统调用。
- [交接复核器](handoff-proof/check.py)在临时副本中使用原内核的 `Client.parse` 和 `grant` 重算每一条请求，包括拒绝。它事先核对账本引用、五条回执和测试快照。`--host` 要求本轮产生的私有试验目录，`--data` 仅重放已抽出的可携带数据。两种模式都需要 `--source` 指向可信项目根，`--out` 指向新目录。外部测试真实执行、客户端归属和日志完整性仍有可信前提。
- `guest.sb` 采用外层默认拒绝和单一本地模拟服务，`vim.sb` 只开放已指定的本地套接字，`node.sb` 供本机模块测试。实测模型收到的工具清单仍有 `message_user`、`view_image` 和 `goals`。不能根据动态工具登记情况推断进程只具备这个工具。
- 连接就绪回复明确写明 `peerIsolation = external`。启动报告中的原始探针检查 JavaScript 工作进程。外部 Codex、Vim 和 Node 的独立配置及试验仅构成现场证据。外层适配器、身份、系统调用、代码加载、系统本身和操作者仍有可信假设。
- 本轮固定用例中可信头保存在宿主进程内，测试期间与受管卷同在一台机器。没有生产级防同时回退、远程多方认证、长期服务资源限制、任意项目兼容性或云端保密证明。扩展宿主中共享连接的插件被视为一个主体。VS Code 示例仅支持已知的单文件，元数据大小在首次读取之后才精确。

## 本轮复核引用

```text
baseline  7711f0a5ec621c4833d70c70665293f91b2eb012e692ca5382fdc3584193a460
lab       42c27a665e70f514273e3195d1a1d1ddb0993d298f5050d1d4780a644911c4bc
proofs    486f6d39215eba77020fac1e7eedcc141ff1a8e5c3212fd1778f6ba4c597dbfa
runtime   9435517836980643941647cd9d84f5577be27aee2a2d5e9be824ecdb2a8c4665
```
