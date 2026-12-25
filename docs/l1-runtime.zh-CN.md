# L1 受管运行环境

[执行计划](l1-deployment-plan.zh-CN.md) · [Codex 和 IDE 接入方案与独立实验](l1-host-integration.zh-CN.md) · [核验入口](../scripts/l1_deploy.py) · [全序列定理](../kernel/AgentGuard/L1/Runtime/Supervisor.lean) · [文件级定理](../kernel/AgentGuard/L1/Runtime/Resources.lean) · [示例 Agent](../examples/l1-runtime/agent.js)

**适用范围**　专用的 macOS 发行包在一个独立受限进程里运行 JavaScript Agent。Agent 可以任意计算、构造请求、重复旧请求或拒绝结束。它得到的是一对消息管道。监管程序独占受管卷、私有 Git 接收端、固定 HTTPS 请求、控制台、测试进程和可信头。这里的保证限于这一部署、这一版策略和受管资源。

受审策略见 [AGENT-PROTOCOL.md](../AGENT-PROTOCOL.md) 和[九条断言](../kernel/AgentGuard/L1/Workspace/Intent.lean)。首次启动检查原文摘要，策略或测试要求变化时必须重新审核。任意自然语言说明与这些断言等价的结论不在证明范围内。

原始工作区只用于初始化。导入后，即使原文件发生变化，受管资源仍然是私有副本。运行时不会将结果覆盖回原目录。普通 `exec`、钩子、IDE、SDK、Codex CLI 和其他同账号进程有各自的权限边界。将它们当作本部署的一部分需要各自的隔离与精化证明。

从受管入口运行 Codex、Vim、Sublime Text 或 clangd 时，请使用[受管工作区手册](l1-managed.zh-CN.md)和[分项验收记录](l1-managed-plan.zh-CN.md)。下文的独立 JavaScript 工作进程和低层协议可单独验证。它们没有受管工作区的多文件可见性和项目用例门槛，不能把这些低层入口直接交给客户。

## 从源码复现

需要 Python 3.11 或以上、与 `kernel/lean-toolchain` 匹配的 Lean、Lake、`leanexport`、`nanoda_bin`、`leanchecker`、`lean4lean`，以及包含 JavaScriptCore、Git、Python 3 和 Clang 的 Apple 开发工具。Cargo 必须能从本机缓存按锁文件离线构建。请在受信源码副本的根目录运行。以下示例仅操作新目录及本地 Git 接收端。

```sh
set -eu
lab="$(mktemp -d)"
release="$lab/release"
python3 -B scripts/l1_deploy.py build --release "$release" > "$lab/build.json"
pin="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["build"])' "$lab/build.json")"
python3 -B scripts/l1_deploy.py verify --release "$release" --expect-build "$pin" --replay

l1_operator() {
  python3 -B scripts/l1_deploy.py exec --release "$release" --expect-build "$pin" "$@"
}
l1_head() {
  python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["head"])' "$1"
}

l1_operator init --workspace "$PWD" --config examples/l1-runtime/config.json \
  --store "$lab/volume" --anchor "$lab/control" > "$lab/start.json"
l1_operator run --agent examples/l1-runtime/agent.js --expect-head "$(l1_head "$lab/start.json")" \
  --store "$lab/volume" --anchor "$lab/control" > "$lab/result.json"
cat "$lab/result.json"
l1_operator verify --require-stopped --expect-head "$(l1_head "$lab/result.json")" \
  --store "$lab/volume" --anchor "$lab/control"
l1_operator export --dest "$lab/output" --expect-head "$(l1_head "$lab/result.json")" \
  --store "$lab/volume" --anchor "$lab/control"
cat "$lab/output/examples/l1-runtime/document.txt"
```

示例依次读取、修改、运行测试、更新私有仓库的 `main` 引用、结束。预期 `revision = 5`、`spent = 3`、`stopped = true`，文件内容为 `Reviewed report`。测试事实和生命周期检查不计入原策略的操作预算。

示例把三个目录放在同一临时目录，方便复现。真实使用时由操作者在 Agent 权限以外保管发行包和源码，独立保留 `build` 与最新 `head`，将 `--anchor` 放到不会与受管卷一同恢复旧快照的位置。临时目录内有完整工作内容，需要按原资料的保密级别管理。不要把 Agent 自己返回的摘要当作信任起点。

## 接入 Agent

[配置样例](../examples/l1-runtime/config.json)列出已有的 UTF-8 文件、检查项、发布对象、分支和站点。最多 64 个文件，单文件不超过 32 KiB，初始内容合计不超过 256 KiB。路径采用规范的相对 ASCII 名称。拒绝符号链接、硬链接、重复与大小写冲突、父路径、密钥文件名和策略中列出的敏感后缀。导入文件须事先审查，命名规则无法识别任意内容中的机密。含敏感名称的规则在纯模型及合成数据测试中另行验证。

`checks` 是操作者定义的精确内容断言，至少覆盖 `artifact`。通过测试仅表示这些断言和对象清单检查成立，不能据此推断其他要求已实现。运行时由 Lean 计算判定，并用固定的 [Python unittest 套件](../scripts/l1_suite.py)独立检查完整快照。该进程只接收 JSON 数据，不执行工作区里的代码。项目自身的 Cargo、Lean 与 SDK 全量回归是另外运行的验收。

Agent 文件是一个求值后得到函数的 JavaScript 表达式。每次调用收到 `{head, revision, spent, reply}`。返回 `{head, action}`，其中 `head` 必须原样带回。返回 `null` 表示交还控制权，当前会话仍未完成。同一次运行至多处理 256 条请求，每个会话账本最多容纳 1,024 条记录。合法的策略拒绝返回 `reply.ok = false`，不会消耗许可。协议错误、子进程超时和宿主错误会终止本次运行。

| action | 授权后的效果 |
| --- | --- |
| `{"op":"read","key":"work.txt"}` | 从受管卷返回 `key`、`text` 和 `version`。读授权只对这条连接和这个版本有效。 |
| `{"op":"edit","key":"work.txt","version":0,"text":"new"}` | 比较原始内容和版本，原子替换一个已有文件并递增版本。保护路径即使读过也不能改。 |
| `{"op":"test"}` | 只请求实际检查。成功的退出状态、非零执行数以及被测对象必须与本次快照对应。 |
| `{"op":"push","branch":"main","force":false}` | 将配置中的单个发布对象作为 `artifact.txt` 写入私有裸仓库。用旧引用做比较更新，再读回引用和 blob。不会连接 Gitee、GitHub 或其他远端。 |
| `{"op":"fetch","host":"docs.rs"}` | 默认不启用。启用时只可对明确列出的 `docs.rs` 或 `api.github.com` 发起固定的 HTTPS 根路径 GET，返回响应摘要。无自选路径、请求体、凭据、代理或跟随重定向。 |
| `{"op":"stop"}` | 修改后需要当前版本的测试通过。停止后新请求被拒绝，才可导出到新目录。 |

强制更新仅接受独立操作员的 `approve --branch <分支> --expect-head <当前头>`，同时需要相同的 `--store`、`--anchor` 和构建引用。审批与分支及当前发布对象绑定，编辑或发布后失效。客户端没有审批命令。能调用操作员 CLI 的主体属于管理权限域，不能把这个入口再交给 Agent。

### 受控客户端通道（L1.11）与权限拓扑检查

除内置 JavaScript 工作进程外，受测发行包还提供三种操作员接口。

- `l1 serve --expect-head <头> --socket <新路径> --allow-peer-pid <PID> [--timeout-secs <1..300>]`：在操作者独占且无组或其他访问权限的目录中建立 `0600` 的 Unix 域套接字。必须指定已认证进程的 PID，通过 macOS `getpeereid` 和 `LOCAL_PEERPID` 直接由内核核验对端 UID/PID（拒绝自冒充或非授权对端），不向对端泄露可信 `head`、`port` 或 `epoch`。请求必须携带严格递增的整数 `id`、`revision` 与本地动作（仅允许 `read`/`edit`/`test`/`stop`，禁止 `push`/`fetch`），单连接最多 256 次尝试，闲置超时立即关闭套接字并释放卷锁（若已写入 `pending` 则保持冻结），最终仅向操作员标准输出返回最新可信 `head` 与对端身份摘要。
- `l1 client --expect-head <头> [--timeout-secs <1..300>]`：面向可信操作员代理的受控标准输入/输出管道，同样经由 [Lean 双重解码与连接状态机](../kernel/AgentGuard/L1/Runtime/Client.lean) 校验 `port`、单调 `minId`、尝试上限和原始字节绑定。
- `l1 check-topology --expect-build <构建摘要> --manifest <拓扑.json>`：对照 [跨阶段权限图定理](../kernel/AgentGuard/L1/Runtime/Topology.lean) 检查七类权限的传递闭合性，拒绝任何可将根权限传递至不可信主体的配置并输出反例路径。

工作进程只能在消息管道上提出请求。工作进程和内核使用不同的通道。内核消息由监管程序形成，绑定当前会话、连接端口和序号。控制台审批入口归操作者持有。[专用解析器](../kernel/AgentGuard/L1/Runtime/Text.lean)限制 16 层递归、每个容器 128 项，整数限定为无符号 64 位。内核的单条消息上限为 8 MiB，每次进程最多处理 4,096 条启动后的消息。未完整结束的行不会获得许可。

[`Wire.transmit`](../kernel/AgentGuard/L1/Runtime/Wire.lean)把即将发出的文本重新解析，与期望状态逐项比较。`serialized_dispatch` 证明从文本中读出的授权必然绑定同一条请求、序号、计量、停止标记和预期快照。`serialized_receipt` 证明确认对应原待执行操作，测试回执还要求成功退出、执行数大于零、测试对象等于授权后的快照。宿主再用独立的 [Rust 类型检查](../proxy/src/deployment/schema.rs)验证回复。

## 提交与恢复

[受信提交顺序](../proxy/src/deployment/ledger/program.rs)由 Lean 从[操作序列](../kernel/AgentGuard/L1/Runtime/Program.lean)生成。构建逐字节比对。Rust 的每一步消耗前一步持有的令牌，错误会终止整次运行。所有连接在持有卷和控制目录的独占锁时工作。

1. 重新读取文件和版本。把固定策略、会话、连接、当前序号、完整参数和执行前状态交给 Lean。核对 Lean 返回的操作和全量预期快照。
2. 持久化 `pending`，再允许执行一次。写入、发包尝试、私有引用更新和读结果交付分别建模。不能确认的外部操作没有自动重试。
3. 回读真实结果，交给 Lean 核验。写入带前序摘要的日志，再持久化 `confirmed` 和 `ready`。只有成功提交后才向 Agent 返回数据。
4. 新进程从受信起点重算整个历史，比较当前卷、版本和 Git 存储。恢复只回放判定，绝不重新调用外部效果。新连接须重新读取才能编辑。

| 恢复时观察 | 可以做什么 |
| --- | --- |
| `ready` 且完整重放匹配 | 用旧进程独立保存的最新头继续，或校验、导出已正常结束的会话。 |
| `pending` | 操作可能已生效。冻结，不提供跳过、清除或强制重试入口。需要独立的资源侧证据才能人工调查。 |
| `confirmed` | 仅当已记录的前一头、已确认新头、日志和当前物理状态全部匹配，才可用 `finalize --expect-head <前一头>` 完成头更新。不会再次执行资源操作。 |
| 头不符、记录缺失、对象或引用变化 | 拒绝继续。`verify` 省略 `--expect-head` 只能检查本机相互一致性。日志和控制目录一起回退时，必须另有新鲜性证据。 |

预算耗尽之前若还未达到可通过检查的内容，合法完成可能已不可达。此时系统不会把退出、超时或会话冻结标成成功。L1 证明安全性，不保证任务一定结束。

## 证明覆盖与可信边界

| 层次 | 可以复核的结论 | 还需信任的事实 |
| --- | --- | --- |
| 权限 | [权限图等价](../kernel/AgentGuard/L1/Mediation/Complete.lean)与[旁路反例](../kernel/AgentGuard/L1/Mediation/Limits.lean)证明单看日志不能发现所有隐藏效果。[部署证书充要条件](../kernel/AgentGuard/L1/Runtime/HostProof.lean)要求封闭列出的每项原始权限。 | 权限清单涵盖所有直接和代办能力。未建模的系统通道不能由有限探针排除。 |
| 隔离 | [启动器](../proxy/worker/isolated.c)先清空继承句柄、切断终端、创建空 JS 上下文、启用默认拒绝，再检查真实文件、控制目录、网络、私有 Git 和进程权限。只有通过后才接收程序。 | 当前实现依赖 Apple 的 JavaScriptCore 和 Seatbelt。SDK 将 `sandbox_init` 标为已弃用。此实现限定到实测 macOS 构建，检查失败时拒绝运行。它未取得系统内核级形式化验证。 |
| 效果 | [总定理](../kernel/AgentGuard/L1/Runtime/Supervisor.lean)覆盖任意有限输入与调度序列。[文件变化](../kernel/AgentGuard/L1/Runtime/Resources.lean)必须来自同一主体读过当前版本之后的合法编辑。[真实控制路径](../kernel/AgentGuard/L1/Runtime/Closed.lean)把原始输入、授权绑定、提交顺序和回读联系起来。 | 真实 I/O 的关键操作与模型一致，提交位置正确，受管卷之外的进程没有额外权限。Rust 基础操作、C 启动器、系统调用、程序加载和编译器仍在可信边界内。 |
| 故障 | [恢复定理](../kernel/AgentGuard/L1/Runtime/Recovery.lean)证明旧序号不能再发、新连接不继承读权限、未知结果不能恢复、回退与可信头不符时拒绝。 | 当前头真实且独立，存储持久化语义成立，摘要忠实绑定内容。会话锁覆盖所有写入者。物理介质损坏与同时回退全部可信副本不在保证内。 |
| 发行 | [启动一致性](../kernel/AgentGuard/L1/Runtime/Installation.lean)比较获批清单和实测清单。专用发行包中的监管程序拒绝旧命令，内核只接受 `--l1-runtime`。 | 操作者最初审核的策略、测试要求、构建机、验证脚本和外部引用可信。源码与构建引用一致不能证明编译器对任意程序保持语义。 |

完整中介、抗篡改与可验证性参照 [NIST 的参考监控器定义](https://csrc.nist.gov/glossary/term/reference_monitor)。底层行为可对照 [Git 引用比较更新](https://git-scm.com/docs/git-update-ref)和 [curl 参数文档](https://curl.se/docs/manpage.html)。这里的 macOS 命令行隔离使用本机 SDK 的接口，不能套用 [Apple App Sandbox](https://developer.apple.com/documentation/security/app-sandbox) 对签名应用的授权配置。

## 独立验收

```sh
python3 -B scripts/l1_kernel_acceptance.py --kernel "$release/agent-guard-kernel"
python3 -B scripts/l1_runtime_acceptance.py --release "$release" --expect-build "$pin" --out "$lab/tests" --prove-run
bash scripts/verify-proofs.sh
```

独立导出工具会审计全部公开入口和传递公理，经 Lean 从新环境回放，再让 Nanoda、Lean 内核及 Lean4Lean 分别检查 `proofs.ndjson` 和 `runtime.ndjson`。后者仅取专用通道的定理为根，递归核对其依赖并拒绝任何未审查的不透明定义。完整集合还含早期兼容协议的定义。两份入口数有重叠，不能相加。命令输出中的 `proofs` 和 `runtime` 分别是这两份导出物的摘要。

## 真实样本的独立证明

`--prove-run` 额外执行一个固定的本地样本，输出到 `$lab/tests/observed`。也可在已构建的发行包上单独运行以下命令。

```sh
python3 -B scripts/l1_run_proof.py --release "$release" --expect-build "$pin" --out "$lab/observed"
```

[采集程序](../scripts/l1_run_proof.py)只使用新建的合成工作区。它先核对构建及首次会话头，再对照五个已确认记录、宿主测试范围和最终可信头。分别读取原件、受管文件、导出文件和本地 `main` 的 Git 对象。随后重新验证工作进程隔离，向新的实测内核提交由这五条记录构成的回放请求，逐字节保存回复。这里核对的是**这次独立回放**，未经观测的原进程内部消息和系统调用仍需单独论证。

[Lean 证明模板](../scripts/l1_observation.lean.in)把输入文件作为字符串常量，验证启动、包括换行符在内的 12 条回复、记录序列、读写内容、Git 对象内容、计数及停止状态。模板还为实际配置实例化任意前缀的效果授权定理。六项对照分别证明改变隔离报告、回复、文件版本、测试执行数、受管内容或 Git 内容后的结果。测试执行数为零时，后续发布被阻止且会话冻结。所有 11 个样本定理入口导出到 `observation.ndjson` 并交给三个检查器，不计入通用的 568 个入口。

独立保留控制台输出的 `Run evidence` 摘要。另一台具备相同 Lean 工具链、受审源码和离线证据的机器可以按下面方式复核。将 `observed` 指向该份样本，`evidence` 和 `pin` 来自另行保存的可信记录。重新生成使用本地模板，不执行证据目录内的代码，也不需要启动受限进程。

```sh
python3 -B scripts/l1_run_proof.py --replay "$observed" --expect-evidence "$evidence" \
  --expect-build "$pin" --out "$lab/rechecked"
```

该命令核对 37 份输入数据、原始证据摘要和导出的证明，再从干净的源码副本重新导出，要求新旧证据摘要完全一致。样本不携带受管卷和控制目录的设备标识，因此初始头与原始设备的绑定由现场采集保证。每次新建会话的标识和本地 Git 提交可以不同。

`bash scripts/acceptance.sh --full` 还要求本机 Codex 原生程序和 Chrome MCP 入口，详见[整体验收](acceptance.zh-CN.md)。部署专项默认只使用本地受控样本和回环探针。没有启用 L2 至 L5。
