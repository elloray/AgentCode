# L1 资源所有者操作与恢复手册

[执行计划与证明边界](l1-owner-plan.zh-CN.md) · [运行入口](../scripts/l1_workspace.py) · [受管示例](../examples/l1-owner/demo.sh) · [验收](../scripts/l1_owner_verify.sh) · [部署契约](../scripts/l1_managed/owner-contract.json)

这条路径保护由 `owner-init` 显式导入的对象。模型、编辑器和测试代码不能直接选择存储路径、生成批准或提交候选。启动器把必要的端点交出去后降权，独立的原生资源所有者负责选中页面。客户只能看到按协议生成的答复。

**部署范围**　仅供受信的 macOS 操作者在隔离实例里运行。不要向拥有同一用户任意进程权限的程序承诺不可绕过。原始检出目录、日常 Codex 桌面会话、普通编辑器实例及远程仓库保持原有权限。旧版 `init`、`codex`、`vim` 等使用另一种存储格式。一次会话自始至终使用同一安装和 `owner-*` 命令。失败时不要切回旧宿主写入。

## 选择部署等级

| 参数 | 启动前提 | 适用范围 |
| --- | --- | --- |
| `--domain local` | 规范绝对路径、互不包含的私有页面目录和见证目录。 | 本机受限进程，信任本机账户与见证存储。不能抵抗整机恢复。 |
| `--domain split-volume` | 满足上一行条件，另外核对两个根的 `st_dev` 不同。 | 可以将数据卷与见证的回退分开检测。设备号不同不保证两块独立硬件或独立管理。 |

等级不可省略，不能自动下调。独立系统账户、桌面被攻陷仍安全、机器码已验证等部署声明在这两个等级下都不成立。攻击者若能同时重写执行环境和全部检查点，单机程序无法只凭它们识别另一个世界。需要抵抗这种攻击时应当阻止部署，另设具有独立管理、认证和恢复权的所有者及见证。

## 构建和试跑

在受信源码根目录执行。需要仓库固定版本的 Lean、Lake、leanexport、Nanoda、leanchecker、Lean4Lean、带离线依赖缓存的 Rust、Python 3.11 或以上、Apple 开发工具和本机 Vim。`AGENT-PROTOCOL.md` 是固定策略。登记程序测量源码、策略、工具、沙箱、证明导出与实际安装，升级后需要重新构建、登记和验证。路径需无符号链接。临时目录只用于试跑。

```bash
set -euo pipefail
umask 077
lab="$(mktemp -d /private/tmp/l1-owner-lab.XXXXXXXX)"
owner_field() {
  python3 -I -S -B -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$1" "$2"
}
owner_cli() {
  python3 -I -S -B scripts/l1_workspace.py "$@"
}
release="$lab/release"
python3 -B scripts/l1_deploy.py build --release "$release" > "$lab/build.json"
build_pin="$(owner_field "$lab/build.json" build)"
python3 -B scripts/l1_deploy.py verify --release "$release" --expect-build "$build_pin" --replay
installation="$lab/minimal"
owner_cli enroll --installation "$installation" --release "$release" \
  --expect-build "$build_pin" > "$lab/minimal.json"
install_pin="$(owner_field "$lab/minimal.json" install)"
owner_cli verify-install --installation "$installation" --expect-install "$install_pin"
bash examples/l1-owner/demo.sh vim "$installation" "$install_pin"
bash examples/l1-owner/demo.sh vim-move "$installation" "$install_pin"
python3 -I -S -B examples/l1-owner/verify_protected.py \
  --installation "$installation" --expect-install "$install_pin" --out "$lab/protected"
```

每条示例都新建私有工程。`vim` 使用真实保存事件修改 C 文件，先验证未修复版本无法通过测试，再用 Apple clangd 检查修复。`vim-move` 读源和空目标，验证跨文件变更和两个文本断言。程序输出当前页、成功请求数、帧数、预算及封存状态，并保留操作者回执和只读核对结果。

[仓库保护规则示例](../examples/l1-owner/verify_protected.py)只读导入本仓库的 `AGENTS.md`、`AGENT-PROTOCOL.md`、`proxy/Cargo.lock`、`.github/workflows/release.yml` 和一个普通 Python 示例。真实 Vim 成功读取后，对前四个对象分别提出修改、删除、改名和混合批处理。连同一次别名请求应共拒绝 17 次，随后同一连接的普通修改和六个文本断言应通过。导入三个受保护空路径的独立尝试都不得留下任何页面或见证。程序还会重新核对原文件字节。此项是单独的仓库示例，不计入下方 13 组验收。

### 已登记的真实 Codex 和 Sublime Text

完整验收使用签名有效的本机 Codex CLI、已安装的 Sublime Text 和本机共享的 Qwen3.5-2B-Q4_K_M 及 llama.framework。预先将 `CODEX_CLI`、`GGUF`、`LLAMA_FRAMEWORK` 设置为已核准资产的规范绝对路径。模型和框架校验值见[登记器](../scripts/l1_managed/installation.py)。缺失或不匹配即停止。不会自动下载模型或修改个人配置。仅使用部分客户端时，可在登记时省略其他客户端参数，完整验收要求全部具备。

```bash
installation="$lab/full"
owner_cli enroll --installation "$installation" --release "$release" --expect-build "$build_pin" \
  --sublime "/Applications/Sublime Text.app" \
  --codex "$CODEX_CLI" --weights "$GGUF" --framework "$LLAMA_FRAMEWORK" > "$lab/full.json"
install_pin="$(owner_field "$lab/full.json" install)"
owner_cli verify-install --installation "$installation" --expect-install "$install_pin"
bash examples/l1-owner/demo.sh handoff "$installation" "$install_pin"
bash examples/l1-owner/demo.sh codex "$installation" "$install_pin"
```

`handoff` 先让 Codex 读 `src/add.py`，然后由新 Vim 连接尝试直接修改。第一次写入必须被拒绝。Vim 重新读取后保存，再对三个 Python 输入运行测试并封存。成功时应看到 `sequence=5`、`revision=5`、`spent=3`。每次新连接的物理标识由所有者生成，客户不能指定。拒绝不授予读取能力。

`codex` 使用实际 App Server 和本地回环模型通道。模型提议经过受限适配器，再以同一原始请求交给所有者。执行 `owner-codex --file-operations` 可增加创建、删除、改名和批处理提议。只能操作预先登记的对象或空槽。模型回复不构成测试凭证。客户端退出成功也不能代替 `tested` 和 `stopped` 两项检查。

本地 CPU 推理每次提议最多等待 180 秒。App Server 接收一条通知时最多等待 200 秒，且不超过本轮剩余时间。整轮上限仍为 600 秒，资源所有者的每帧上限为 300 秒。连续通知不能延长整轮期限。即使消息已经缓冲，超过期限也不分派。超时后应按下方恢复流程只读核对。若看到 `tested=true` 和 `stopped=false`，表示测试已选中、封存尚未选中。不得把超时解释为封存成功或改名失败。

`bash examples/l1-owner/demo.sh sublime "$installation" "$install_pin"` 启动独立实例。已有日常 Sublime 实例时会拒绝接入。将 `src/sample.c` 中的 `nope` 改成 `0`，用 **AgentCode L1** 菜单保存、运行项目测试并封存退出。`Check with clangd` 只检查缓冲区。普通另存为不能改变受管页。VS Code 保留[既有适配器及 Node 契约测试](../sdk/vscode-managed/README.md)，本轮没有 VS Code 实机入口。

## 如何复查权限交接

一次 `owner-serve` 对应一条连接。审计记录中的 `client.authentication` 应为 `os-ucred+peerpid`，`bootstrapConfined` 和 `ownerConfined` 都应为真。`handles` 记录交接时由系统取得的描述符表。仅模型中继允许额外持有一个经设备、节点、类型和访问模式核对的只读 `/dev/urandom`。该表是交接时刻的观测，不能作为全部系统服务的清单。

`toolTrace` 按次记录启动角色和结束信号。`1` 为候选规划，`2` 为核对及公开回复，`3` 为 Python 单例测试，`4` 为 clangd。每次后随 `0`。所有者不能指定启动参数、脚本路径或其他程序。工具输入经独立数据通道传递。固定启动器、启动前的安装度量和操作者命令仍需信任。不要把它们的进程控制权交给 Agent。

## 操作者如何管理页面

先在受限实例之外保管本次构建、安装和最新已确认页的摘要。示例直接使用刚刚获得的受信命令输出。正式部署须将这些检查点放在 Agent 无权修改的存储中，避免从待查卷自己读取“期望值”。保持工程、发行目录、安装目录、页面目录、见证、导出和接收库分离。使用第二个卷时，将下面的 `witness` 设为该卷已有私有目录下的新路径，并从初始化开始指定 `domain=split-volume`。

```bash
volume="$lab/pages"
witness="$lab/witness"
domain=local
cp -R examples/l1-managed/source "$lab/input"
cp AGENT-PROTOCOL.md "$lab/input/"
owner_call() {
  local operation=$1
  shift
  owner_cli "owner-$operation" --installation "$installation" --expect-install "$install_pin" \
    --volume "$volume" --witness "$witness" --domain "$domain" "$@"
}
owner_call init --source "$lab/input" --definition examples/l1-managed/move.json > "$lab/origin.json"
initial="$(owner_field "$lab/origin.json" head)"
owner_call vim --expect-head "$initial" --script examples/l1-managed/move.vim > "$lab/editor.json"
head_pin="$(owner_field "$lab/editor.json" head)"
owner_call audit --expect-head "$head_pin"
owner_call attest --expect-head "$head_pin" > "$lab/attest.json"
owner_call export --expect-head "$head_pin" --dest "$lab/export"
```

| 操作 | 由谁决定 | 失败处理 |
| --- | --- | --- |
| `owner-init` | 操作者选择[显式文件表](../examples/l1-managed/python.json)、空槽及用例。只导入表内的数据。 | 拒绝敏感名称、别名、受保护空槽、原始策略替换和既有目标。 |
| `owner-vim`、`owner-sublime`、`owner-codex` | 启动器测量被登记的程序。所有者核对真实套接字对端、亲缘、所持句柄、降权和受控资源。 | 无法核实角色、请求、读回页或测试来源时拒绝或断开。 |
| `owner-status` | 对照独立的当前页摘要，核对见证链和最终历史。 | 只供快速查询。不会逐页重演每条指令。 |
| `owner-audit`、`owner-attest` | 从起始页逐一重新核对请求、测试挑战和已选页。后者额外返回部署契约、度量及末端见证。 | 任何不一致都应冻结。`attest` 是本地测量结果，不能代替独立认证的硬件证明。 |
| `owner-recover` | 唯一允许提供**已知旧祖先**作为期望值的命令。只读查询已提交结果。 | 有效后继存在时复核到最新页。未知前值、缺页或见证不完整就停止。 |
| `owner-export` | 验证测试和封存后，物化到一个新目录。 | 未封存时拒绝。导出副本后续的普通编辑不属于受管历史。 |

文件修改要带上所读版本。变更后读取权失效，必须重新读才能再次改变该对象。`sequence` 只数成功请求，`revision` 数帧，`spent` 数策略计量动作。改名可用一次请求消耗两次计量并追加两帧。100 次预算由历史派生，重新连接、拒绝及进程重启不能将预算清零。

## 中断与本地发布

页面先以完整内容写入、同步、读回。见证目录的下一序号排他选中该页面。仅有页面文件尚未产生可见变更。见证记录包含来源、前一见证、前一页、当前页和序号。所有者在选中后才允许发送一次回执。连接丢失时，保留原始两根目录和独立检查点，用以下命令查询。

```bash
owner_call recover --expect-head "$initial" > "$lab/recovered.json"
```

将 `head`、`advanced`、`replayed`、`sequence` 与独立记录核对后才更新操作者检查点。结果不确定时不要重发请求、重建见证、交换目录或从旧备份继续写。若临时文件留存但没有被见证选中，保留它用于排查。测试覆盖进程中断，不担保断电后任何设备都能实现规定的同步语义。

**发布另需操作者批准。** `owner-prepare` 只在新的私有目录内准备本地 SHA-256 Git 接收库、初始父提交和待审候选。可用 `owner_call prepare --expect-head "$head_pin" --receiver "$lab/review" --ttl 300` 获取摘要。核对 `candidate` 文件里的接收库身份、唯一父提交、`refs/heads/main`、整棵树、测试记录、部署、页面、随机数和有效期。只有操作者明确批准，才将独立保存的批准摘要作为 `owner-publish --candidate` 的值。模型和客户端没有这个入口。准备和发布都不会访问远程仓库。

见证内的 `publication` 记录先消耗批准，再对预期旧引用执行一次条件更新。丢失回执后，只用 `owner_call reconcile --expect-head "$head_pin" --receiver "$lab/review" --candidate "$approved"` 复核。该命令返回确认或拒绝，不产生发布指令。若引用未变、未知或已移走，维持冻结。无自动重试、强推、向远端发送或恢复旧批准的操作。

## 完整验收和离线复核

`WITNESS_OUT` 必须是另一挂载卷上不存在的新目录。完整流程使用全套已登记客户端，在全新目录内进行故障注入、拒绝检查和本地接收库试验。`--fast` 仅用于开发，不会被证明采集器接受。

```bash
bash scripts/acceptance.sh --owner "$installation" "$install_pin" "$lab/acceptance" "$WITNESS_OUT"
```

把输出的 `Owner results`、`Owner evidence` 和 `Owner validation` 三项摘要单独保存。后两项作为下面的 `evidence_pin` 和 `validation_pin` 使用。离线检查只需要受信源码、证明工具和 `observed` 目录，不使用模型、安装证书、私有卷或网络。

```bash
python3 -I -S -B scripts/l1_owner_validation.py --check "$lab/acceptance/observed" \
  --expect-validation "$validation_pin"
python3 -I -S -B scripts/l1_owner_evidence_tests.py \
  --replay "$lab/acceptance/observed" --expect-evidence "$evidence_pin"
python3 -I -S -B scripts/l1_owner_proof.py \
  --replay "$lab/acceptance/observed" --expect-evidence "$evidence_pin" --out "$lab/rechecked"
```

`validation.json` 逐项列出 L1.17 至 L1.22 的范围、定理位置、真实用例记录、必要前提及失败行为。验证时重新计算构建输入、主机适配器、验证脚本、工具协议、部署证据和 13 组验收结果的绑定。登记到不同安装、工具、隔离配置或源码后需重新验收。独立摘要必须来自受信验收过程，单凭同一个目录内的哈希无法证明采集者可信。

复核器只编译[本地固定模板](../scripts/l1_owner_observation.lean.in)。从日志重建的内容均作为数据。它逐字节核对六页、五条选择指令、成功回执和一次拒绝，检查部署、句柄和实际启动序列，再由 Lean 内核、Nanoda、leanchecker 和 Lean4Lean 核对同一份导出。`contiguous` 将这五步接成一次执行，`observed_change` 证明实际发生的修改经过同一 Vim 连接的读取和回执。任意长轨迹上的安全结论见 [Machine.no_bypass](../kernel/AgentGuard/L1/Runtime/OwnerTrace.lean) 和[持久性定理](../kernel/AgentGuard/L1/Runtime/OwnerDurability.lean)。进程身份、真实系统调用和见证完整性仍属于[部署前提](l1-owner-plan.zh-CN.md)。

### 重算全部现场选择

[批量复核工具](../examples/l1-owner/replay_cases.py)只处理本套合成验收。把前一步的 `Owner results` 独立摘要填入 `results_pin`。本地采集需要验收目录以及对应第二卷上的见证。输出不复制真实文件系统的目录标识、安装凭据或发布批准，但含用例的工作区明文，仍应保管好。

```bash
python3 -I -S -B examples/l1-owner/replay_cases.py capture \
  --tests "$lab/acceptance/tests" --expect-results "$results_pin" \
  --witness-base "$WITNESS_OUT" --out "$lab/cases"
```

独立保存输出的 `Owner cases` 为 `cases_pin`。复核需要可信工具和已验证的内核，不能由待检查的记录指定它们。可使用前面构建的发行目录。下面先用独立保存的 `build_pin` 验证清单再取出预期的可执行文件摘要。

```bash
python3 -B scripts/l1_deploy.py verify --release "$release" --expect-build "$build_pin"
kernel_pin="$(python3 -I -S -B -c 'import json,sys; print(json.load(open(sys.argv[1]))["files"]["agent-guard-kernel"])' "$release/manifest.json")"
python3 -I -S -B examples/l1-owner/replay_cases.py replay \
  --cases "$lab/cases" --expect-cases "$cases_pin" \
  --kernel "$release/agent-guard-kernel" --expect-kernel "$kernel_pin"
```

工具核对所有端点、描述符表、部署图和见证链。它重新检查每一页的历史，把原始请求、已选字节和当时的测试材料送入 Lean 内核，再与记录的请求和回执摘要比较。本次标准验收中有 145 条已选记录、147 帧。143 条有客户端汇总可比，另 2 条属于刻意丢失汇总的场景。后两条只核实选择结果，不推断客户端收到回执。拒绝记录不参与提交数。实验开发包另含 20 组双 Vim 连接的 100 条选择。重算过程不重跑系统调用和外部测试，不能单独认证谁产生了输入。

若要复核编译对应关系，可在另一个受信源码副本的 `kernel` 内执行 `lake build agent-guard-l1`，传入 `.lake/build/bin/agent-guard-l1` 的规范绝对路径，保留原始 `kernel_pin`。字节不一致会在执行前终止。相同字节说明这次构建可复现。编译器语义仍需信任。
