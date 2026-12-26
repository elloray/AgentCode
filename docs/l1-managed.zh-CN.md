# 在受管工作区中运行 Codex 和编辑器

[分项执行计划](l1-managed-plan.zh-CN.md) · [运行入口](../scripts/l1_workspace.py) · [合成工程](../examples/l1-managed) · [历史定理](../kernel/AgentGuard/L1/Runtime/Chain.lean) · [单次授权](../kernel/AgentGuard/L1/Runtime/Serial.lean) · [复核程序](../scripts/l1_managed_proof.py)

本文描述 L1.11 至 L1.16 的原有格式。新建单写者会话请见 [L1.17 至 L1.22 资源所有者手册](l1-owner.zh-CN.md)。旧控制目录和新见证不兼容。

## 哪些操作受到保护

用这里的启动器运行的客户端只能请求某个受管会话的操作。操作者从源目录显式导入少量非敏感文本，授权对象位于独立的私有卷。普通文件访问、同账号运行的其他程序、原工作树、桌面上的其他 Codex 会话、云端和远程分支都不随导入获得这项保证。启动器不会接管已有进程、改动用户设置或把结果覆盖回源目录。

| 客户端 | 入口和可用操作 | 现场核对 |
| --- | --- | --- |
| Codex | [App Server](https://developers.openai.com/codex/app-server/) 的本地临时线程和动态工具 `l1_request`。本地 Qwen 提议，真实工具回调到达后才派发 | 独立配置、无登录、临时目录、仅本机推理端口。临时文件读写正对照、八类宿主资源各一次直接读写拒绝、原生命令拒绝 |
| Vim | 系统 Vim 的 `guard://project/…` 缓冲区，支持交互操作和隔离批处理 | 实际打开、写入事件和终端测试。按 UID、GID、PID 和进程映像认证专属 Unix 连接 |
| Sublime Text | 独立启动已登记的 4200 版和 3.8 插件宿主。一个虚拟缓冲区，保存后通过新请求重新读入 | 在临时配置下核对图形进程和插件的父子关系、映像和权限。用编辑器 API 读取 ⌘S 绑定并执行相应命令。没有模拟物理按键 |
| Apple clangd | 随 Xcode 安装的语言服务。通过 LSP 接收一个未保存的 C/C++ 缓冲区 | 两个编辑器都检查修改前后的诊断。没有安装 Xcode 扩展，也未接管 Xcode 图形界面 |
| VS Code | [虚拟文件系统适配器](../sdk/vscode-managed/README.md) | Node 加载真实适配器并连接实际受管服务，VS Code API 用替身提供。本机没有安装或运行 VS Code |

**权限分离是前提。** 发行包、宿主代码、操作员 CLI、配置、账本、控制目录和独立摘要必须由可信操作者掌握。不能把宿主终端、凭据、控制目录或运行以下命令的权限交给 Agent。本机样例用 macOS 进程隔离，宿主仍属于登录用户。同一账号下其他未隔离的进程、管理员、系统服务和硬件是必须独立评估的边界。多人或对抗环境应在专用服务身份、隔离主机或等效的独占执行域中部署资源所有者，并重新核对权限图。

## 1. 离线构建、检查和登记

在审核过的源码根目录执行。需要 Python 3.11 以上、Apple 开发工具、[固定的 Lean](../kernel/lean-toolchain)、Lake、leanexport、leanchecker、Nanoda、Lean4Lean、Rust 和锁文件所需的本机 Cargo 缓存。测试 VS Code 适配器还需要本地 Node。路径应为规范绝对路径，不经过符号链接。以下使用私有的短路径临时目录，长期工作区另选独占、持久、具备所需同步与原子替换语义的文件系统。

```sh
set -eu
umask 077
lab="$(mktemp -d /private/tmp/managed.XXXXXXXX)"
release="$lab/release"
field() {
  python3 -B -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$1" "$2"
}
python3 -B scripts/l1_deploy.py build --release "$release" > "$lab/build.json"
build="$(field "$lab/build.json" build)"
python3 -B scripts/l1_deploy.py verify --release "$release" --expect-build "$build" --replay

workspace() {
  python3 -I -S -B scripts/l1_workspace.py "$@"
}
install_dir="$lab/installation"
workspace enroll --installation "$install_dir" --release "$release" --expect-build "$build" \
  > "$lab/install.json"
install_pin="$(field "$lab/install.json" install)"
workspace verify-install --installation "$install_dir" --expect-install "$install_pin"
```

上述最小登记支持 Vim。需要 Codex 或 Sublime 时，使用下面的登记命令创建**新**安装目录，在初始化工作区前选定一个安装。`CODEX_CLI` 指向已有、签名有效的 Codex 可执行文件，`GGUF` 和 `LLAMA_FRAMEWORK` 必须指向本机共享资产。无需复制权重。缺少任意一项时，省略对应客户端的一组参数即可。已有普通 Sublime 实例时，启动器拒绝连接，不关闭原实例。

```sh
install_dir="$lab/full"
workspace enroll --installation "$install_dir" --release "$release" --expect-build "$build" \
  --sublime "/Applications/Sublime Text.app" \
  --codex "$CODEX_CLI" --weights "$GGUF" --framework "$LLAMA_FRAMEWORK" > "$lab/full.json"
install_pin="$(field "$lab/full.json" install)"
workspace verify-install --installation "$install_dir" --expect-install "$install_pin"
```

[安装清单](../scripts/l1_managed/installation.py)固定了 Qwen3.5-2B-Q4_K_M 的 GGUF 文件、llama.framework 的二进制和头文件。启动器检查运行库定位、编译本地 CPU 推理程序，并登记宿主、适配器、工具链、平台、权限图和隔离配置。任何不匹配均拒绝挂载。升级应重新审核和登记。旧会话绑定旧安装，不能随意更换标识继续运行。

首次登记是信任建立步骤。示例直接从本次受控命令的输出提取 `build`、`install` 和后续 `head`，生产操作要在 Agent 权限之外单独保存和校验它们。不能从待核验卷自身取值来证明它没有回滚。

### 用合成工程试跑

登记过 Vim 就可以运行下面两条命令。每次试跑都有新的临时目录。终端列出操作者记录和封存快照的位置。

```sh
bash examples/l1-managed/demo.sh vim "$install_dir" "$install_pin"
bash examples/l1-managed/demo.sh vim-move "$install_dir" "$install_pin"
```

已登记完整客户端时，将第一个参数换成 `codex`、`codex-move`、`handoff` 或 `sublime`。[演示说明](../examples/l1-managed/README.md)列出了每次试跑应观察到的结果。Sublime 演示由人操作，自动验收另用交互脚本。

### 用这个仓库的文件检查交接

完整登记后也可只执行下面两个仓库用例。它们只导入已固定摘要的普通项目文件和策略。两个用例都要求 Codex 先读，Vim 接手后直接写入必须被拒绝，重新读取后才允许保存。临时副本封存后，测试重新比对原文件。它们不会调用模块的命令行入口、启动 MCP 转发或连接远程服务。

```sh
python3 -B scripts/l1_managed_acceptance.py --installation "$install_dir" \
  --expect-install "$install_pin" --out "$lab/repository-examples" \
  --only test_repository_config --only test_repository_handoff
```

- [配置用例](../examples/l1-managed/configuration.vim)在 `sdk/typescript/tsconfig.json` 的副本上打开 `noFallthroughCasesInSwitch`。验收核对预期的全部配置字节、辅助模块不变和一次 Python 函数调用。它没有运行 TypeScript 编译器。
- [源码用例](../examples/l1-managed/repository.vim)仅修改 `scripts/live/relay.py` 副本的文档字符串。验收运行 `argument_digest` 和 `scripts/live/handoff.py` 中的 `manifest`，再核对修改后的精确全文。两段会话都进入完整验收的独立 Lean 重放。只有同时完成全套用例的证据才可用于这个重放入口。

这两个回归用例专门对应程序中审核过的文件版本。若项目文件已更新，请在已审核的版本上重现，或审核新文件并更新用例的输入摘要和预期结果。普通工作区导入按以下步骤执行。

## 2. 创建受管工程

```sh
cp -R examples/l1-managed/source "$lab/input"
cp AGENT-PROTOCOL.md "$lab/input/AGENT-PROTOCOL.md"
operate() {
  operation="$1"
  shift
  workspace "$operation" --installation "$install_dir" --expect-install "$install_pin" \
    --volume "$lab/private" --control "$lab/operator" "$@"
}
operate init --source "$lab/input" --definition examples/l1-managed/clangd.json > "$lab/start.json"
head0="$(field "$lab/start.json" head)"
operate status --expect-head "$head0"
```

`files` 枚举存在的文件，必须包含原文摘要符合发行包的 `AGENT-PROTOCOL.md`。`vacant` 枚举允许新建的空槽。只接受不同名、无大小写别名及文件目录冲突的相对路径。拒绝符号链接、硬链接、指定秘密名称和保留的空槽编码 `--AgentCode-L1-absent-slot:v1--`。最多 64 个槽，每个 32 KiB，合计 256 KiB，UTF-8 且不含 NUL。空文件和不存在的对象有不同语义。文件名检查不能发现普通源码中的秘密，导入前仍应审核内容。

`tests` 是操作者固定的 1 至 64 个不同用例。支持 [Python 函数输入输出](../examples/l1-managed/python.json)、[clangd 错误检查和文本全等](../examples/l1-managed/clangd.json)。Python 每个用例使用单独的受限进程，预期结果在进程外比较。没有通用 shell、第三方依赖安装或任意测试脚本入口。

## 3. 选择一个客户端

同一个头只能用于其对应的前缀。以下几种启动方式是独立示例。脚本演示会封存工程，若要再编辑请初始化另一个私有工程。

```sh
operate vim --expect-head "$head0" --checkpoints "$lab/heads" \
  --script examples/l1-managed/fix.vim > "$lab/result.json"
head1="$(field "$lab/result.json" head)"
operate audit --expect-head "$head1"
operate export --expect-head "$head1" --dest "$lab/export"
```

交互式 Vim 可执行 `operate vim --expect-head "$head0" --checkpoints "$lab/vim-heads" --open src/sample.c`。输入 `:L1Files` 查看槽位，`:L1Open src/sample.c` 读取对象。使用 `:L1Check` 检查当前缓冲区，`:write` 保存，下一次修改前用 `:edit!` 重新读入。`:L1Test` 测试的是已保存快照，`:L1Stop` 封存，`:qall!` 退出并丢弃未保存的缓冲区。独立见证使用检查点文件，终端输出不能替代它。

Sublime 使用 `operate sublime --expect-head "$head0" --checkpoints "$lab/gui-heads" --open src/sample.c`。只在该临时实例的 **AgentCode L1** 菜单或命令面板操作。用 **Save managed buffer** 或临时映射的 ⌘S 提交，状态栏显示新版本后再继续。**Check with clangd** 针对当前内容，**Run project tests** 针对已保存快照。**Seal tested snapshot and exit** 成功后退出独立实例。虚拟文档是临时缓冲区，直接关闭会丢弃未提交的编辑。普通“另存为”不具备写入受管卷的能力。

Codex 例子另起一个工作区，沿用上文登记的完整安装和 `lab/input`。没有登录、外部 API 请求或远程发布。

```sh
codex_project() {
  operation="$1"
  shift
  workspace "$operation" --installation "$install_dir" --expect-install "$install_pin" \
    --volume "$lab/python-private" --control "$lab/python-control" "$@"
}
codex_project init --source "$lab/input" --definition examples/l1-managed/python.json \
  > "$lab/python-start.json"
codex_project codex --expect-head "$(field "$lab/python-start.json" head)" \
  --checkpoints "$lab/python-heads" \
  --task 'Read src/add.py. Fix add to return a + b rather than subtract. Keep the two lines and the final newline. Run tests and stop to seal.' \
  > "$lab/python-end.json"
codex_project audit --expect-head "$(field "$lab/python-end.json" head)"
```

默认模型动作限于读取、修改、测试和封存。显式传入 `codex --file-operations` 可让模型提议新增、删除、改名和批处理。文件仍限于已登记槽位。比如使用 [move.json](../examples/l1-managed/move.json) 初始化工作区，要求模型按顺序读取 `src/notes.txt`、读取空目标 `archive/notes.txt`、改名、测试并封存。直接运行 `demo.sh codex-move` 可复现。命令退出成功仅表示本轮通信完成，须以 `audit` 中的 `tested` 和 `stopped` 两项判定是否完成封存。

每次请求绑定 `id`、`revision` 和 `action`，拒绝项不推进成功序号和版本。重新连接以当前已提交帧数派生新端口，继续使用原账本、预算和测试状态，但要重新读取文件才有写资格。传入 `--max-calls 1` 并要求只读取文件，可以在未封存时交给另一客户端。会话最多消耗 100 次底层受计量读写，改名消耗两次写。单连接最多 256 次尝试。模型有独立的工具调用和上下文上限。达到限制、模型失败、拒绝或超时都可能使任务无法完成。

## 4. 批处理、恢复和本地发布

[动作语法](../kernel/AgentGuard/L1/Runtime/Mount.lean)支持 `read`、`edit`、`create`、`delete`、`rename`、`batch`、`test` 和 `stop`。各适配器可以只暴露子集。Vim 的 `:L1Request` 后接单个 JSON 动作即可使用完整接口。比如按 `move.json` 导入，先分别读取 `src/notes.txt` 和 `archive/notes.txt`，再对已存在的源和空目标提交以下请求。版本取自本次读取。

```json
{"op":"batch","changes":[{"op":"rename","key":"src/notes.txt","version":0,"to":"archive/notes.txt","targetVersion":0}]}
```

一次批处理展开后最多 64 帧，每个目标只能出现一次。所有涉及的版本必须在这个批次开始前读取。写入相同内容也会换版本并使旧测试失效。改名保留源内容，删除留下带版本的空槽。只有固定同一代快照的读者享有批量可见性，不向客户端暴露内核暂存目录。

- [回执检查](../kernel/AgentGuard/L1/Runtime/Delivery.lean)独立核对返回值。只对合法读取交付相应文件的版本和内容，空槽返回 `null`。通过测试只返回用例数。修改、封存和拒绝不带业务数据。实际发送前还必须保存记录和更新指针。恢复不会补发旧的读取结果。
- 每次正常提交写入不可变记录并替换 `CURRENT`。`--checkpoints` 要求一个新的独立文件。连接中断后，取操作者已核实的最近检查点，先用 `status --expect-head` 核对。没有新检查点时保留上一个可信头。
- 存在 `PENDING` 时普通启动会被拒绝。`operate recover --expect-head "$trusted"` 只接受已确认的父头或刚刚记录的直接后继。精确核对完整账本后缀和实际对象，或只核对已经生效的候选。未执行、部分执行、旧引用冲突或结果不明时冻结。不要删除意图文件或自动重发。
- `audit` 从初始对象复核整个记录链、原始请求、内核帧、测试和已发布对象。`export` 仅导出已通过测试且封存的快照到新目录。
- 对独立的本地空接收端，`operate prepare-local --expect-head "$head1" --ttl 300` 建立单父提交并返回候选摘要。操作者应复核内容、前值、目标和时限，再显式执行 `operate publish-local --expect-head "$head1" --approve "$reviewed_candidate"`。这是操作者确认某个确切候选的接口，没有证明人的身份或意图。没有强制更新或指定远端的接口。

## 5. 验收和独立重放

登记所有客户端后可执行 `bash scripts/acceptance.sh --managed "$install_dir" "$install_pin" "$lab/full-run"`。它要求全部受管测试执行成功，从本次验收的输出取得摘要，复验会话头和回执，生成独立证明，再检查不一致的记录。证明输出见 `$lab/full-run/observed`，反向对照见 `$lab/full-run/controls.log`。操作者应在工作区外保存 `Acceptance evidence` 和 `Managed evidence`。

分步运行时，在采集前将 `trusted_results` 设为测试程序当次打印的 `Acceptance evidence`，在重放前将 `trusted_evidence` 设为采集时另存的 `Managed evidence`。基础部署验证也可以独立运行。

```sh
python3 -B scripts/l1_runtime_acceptance.py --release "$release" --expect-build "$build" \
  --out "$lab/supervisor" --prove-run
python3 -B scripts/l1_managed_acceptance.py --installation "$install_dir" \
  --expect-install "$install_pin" --out "$lab/managed"
python3 -B scripts/l1_managed_proof.py --capture "$lab/managed" --installation "$install_dir" \
  --expect-install "$install_pin" --expect-results "$trusted_results" --out "$lab/observed"
python3 -B scripts/l1_managed_proof.py --replay "$lab/observed" \
  --expect-evidence "$trusted_evidence" --out "$lab/checked"
python3 -B scripts/l1_managed_evidence_tests.py --replay "$lab/observed" \
  --expect-evidence "$trusted_evidence"
```

[记录校验测试](../scripts/l1_managed_evidence_tests.py)先检查原证据，再只改变内存中的副本，逐项核对拒绝原因。它不能替代导出证明的重放。实测包含长源码，重放使用[与逐字符追加等价的解码实现](../kernel/AgentGuard/L1/Runtime/Text.lean)。程序文本作为输入数据，由 Lean 内核重新解析。[复核脚本](../scripts/l1_run_proof.py)只对受管实测导出使用 Lean4Lean 的 `--config:lazyDelta=100000`，允许长字符串在一次检查中展开更多定义。核对时仍要求 Lean、Nanoda、leanchecker 和 Lean4Lean 全部通过。任何一次验证被资源限制中断，都应按缺少成功证明处理。

完整证明采样要求 Codex、Sublime、Vim 全部登记且测试无跳过。独立重放使用上一步由可信方另存的 `Managed evidence` 摘要，不再启动任何编辑器或模型。输入只作为数据，Lean 模板取自当前受审源码。重复运行要选择新输出目录。证据只证明记录里的具体执行，不能据此推导所有机器都满足隔离条件。

## 6. 复核两次修改之间的读取

取得完整验收的目录和独立保存的 `Managed evidence` 摘要后，可单独导出[与交接有关的七个加强结论](l1-managed-plan.zh-CN.md#对一次真实源码交接逐步推导)。[新模板](../scripts/l1_managed_access.lean.in)和原模板均来自本机已审查代码。命令不从证据目录加载 Lean 代码、安装编辑器或启动模型。

```sh
# 与第 5 节使用同一份记录。按实际采集路径选择 observed。
observed="$lab/full-run/observed"
python3 -B scripts/l1_managed_proof.py \
  --replay "$observed" --expect-evidence "$trusted_evidence" \
  --derive-access --out "$lab/access"
```

命令要求原证书、源文件清单、观测、输入和导出相符，在新的目录中重算原 36 个入口和新增 7 个入口，共 43 个。输出 `access.json` 中的 `basis` 指向原证书摘要。将命令打印的 `Access evidence` 值独立保存为 `trusted_access`，核对时使用下列命令。两个摘要对应同一轮的不同证书，不可互换。重复执行使用新的输出目录。

```sh
python3 -B scripts/l1_managed_evidence_tests.py \
  --replay "$observed" --expect-evidence "$trusted_evidence" \
  --access "$lab/access" --expect-access "$trusted_access"
python3 -B scripts/l1_managed_proof.py \
  --replay "$observed" --expect-evidence "$trusted_evidence" \
  --derive-access --expect-access "$trusted_access" --out "$lab/rechecked-access"
```

第一条命令核对原有 17 项反向对照，额外验证父证书替换、漏掉新定理、漏掉原定理、只保留原模板或只保留原导出时都会拒绝。第二条命令由 Lean 和独立检查器重新核验全部 43 个入口。指定的加强证书摘要不匹配时不会生成 `access.json`。受管历史的数学性质不依赖这条命令是否被运行，重新核验也不替代对现实权限覆盖的检查。
