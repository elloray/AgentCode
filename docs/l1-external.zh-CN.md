# L1 双路裁决、本机运行与恢复

[分项执行计划](l1-external-plan.zh-CN.md) · [操作者入口](../scripts/l1_authority.py) · [客户端入口](../scripts/l1_authority_client.py) · [一键验收](../scripts/l1_external_verify.sh)

## 当前保证

本地配置名为 `authority-local`。可保护的是**在登记中导入的逻辑对象、登记决定和为该登记新建的本地裸库**。原工作树仍是独立副本。客户端获得一对预先打开的管道，无权给自己授予审批身份。

这条路径信任本机 macOS 和操作者账号。桌面管理员有能力同时更换程序、还原存储、改变权限、操纵时钟和显示，因此当前发行包拒绝抗桌面失守等级。工作目录、安装目录、权威目录、三个日志和 Git 接收库要由操作者保管。不要把此 CLI 或操作者终端作为 Agent 的任意命令执行工具。

```text
受管 Codex / Vim / Sublime Text
    │ 只提交 id、revision、action
    ▼
已降权的数据进程 ── 固定管道 ──► Lean A 与 Rust B
    │                              │
    │ ◄──── 原文一致的 A、B 票 ────┘
    ▼
选择器 → 两路持久记录 → 读回核对 → 登记记录 → 消费回执 → 受限回复
                                    │
               独立操作者入口 ──► 复核差异 → 批准 → 占用 → Git 条件更新
```

每个数据会话预先创建两个受限检查进程。降权后的服务只能独占新建 `NNNN.row`，不得改写旧记录或产生 `NNNN.admin`。检查端没有原始存储访问权。按 [Lean 表](../kernel/AgentGuard/L1/External/SessionPort.lean)区分数据记录和管理记录，恢复同时检查名称、序号、父摘要、内容、票和前缀。任一检查端退出均中断服务。

## 先试合成样本

从已复核的项目根目录执行下列 Bash 命令。需要 Apple Silicon、受支持的 macOS、Apple 开发工具、Python 3.11 或以上、仓库固定版本的 Lean 与 Lake、leanexport、nanoda_bin、leanchecker、lean4lean 以及本机已有的 Rust 离线缓存。构建固定关联的动态库摘要，更换链接器后可能拒绝构建。请在新平台独立审核后再维护该固定值。

```bash
set -euo pipefail
umask 077
lab="$(mktemp -d /private/tmp/l1-external.XXXXXXXX)"
authority_field() {
  python3 -I -S -B -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$1" "$2"
}
authority_cli() {
  python3 -I -S -B scripts/l1_authority.py "$@"
}
release="$lab/release"
authority_cli build --grade authority-local --out "$release" --proof-dir "$lab/proofs" > "$lab/build.json"
build_pin="$(authority_field "$lab/build.json" build)"
base=(--grade authority-local --release "$release" --expect-build "$build_pin")
authority_cli preflight "${base[@]}"
bash examples/l1-external/demo.sh pipe "$release" "$build_pin"
```

示例只使用固定的两文件合成项目，把 `src/add.py` 中的减法改成加法。只有新建的临时接收库、预期的唯一差异和指定的文本用例能进入示例自动审批。它打印 `run.json` 所在目录和独立复核所需的摘要，不会触碰现有仓库引用。运行目录应为外部私有绝对路径，不能有符号链接。长期使用时把发行包、登记和最新检查点的可信摘要分开保管。不要从待验证的目录本身取回“预期”值。

## 接入已登记的客户端

沿用[受管安装登记步骤](l1-owner.zh-CN.md#构建和试跑)为**当前版本**生成 `installation` 和 `install_pin`。该登记对应已有受管客户端发行包，和上面的双路裁决发行包有各自独立的摘要。Codex 使用现有本机 CLI、共享模型和运行库，Sublime Text 需要登记已安装应用。没有相应资产时使用 `pipe` 或已具备的客户端。不要因失败自动重用旧登记。VS Code 保留原适配器，本轮未下载或实测 VS Code。

```bash
bash examples/l1-external/demo.sh vim "$release" "$build_pin" "$installation" "$install_pin"
bash examples/l1-external/demo.sh codex "$release" "$build_pin" "$installation" "$install_pin"
```

要检验仓库自身的受保护键，可运行[只读导入示例](../examples/l1-external/protected.py)。它复用上一阶段的 Vim 请求序列，比较原始文件前后字节、私有对象差异与审批前的真实目标引用。预期应拒绝 17 个违规请求和 3 个受保护空位，允许普通版本变更，完成 6 条文本断言。程序不批准或更新引用。

```bash
python3 -I -S -B examples/l1-external/protected.py "${base[@]}" \
  --installation "$installation" --expect-install "$install_pin" --out "$lab/protected"
```

以下使用另一份新登记，展示正式的操作顺序。每条记录使用独立私有路径。`--left`、`--right` 和 `--receiver` 可指定尚不存在的独立目录，默认位于 `--home` 下。父目录应已经存在。

```bash
mkdir -p "$lab/input/src"
cp AGENT-PROTOCOL.md "$lab/input/"
cp examples/l1-managed/source/src/add.py "$lab/input/src/"
spec="$PWD/examples/l1-external/text.json"
spec_pin="$(shasum -a 256 "$spec" | cut -d ' ' -f1)"
home="$lab/authority"
authority_cli enroll "${base[@]}" --home "$home" --project "$lab/input" \
  --spec "$spec" --expect-spec "$spec_pin" > "$lab/enroll.json"
origin="$(authority_field "$lab/enroll.json" origin)"
account=("${base[@]}" --home "$home" --expect-origin "$origin")
client=("${account[@]}" --installation "$installation" --expect-install "$install_pin" \
        --expect-epoch 0 --floor "$origin")
python3 -I -S -B scripts/l1_authority_client.py vim "${client[@]}" \
  --script "$PWD/examples/l1-external/fix.vim" > "$lab/client.json"
```

每份登记选一个客户端试跑，已停止的登记不再接收新会话。要用 Codex 或 Sublime Text，重新登记一份新样本，用下面一条替换前面的 Vim 命令。Sublime 的受管运行使用独立配置，只会在没有其他 Sublime 实例时启动。用户的旧会话保持原权限。

```bash
python3 -I -S -B scripts/l1_authority_client.py codex "${client[@]}" \
  --task 'Read src/add.py. Fix add to return a + b rather than subtract. Keep the two lines and the final newline. Run tests and stop to seal.'
python3 -I -S -B scripts/l1_authority_client.py sublime "${client[@]}" --open src/add.py
```

客户端报告固定标为 `authoritative=false`。操作者通过单独的入口读取决定。`--challenge` 返回时应核对原值，它只是请求关联值，不能代替独立认证或防止整机回退。

## 复核、审批和发布

```bash
authority_view() {
  local challenge
  challenge="$(python3 -I -S -B -c 'import secrets; print(secrets.token_hex(32))')"
  authority_cli inspect "${account[@]}" --challenge "$challenge" --floor "$1" > "$2"
  [[ "$(authority_field "$2" challenge)" == "$challenge" ]]
  cat "$2"
}
authority_view "$origin" "$lab/status.json"
floor="$(authority_field "$lab/status.json" floor)"
authority_cli review "${account[@]}" --expect-epoch 0 --ttl 600 --floor "$floor" > "$lab/review.json"
python3 -I -S -B -m json.tool "$lab/review.json"
```

`review` 会准备本地候选对象，目标引用保持原值。核对登记、目标库、`refs/heads/main`、父提交、候选提交、树、测试用例、到期时间和完整差异。在受信终端确认后，操作者再运行下列命令。不要让模型输入、客户端回显或候选仓库指定批准值。

```bash
review="$(authority_field "$lab/review.json" review)"
floor="$(authority_field "$lab/review.json" floor)"
authority_cli approve "${account[@]}" --expect-review "$review" --floor "$floor" > "$lab/approved.json"
approval="$(authority_field "$lab/approved.json" approval)"
authority_cli publish "${account[@]}" --expect-approval "$approval" --floor "$approval" > "$lab/issued.json"
authority_view "$(authority_field "$lab/issued.json" floor)" "$lab/confirmed.json"
```

接收端限新建的 SHA-256 裸库。没有远端、钩子、附加引用或替换对象。接收时按实际对象逐个读取提交、父指针、树、目录、模式、路径和 blob，用对象编码重新计算标识。占用批准后，发令时再次读旧引用和本机时钟，再由 Git 在更新时比较旧引用。有效期单位为秒，范围 1 至 3600，等于到期时刻即失效。Git 完成更新的时间可能晚于发令时间。

## 撤销与恢复

- `--expect-epoch` 精确比较代际。撤销和重新启用都会增加代际，终止旧连接、清掉待交付回复、旧复核与批准，保留权威状态和预算。不得在已有发布占用时换代。
- `--floor` 检查**此前保管的日志头**是否仍在当前前缀中，允许合法后续推进。`origin` 只检查初始登记。每次收取新日志头都应另存。全体副本与所持检查点一并回退时，本机不能自行证明发生过回退。
- 普通拒绝返回 `ok=false`，不选中新页。已经提交但发送失败时不能假设没有生效。数据连接断开后重新检查状态，新的连接要重新读取当前版本。记录短写、缺失、越序、重名、内容冲突或错类时冻结。没有修复、覆盖或跳过缺失序号的入口。
- 操作者命令退出码 2 表示参数或操作被拒绝，退出码 3 表示无法可靠确定结果。中断和通信失败同样先按未知处理。读取 `inspect` 不会修复、重发或发布。`publication=unissued` 说明尚无已占用批准。`applied` 要求实际引用和完整对象重新符合记录。`unknown` 或核对失败时保全所有副本，停止后续发布。已占用的批准即使未收到更新回执也不会重发。
- 限定范围内的停机属于可接受的安全结果。完整外部部署还需要受信的机外恢复和撤销程序。[验收计划](l1-external-plan.zh-CN.md)列出了未放行的前提。

未发布的新登记可以用以下方式测试撤销。示例从代际 0 起步。

```bash
authority_cli rotate "${account[@]}" --expect-epoch 0 --state revoked --floor "$origin" > "$lab/revoked.json"
authority_cli rotate "${account[@]}" --expect-epoch 1 --state enabled \
  --floor "$(authority_field "$lab/revoked.json" floor)" > "$lab/active.json"
```

## 数据格式与限制

| 项目 | 本机约束 |
| --- | --- |
| 客户端 | 仅 `serve` 的 stdin 和 stdout，必须是预先打开的独占管道。每行一条 JSON。字段仅为 `id`、`revision`、`action`，拒绝重复键和角色字段。成功请求的 ID 需递增，修订号按底层操作数递增。 |
| 导入 | 仅列出的 UTF-8 文本与显式空位，最多 64 个槽位，单文件最多 32 KiB，合计最多 256 KiB。固定协议文件必须在清单中。禁止路径别名、保留空位覆盖、敏感名和不合法的键。导入前仍应人工排除正文中的秘密。 |
| 操作 | `read`、`edit`、`create`、`delete`、`rename`、`batch`、`test`、`stop`。变更须有同一连接的当前版本读凭据，写入消耗凭据。改名要读取源和空目标，计两个底层变更。 |
| 边界 | 会话读取及底层编辑累计最多 100 步，换代不重置。测试与停止单列。批内最多 64 帧，每次连接最多 256 个请求，整份历史最多 1,024 帧，页小于 1 MiB，单份日志最多 4,096 项且最多 192 MiB。其他大小或超时限制可能更早中止。 |
| 测试 | 只允许 1 至 64 条精确文本断言。`expected: null` 表示空位。任何变更使旧测试失效。合成加法示例检查完整源码文本，未执行该 Python 文件。当前配置不接收任意命令、外部测试报告、网络请求、远端推送或用户指定的 Git 目标。 |

## 一键验收和独立复核

在受信源码下执行。输出指向全新目录。`pipe` 无需模型或编辑器登记。`vim`、`codex` 和 `local-apps` 使用上面已登记的安装。最后可追加另一块已挂载本地卷上的全新绝对目录，启用跨文件系统测试。该测试只移动本轮合成目录来模拟不可用，不会卸载卷或切断电源。

```bash
bash scripts/l1_external_verify.sh pipe "$lab/pipe-check"
bash scripts/l1_external_verify.sh local-apps "$lab/app-check" "$installation" "$install_pin"
```

脚本在临时源码中构建，检查公理集合，重新导出全部证明和运行时子集，并用 nanoda、leanchecker 和 lean4lean 分别验证。之后执行故障注入、原生选择器、并发、预算、错误批准和安装替换等测试。再用固定的 [Lean 模板](../scripts/l1_external_observation.lean.in)证明一条完整的合成会话。已安装的程序只有在对应模式被选择且实测通过时才写进报告。机器负载会明显影响耗时，建议串行运行实测证明。

保留脚本在受信环境输出的 `Build`、`Report` 和 `Run` 三个摘要，依次赋给 `build_pin`、`report_pin` 和 `run_pin`。以下示例核对上一条 `local-apps` 的结果并从原始数据再生成证明。`pipe` 或 `vim` 的路径分别换成 `test_evidence` 或 `test_vim`。

```bash
out="$lab/app-check"
python3 -I -S -B scripts/l1_external_acceptance.py check --grade authority-local \
  --release "$out/release" --expect-build "$build_pin" --proof-dir "$out/proofs" \
  --results "$out/tests" --expect-report "$report_pin"
python3 -I -S -B scripts/l1_external_proof.py check --grade authority-local \
  --run "$out/tests/test_codex/run.json" --expect-run "$run_pin" --out "$lab/independent"
```

`run.json` 包含合成样本的三路记录原文、客户端摘要、实测回复摘要、审阅、批准、发令和接收结果。复核只从固定文件名载入数据，不读取样本给出的可执行文件或 Lean 源码。客户端字节摘要与管道内容的对应、Git 对象摘要、文件和进程观测由平台及采集器保证。Lean 核对这些输入上的状态转换，独立检查器核对证明项。结果不包含真实生产机、远程设备或高等级签发事实。
