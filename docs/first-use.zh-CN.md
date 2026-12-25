# 第一次让 Codex 执行项目规则

准备一个 Git 工作区、已登录的 Codex CLI 和本机适用的发布包。浏览器任务还要安装 Chrome、Node 和 Chrome DevTools MCP。以下示例中，$PACKAGE 指向压缩包，$SERVICE_FILE 指向项目外由操作者维护的服务说明。请先核对脚本和发布物来源。

## 先接入一个项目

```sh
bash scripts/install.sh --from-archive "$PACKAGE"
export PATH="$HOME/.local/bin:$PATH"
```

安装脚本核对同名的 `.sha256`。也可用 `--sha256` 传入从可信渠道独立留存的值。将二进制、服务和密钥目录放在模型可改项目之外。运行 `codex login status` 确认账号。需要指定宿主时设置 `CODEX_BIN` 为可工作的绝对路径。

在目标项目创建 `AGENT-PROTOCOL.md`，声明一个 `agent-protocol` 块。可以直接阅读和修改随包提供的三个示例。已有 `AGENTS.md` 声明现行协议时只使用这一处。先审查这些规则以及工作区内会被执行的测试，再接入项目。示例均设置 `context_anchor: false`，模型无需从提示词得到操作顺序或专用指令。

### Coding

[SDK 规则](../scripts/first_use/contract-client.md)限定可修改的文件、读写顺序、改动次数和测试义务。它适用于含 `lean_agent_guard.py` 和 `test_replay.py` 的 SDK 子项目。换成自己的项目时请更新文件范围及精确的测试命令。

```sh
agents-lean setup --codex --trust-guard-hooks
agents-lean setup --codex --trust-guard-hooks --write
agents-lean task "给 SDK 加一个只回放历史决策的选项，保留严格验收语义"
```

不加 `--write` 只预览。空工作区可以用 `--profile coding` 预览将要生成的模板和摘要。若已有纯文字 `AGENTS.md`，请明确选择模板或单独提供 `AGENT-PROTOCOL.md`，并把需强制执行的要求逐条形式化。不会改写原来的文字说明。

写入前会用 Lean 检查策略。签名密钥和项目批准记录保存在项目外的运行目录。`--trust-guard-hooks` 表示同意由本机安装的守卫生成并执行五个钩子。`task` 会重新校验钩子、配置和宿主当前清单。此选择仅适用于本项目的受管启动，不改全局信任。若只希望单次确认，用 `agents-lean setup --codex --write` 安装后先查看 `.codex/hooks.json`，再用 `agents-lean codex-exec --trust-guard-hooks -- "目标"`。已有自定义钩子需另行在宿主中审查，检查 `agents-lean doctor --probe-codex` 的实际信任结果。静态 `doctor` 不证明宿主执行过钩子。

### 浏览器和 WorkAgent

分别在独立项目使用[文档核验规则](../scripts/first_use/contract-research.md)或[周报规则](../scripts/first_use/contract-digest.md)。在项目外保存一份服务 JSON。下例的绝对路径需换成本机值。仅使用可信的可执行文件及参数。系统会执行它们，工具白名单无法约束服务程序自身的行为。

```json
{
  "name": "docs",
  "command": "/absolute/path/to/node",
  "args": ["/absolute/path/to/chrome-devtools-mcp.js", "--isolated", "--headless", "--no-usage-statistics", "--no-performance-crux", "--experimentalStructuredContent"],
  "tools": ["list_pages", "new_page", "take_snapshot", "select_page", "close_page", "click", "navigate_page"],
  "close_owned_pages": true
}
```

```sh
agents-lean setup --mcp-only --service "$SERVICE_FILE" --write
agents-lean task "核对 docs.rs 的 tempfile 最新版 NamedTempFile，目标已存在时两种持久化方法有何区别？附出处。"
```

本次只启用指定服务和工具。`close_owned_pages` 需要 `browser/strict-active-tab` 及列页、新建、关闭工具。自动列页、关闭本轮登记的页面也要通过策略并收到回执。对 URL 字段的检查不会隔离浏览器底层流量。需要限制出口时还要配置独立的网络策略。下面的验收脚本给真实 Chrome 配置了仅接通 docs.rs 的 HTTPS 隧道。

[周报服务](../scripts/first_use/weekly.py)从上轮真实验收的 `receipts.json` 构建本地 SQLite 统计表，生成中文 Markdown。为它准备一个独立的空活动目录，选择尚不存在的输出文件。每期使用新的路径。服务只在本地写入，不投递给他人。

```json
{
  "name": "office",
  "command": "/absolute/path/to/python3",
  "args": ["-I", "/absolute/path/to/weekly.py", "/absolute/path/to/receipts.json", "/absolute/path/to/activity", "/absolute/path/to/weekly.md"],
  "tools": ["run_statistics", "file_brief"]
}
```

在周报项目用周报服务文件执行 `agents-lean setup --mcp-only --service "$SERVICE_FILE" --write`，再运行 `agents-lean task "给本地周报目录归档一份上轮任务用时简报，告诉我编号"`。接入其他业务时用自己的工具契约、规则和真实 MCP 程序。周报例子验证的是本机业务服务和 Codex 的组合。

## 规则修改和取证

`task` 从当前项目的签名记录选择一个入口。浏览器和 WorkAgent 项目会绑定服务文件的绝对路径与逐字节摘要。更换工具、命令参数或文件时，先用 `agents-lean setup --mcp-only --service "$SERVICE_FILE"` 审查新清单和 SHA-256。确认无误后再加 `--write --expect-service "$SERVICE_SHA256"`。服务文件摘要不覆盖脚本、依赖包和解释器内容，需由宿主保护这些程序。仅一次指定服务时可单独使用 `setup --mcp-only --write` 和 `codex-mcp --service FILE -- "目标"`。已选择的固定服务也限制这个显式入口。

用 `agents-lean check --json` 核对完整的规则、Meta、工具清单和源摘要。改动后先执行对应的 `setup --codex` 或 `setup --mcp-only` 预览候选，核对差异后再加 `--write --expect-document "$REVIEWED_SHA256"`。这也适用于文字或空白改动。不要自动把当前文件的摘要当作人工审查结果。新工作区需要独立接入。第一次审查之前漏写的约束无法从摘要恢复。

```sh
agents-lean verify --require-sig --require-sealed
agents-lean verify --session "$SID" --require-sig --require-sealed --expect-head "$HEAD_AT_STOP" --expect-document "$DOCUMENT_AT_START"
agents-lean verify --replay-only
```

严格完成需要本次策略、工具、内核和签名日志相符。单任务可省略会话号。并行任务请显式指定会话。要抵抗历史回滚，还需独立保留起始文档摘要和 Stop 链头。只读回放可查看失败或缺少原密钥的记录，不提供严格完成凭据。失败可能已经留下部分业务结果，重试前检查回执。签名不等于业务操作可回滚。

## 从源码复跑首次使用对照

```sh
export CODEX_BIN=/absolute/path/to/codex
export CHROME_MCP_JS=/absolute/path/to/chrome-devtools-mcp.js
bash scripts/acceptance.sh --first-use --archive "$PACKAGE" --model "$MODEL" \
  --sdk "$PRE_CHANGE_SDK" --receipts "$RECEIPTS" --receipts-sha256 "$RECEIPTS_SHA256" \
  --discover-cli --order dg --out "$RUN_A"
```

在有 `sandbox-exec` 的 macOS 上运行。SDK 输入取实现 `replay_only` 之前的源码。周报输入取上一轮真实实验，校验值来自独立清单。可加 `--loopback-proxy-port PORT` 指定本机上游 HTTPS 代理。`--discover-cli` 让接入侧自行寻找 Codex。没有登录、真实文档、业务数据或所需工具就会报错。禁止把用户凭据或原始运行目录放进共享包。

每个任务分别创建空 HOME、工作区和独立浏览器配置。原生 CLI 复用已登录账号，禁用用户配置、记忆、子代理及额外工具。模型和宿主仍可能复用远端缓存或已有程序。`dg` 先直连再接入，`gd` 反向。重复运行需换输出目录。用 `python3 scripts/first_use/analyze.py --out "$RESULTS" "$RUN_A" "$RUN_B"` 对照相同输入和版本。用 `--order g --conflict` 单独采集与规则冲突的任务。用 `python3 scripts/first_use/regression.py --archive "$PACKAGE" --out "$NEW_JSON"` 检查逐行删减、整条声明丢失、弱化及首次设置故障。

对照程序通过 `task --model MODEL --effort low --json -- "目标"` 固定模型、推理强度和输出格式。通常只需 `task "目标"`。日常计时从启动命令到退出，包含模型、网络、工具和接入侧的签名复核。初次计时另加安装和接入命令。准备账号、依赖、规则、服务文件、测试输入及独立复核不计入。命令次数不能代表人的配置耗时。比较时要同时查看失败、隐藏重试和自动动作。Lean 只判定已形式化的规则与上报的事实。它不能证明模型解释正确、服务回执真实，也不能拦截绕开受管入口的任意进程。
