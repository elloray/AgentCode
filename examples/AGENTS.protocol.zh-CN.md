# 通用行为规范示例（`AGENTS.md`）

领域无关的 Agent 行为规范（适用于 Coding / 浏览器 / 办公 / 任意 MCP 与自研 WorkAgent）。
所有规范统一编译为 6 类通用规则原语，由 Lean 4 增量内核 O(1) 强制校验（定理 `checkFast_eq_allowed` 证明与全量日志规范 100% 等价，0 `sorry`）：

- 规则与状态保存在模型上下文之外，上下文压缩或幻觉不会丢规则；
- 只有真实执行成功的调用才记作前置证据（失败调用不算数）；
- 支持通过双向 MCP 代理、Claude Code / Cursor / Gemini CLI Hook 或 `protocol-serve` 接入；
- 事后随时可用 `agents-lean verify` / `agents-lean report` 离线重放并生成逐条规范合规证明书。

```agent-protocol
# 1. 可选内置预设（直接展开为同一套通用规则 IR）
presets: [browser/own-page, work/draft-before-send]

# 2. 开启确定性状态锚点回注（在工具返回后向模型注入极简状态摘要，对抗上下文压缩遗忘）
context_anchor: true

# 3. 可选工具别名映射
alias: write_file -> Write

# 4. 前置依赖 + 同参数绑定（“改文件前先读同一个文件”）
- id: read-before-edit
  before: Edit, MultiEdit
  require: Read
  where: earlier.arg.path == this.arg.path
  message: "修改文件前请先读取该文件。"

# 5. 跨文件前置 + 组合谓词（“改 src/auth/ 下非文档文件前，必须先看认证规范”）
- id: spec-before-auth-edit
  before: Edit, MultiEdit, Write
  when: this.arg.path starts_with "src/auth/" and not this.arg.path ends_with ".md"
  require: Read
  where: earlier.arg.path == "docs/auth-spec.md"

# 6. 带失效的 Past-LTL Since（“每次改完代码后必须重新通过测试才能 push”）
- id: test-since-last-edit
  before: git_push
  require: $host:test_pass
  invalidated_by: Edit, MultiEdit, Write

# 7. 因果禁忌 / 泛化污点（“读过敏感文件后禁止任何外发，直到人工解除”）
- id: no-leak-after-secret
  after: Read
  after_when: arg.path ends_with ".env" or arg.path contains "credentials"
  forbid: WebFetch, send_email, post_slack
  cleared_by: $host:declassify

# 8. 自定义多阶段工作流状态机（SOP）
- id: task-workflow
  workflow: explore
  transition: explore -> implement on $host:phase when arg.phase == "implement"
  transition: implement -> verify on $host:phase when arg.phase == "verify"
  forbid_in: explore -> Edit, Write, Delete, git_push
  forbid_in: verify -> Edit, Write, Delete

# 9. 基数上限与抗循环熔断（total | distinct_by <key> | consecutive_same <key>）
- id: anti-loop-edits
  limit: Edit, Write
  max: 5
  mode: consecutive_same path
  reset_by: $host:reset_loop

# 10. 无条件参数不变式护栏
- id: cap-transfer-amount
  deny: transfer_funds
  when: this.arg.amount > 10000
  message: "单笔金额超过 10000 直接禁止。"

# 自定义返回值提取器（支持 json_path | line_marker | after_prefix | key_value）
- extract: open_ticket
  out: ticketId
  after_prefix: "Ticket: "
  as_string: true
```

常用命令：
```sh
agents-lean check                                 # Lean 4 静态规则审计（查死锁/重名/不可达状态）
agents-lean status                                # 查看当前 O(1) 状态与抗压缩锚点
agents-lean simulate --agents-md examples/AGENTS.protocol.md --trace examples/trace.sample.json
agents-lean verify                                # 离线校验 SHA-256 哈希链并用 Lean 逐条重放
agents-lean report --format html --out cert.html
agents-lean protocol-serve                        # 常驻 NDJSON 侧车服务（供自研 Python/TS WorkAgent 调用）
```
