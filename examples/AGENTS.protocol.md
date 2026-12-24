# Universal Protocol Rules Example (`AGENTS.md`)

Domain-independent behavior protocols for ANY agent (Coding, Browser, Office/WorkAgent, MCP),
enforced in O(1) by the compiled Lean 4 kernel (`kernel/AgentGuard/Protocol.lean`, proven
equivalent to full-history semantics by `theorem checkFast_eq_allowed`, 0 `sorry`).

Rules live outside the model's prompt context — context compaction or hallucination can
never drop them, failed calls never count as evidence (`witness_ok`), and every decision
is replayable offline with `agents-lean verify` / `agents-lean report`.

```agent-protocol
# Optional built-in presets (compiled into the exact same Universal Rule IR)
presets: [browser/own-page, work/draft-before-send]

# Inject a compact deterministic state summary after tool calls so models stay anchored
# even after aggressive context compaction
context_anchor: true

# Optional tool alias normalization across different MCP/IDE ecosystems
alias: write_file -> Write

# 1) Prerequisite + Parameter Binding ("read before edit")
- id: read-before-edit
  before: Edit, MultiEdit
  require: Read
  where: earlier.arg.path == this.arg.path
  message: "Read a file before editing it."

# 2) Scoped Cross-File Prerequisite + Compound Matcher ("read spec before editing auth")
- id: spec-before-auth-edit
  before: Edit, MultiEdit, Write
  when: this.arg.path starts_with "src/auth/" and not this.arg.path ends_with ".md"
  require: Read
  where: earlier.arg.path == "docs/auth-spec.md"

# 3) Past-LTL `Since` with Invalidation ("tests must pass after latest edit")
- id: test-since-last-edit
  before: git_push
  require: $host:test_pass
  invalidated_by: Edit, MultiEdit, Write

# 4) Causal Prohibition / Generic Taint ("no outbound send after reading secrets")
- id: no-leak-after-secret
  after: Read
  after_when: arg.path ends_with ".env" or arg.path contains "credentials"
  forbid: WebFetch, send_email, post_slack
  cleared_by: $host:declassify

# 5) Custom Multi-Stage Workflow Automaton
- id: task-workflow
  workflow: explore
  transition: explore -> implement on $host:phase when arg.phase == "implement"
  transition: implement -> verify on $host:phase when arg.phase == "verify"
  forbid_in: explore -> Edit, Write, Delete, git_push
  forbid_in: verify -> Edit, Write, Delete

# 6) Cardinality / Anti-Loop Limits (total | distinct_by <key> | consecutive_same <key>)
- id: anti-loop-edits
  limit: Edit, Write
  max: 5
  mode: consecutive_same path
  reset_by: $host:reset_loop

# 7) Unconditional Parameter Invariant
- id: cap-transfer-amount
  deny: transfer_funds
  when: this.arg.amount > 10000
  message: "Transfers over 10,000 are unconditionally blocked."

# Custom output extractor (supports: json_path | line_marker | after_prefix | key_value)
- extract: open_ticket
  out: ticketId
  after_prefix: "Ticket: "
  as_string: true
```

Useful commands:
```sh
agents-lean check                                 # Static Lean 4 audit (deadlocks, dup IDs, unreachable states)
agents-lean status                                # Live O(1) state summary & context anchor
agents-lean simulate --agents-md examples/AGENTS.protocol.md --trace examples/trace.sample.json
agents-lean verify                                # Offline SHA-256 + Lean 4 replay
agents-lean report --format html --out cert.html
agents-lean protocol-serve                        # Warm NDJSON sidecar for custom Python/TS/Go WorkAgents
```
