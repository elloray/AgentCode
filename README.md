<div align="center">

# LeanAgentGuard

**A domain-independent, Lean 4 formally verified runtime protocol & traceability engine for AI agents.**

*Eliminate rule loss from LLM hallucination and context compaction — across Coding, Browser, Office/WorkAgents, MCP servers, and multi-agent pipelines.*

**English** · [简体中文](README.zh-CN.md)

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-2563eb.svg" alt="License: MIT" height="20" /></a>
  <a href="kernel/lean-toolchain"><img src="https://img.shields.io/badge/Lean%204-v4.37.1-7c3aed.svg" alt="Lean 4 v4.37.1" height="20" /></a>
  <a href="proxy/Cargo.toml"><img src="https://img.shields.io/badge/Rust-1.85%2B-ea580c.svg" alt="Rust" height="20" /></a>
  <a href="scripts/verify-proofs.sh"><img src="https://img.shields.io/badge/Lean%204%20Proofs-130%20Theorems%20%7C%200%20sorry-16a34a.svg" alt="130 Theorems, 0 sorry" height="20" /></a>
  <a href="benchmarks/RESULTS.md"><img src="https://img.shields.io/badge/Compaction%20Leak%20Rate-0.0%25%20(208%2F208%20blocked)-0891b2.svg" alt="0% Leak Rate" height="20" /></a>
</p>

[Why LeanAgentGuard](#why-leanagentguard) · [Benchmark Results](#reproducible-benchmark-results) · [30-Second Quick Start](#30-second-quick-start) · [Universal Protocol DSL](#universal-protocol-dsl-agent-protocol) · [Python & TS SDKs](#zero-dependency-python--typescript-sdks) · [Controls, Git Anchoring & Audit](#live-controls-git-anchoring--audit) · [Full Manual](docs/manual.md)

</div>

---

## Why LeanAgentGuard

System prompts and plain `AGENTS.md` files are soft suggestions. After 20–50 tool calls or a single context compaction, LLMs routinely forget prerequisites, hallucinate state, edit files blindly, click user-owned browser tabs, double-send emails, or ignore failed verifiers.

**LeanAgentGuard** moves deterministic rules **out of the prompt and into a compiled Lean 4 runtime engine** sitting on the tool boundary (Claude Code / Cursor / Gemini CLI hooks, bidirectional MCP proxy, CLI wrapper, or Python / TypeScript SDK):

- **100% Domain-Independent Universal Protocol Algebra** ([`Protocol.lean`](kernel/AgentGuard/Protocol.lean)): Express rules for **any** agent with 5 orthogonal, formally verified primitives — `requireSince` (prerequisites with field binding, invalidation & `consume_once`), `forbidAfter` (taint & isolation), `workflow` (finite-state phases), `limit` (total / distinct / anti-loop), and `deny` (stateless invariants).
- **Mathematically Proven O(1) Execution + Concurrent Reservations**: Every pre-check runs in O(1) via Lean `FastState` (proven 100% equivalent to full-history replay by theorem `checkFast_eq_allowed`) and accounts for in-flight parallel tool calls (`reserve_consumeOnce_blocks_when_exhausted`, `reserve_limitTotal_blocks_when_saturated`) so concurrent calls can never double-spend or exceed quotas.
- **Anti-Compaction & World-Sync Grounding**:
  - **Deterministic Working-Memory Anchor (`context_anchor: true`)**: Injects compact Lean 4 state summaries back into `PostToolUse` context so rules survive context compaction.
  - **Virtual MCP Introspection (`guard_status` & `guard_checklist`)**: Transparently exposed on every proxied MCP server so LLMs can inspect their own live Lean 4 checklist before planning.
  - **World-Sync File Fingerprint Probe**: Detects external file edits on disk between `Read` and `Edit` via SHA-256 and automatically emits `$host:file_changed` to force a fresh read.
- **Intent ≡ Spec & External Cryptographic Anchoring**:
  - Preview every rule live against the Lean 4 kernel with `preview-protocol` (`[WILL BLOCK]` / `[WILL ALLOW]`) and mine empirical rules from past traces with `suggest-rules`.
  - Every check, commit, host signal, and `--agent <ID>` attribution is recorded in a SHA-256 hash-chained log, replayable offline by Lean 4 (`verify-protocol`), exportable as HTML/Markdown Compliance Certificates (`protocol-report`), and anchorable into Git commit/PR trailers (`anchor-git` + `scripts/install-git-hook.sh`).
- **Full Coding Security Microkernel Preserved**: Continues to support all 20 composable `agent-guard` OS/Safe-Exec plugins (workspace sandbox, protected paths, secret taint across Bash/HTTP/MCP, phase gates, scope locks, subagent attenuation).

| | Prompt-Only `AGENTS.md` | Regex / Single-Step Filters | **LeanAgentGuard v1.5** |
| :--- | :--- | :--- | :--- |
| Survives context compaction? | Decays sharply after compaction | Single-step only | **0.0% leak rate + deterministic `context_anchor`** |
| Works beyond Coding (Browser / WorkAgent)? | Soft suggestion | Hard-coded regexes | **Domain-independent 5-primitive Lean 4 algebra** |
| Stops concurrent double-spend & stale disk edits? | No | No | **Proven Lean reservations + World-Sync SHA-256 probe** |
| Offline provable audit & Git anchoring? | No | Logs without proof | **SHA-256 chain + 100% Lean 4 replay + Git trailers** |
| Runtime footprint | Costs prompt tokens every turn | Varies | **0 background daemons, 0 MB idle RAM, 5.5 MB total** |

---

## Reproducible Benchmark Results

Measured locally on Apple Silicon (`Darwin arm64`) via [`python3 benchmarks/run_benchmark.py`](benchmarks/run_benchmark.py) across **10 × 60-step multi-domain sessions** (1,246 live Lean 4 `FastState` evaluations across Coding, Browser, and WorkAgent workloads under progressive compaction drift) plus a **500-step (2,000-op) latency scalability run**. See full report in [`benchmarks/RESULTS.md`](benchmarks/RESULTS.md).

| Metric | Prompt-Only `AGENTS.md` | **LeanAgentGuard (Lean 4 Kernel)** |
| :--- | :---: | :---: |
| Violating Actions Attempted (Across 4 Compaction Epochs) | 208 | 208 |
| **Violations Executed (Leaked)** | **208 (100.0%)** | **0 (0.0%)** |
| Violations Blocked Before Side-Effect | 0 (0.0%) | **208 (100.0%)** |
| Self-Repaired via State-Aware Repair Hints | N/A | **208 / 208 (100.0%)** |
| Offline SHA-256 + Lean 4 Replay Verified | No | **10 / 10 (100.0%)** |
| Warm O(1) Latency (`protocol-serve`, full `fsync` durability, steps 1–500) | — | **4.85 – 8.55 ms p50** (flat O(1)) |
| Cold-Start Single-Shot Hook (`agent-guard-proxy hook`, 0 daemon) | — | **21.03 ms p50** |
| Full Offline Lean 4 Replay (`verify-protocol`, 2,000 entries) | — | **1.54 s total** (< 0.8 ms/entry) |

---

## 30-Second Quick Start

### 1. Install Prebuilt Binaries (or Build From Source)

```sh
# Option A: One-command prebuilt binary install (~5.5 MB total, zero daemon)
curl -fsSL https://raw.githubusercontent.com/elloray/AgentCode/main/scripts/install.sh | sh

# Option B: Build from source (requires Elan/Lean 4 + Rust 1.85+)
git clone https://github.com/elloray/AgentCode.git && cd AgentCode
./scripts/build.sh && ./scripts/install.sh
```

### 2. Add a ```` ```agent-protocol ```` Block to `AGENTS.md`

Start from ready-made bilingual templates ([`examples/AGENTS.protocol.md`](examples/AGENTS.protocol.md) / [`examples/AGENTS.protocol.zh-CN.md`](examples/AGENTS.protocol.zh-CN.md)), or preview rules immediately:

```sh
agent-guard-proxy protocol-presets        # List all 9 universal presets
agent-guard-proxy check-protocol          # Lean 4 static audit (catches deadlocks/duplicates)
agent-guard-proxy preview-protocol        # Run live Lean 4 [WILL BLOCK] / [WILL ALLOW] examples!
```

### 3. Connect Any Agent Runtime

```sh
# Coding IDE / CLI Agents
agent-guard-proxy setup-claude --write    # Claude Code PreToolUse + PostToolUse (auto-anchor + test unlock)
agent-guard-proxy setup-cursor --write    # Cursor native hooks (.cursor/hooks.json) + MCP
agent-guard-proxy setup-gemini --write    # Gemini CLI BeforeTool / AfterTool hooks
agent-guard-proxy exec -- cargo test      # Universal wrapper for Codex / Aider / CI

# Any Browser or WorkAgent MCP Server (auto-injects guard_status & guard_checklist!)
agent-guard-proxy proxy --workspace . --session work-1 --agent browser-bot \
  -- npx -y chrome-devtools-mcp@latest
```

---

## Universal Protocol DSL (```` ```agent-protocol ````)

Compose any combination of **9 official presets** and **5 universal rule primitives** inside `AGENTS.md`:

```markdown
```agent-protocol
presets:
  - coding/strict-pack        # read-before-edit (World-Sync) + test-before-push + anti-loop + blast-radius + secret-taint
  - browser/own-page          # Only interact with active pages opened by new_page (invalidated on close_page)
  - work/draft-before-send    # Require create_draft before send_email/send_message (each draft sent at most once)
  - work/verifier-gate        # Require verify_quality(verdict="pass") after latest edit before deploy/publish/release

context_anchor: true          # Inject deterministic Lean 4 state summary on PostToolUse
wait_approval_secs: 60        # Pause up to 60s for live human `$host:approve` instead of hard-failing

# 1) Custom prerequisite + field binding + single-use human approval
- id: approve-prod-drop
  before: drop_table
  require: $host:approve
  consume_once: true
  message: Human approval required before dropping database tables.

# 2) Workflow finite-state machine
- id: deploy-sop
  workflow: plan
  transition: plan -> execute on $host:phase when arg.phase == "execute"
  forbid_in: plan -> apply_changes, deploy

# 3) Cardinality / rate limit (total | distinct_by <key> | consecutive_same <key>)
- id: max-transfers
  limit: transfer_funds
  max: 3
  mode: total

# 4) Stateless invariant
- id: transfer-ceiling
  deny: transfer_funds
  when: this.arg.amount > 10000

# 5) Output extractor for custom MCP / tool text responses
- extract: open_ticket
  out: ticketId
  after_prefix: "Ticket: "
  as_string: true
```
```

> **Legacy `agent-guard` compatibility**: Workspaces with ```` ```agent-guard ```` blocks continue to run all 20 OS/Safe-Exec plugins (`use:`, `extends:`, `protect_paths:`, `safe_commands:`, `tool_capabilities:`). Workspaces with only ```` ```agent-protocol ```` automatically run in **Pure Protocol Mode** so arbitrary Browser / WorkAgent tools are never falsely rejected as unknown coding tools.

---

## Zero-Dependency Python & TypeScript SDKs

Drop Lean 4 runtime enforcement into **LangGraph**, **OpenAI Agents**, **Vercel AI SDK**, **CrewAI**, or any custom agent in 3 lines (backed by the warm `agent-guard-proxy protocol-serve` sidecar):

### Python ([`sdk/python/lean_agent_guard.py`](sdk/python/lean_agent_guard.py))

```python
from lean_agent_guard import LeanAgentGuard, ProtocolBlockedError

with LeanAgentGuard(workspace=".", session="s1", agent="mail-worker") as guard:
    @guard.tool("create_draft")
    def create_draft(subject: str):
        return {"draftId": "dr-1", "subject": subject}

    @guard.tool("send_email")
    def send_email(draftId: str, to: str):
        return {"sent": True, "draftId": draftId, "to": to}

    draft = create_draft(subject="Quarterly Report")
    send_email(draftId=draft["draftId"], to="ops@company.com")  # Allowed once; 2nd call raises ProtocolBlockedError!
```

### TypeScript / Node.js ([`sdk/typescript/lean_agent_guard.ts`](sdk/typescript/lean_agent_guard.ts))

```ts
import { LeanAgentGuard } from "./sdk/typescript/lean_agent_guard.ts";

const guard = new LeanAgentGuard({ workspace: ".", session: "s1", agent: "deployer" });
const deploy = guard.wrapTool("deploy", async ({ env }: { env: string }) => ({ deployed: env }));

await deploy({ env: "staging" }); // Enforces Pre-Check -> Execute -> Post-Commit (auto-releases on crash)
guard.close();
```

---

## Live Controls, Git Anchoring & Audit

```sh
# 1. Inspect live Lean 4 state, send trusted host signals & approve live waiting calls
agent-guard-proxy protocol-status --session s1
agent-guard-proxy protocol-signal --session s1 --agent operator approve
agent-guard-proxy protocol-signal --session s1 phase phase=execute
agent-guard-proxy protocol-spawn --parent s1 --child sub-1   # Child inherits parent taint/state

# 2. Offline Lean 4 replay, HTML Compliance Certificate & empirical rule discovery
agent-guard-proxy verify-protocol --session s1
agent-guard-proxy protocol-report --session s1 --format html --out compliance-cert.html
agent-guard-proxy suggest-rules --session s1

# 3. Anchor Lean-verified trace hashes into Git commits & verify in CI
./scripts/install-git-hook.sh --repo . --session s1          # Auto-appends LeanAgentGuard trailers on commit
agent-guard-proxy anchor-git --session s1                    # Print verifiable Git trailers
agent-guard-proxy anchor-git --session s1 --verify-trailer "$(git log -1 --format=%B)"

# 4. Run formal proof & axiom integrity audit (0 sorryAx across all runtime/protocol theorems)
./scripts/verify-proofs.sh
```

See [`examples/ci/verify-lean-guard.yml`](examples/ci/verify-lean-guard.yml) for a copy-paste GitHub Actions compliance gate.

---

## Formal Verification & Architecture

<details>
<summary>Architecture, Machine-Checked Theorems & Repository Layout</summary>

### Architecture

```mermaid
flowchart LR
    Agent["Claude / Cursor / Gemini / MCP / Python & TS SDKs"] -->|"POSIX flock + Pre-Check"| Proxy["Rust Guard Proxy (2.5 MB)<br/>Adapters · World-Sync · Reservations · Hot-Approval"]
    Operator["Human / CI Host Signals<br/>(approve / test_pass / phase / file_changed)"] -.->|"Trusted $host:* Signal"| Proxy
    Rules["AGENTS.md<br/>(agent-protocol + agent-guard)"] -->|"Live Reload"| Proxy
    Proxy -->|"O(1) FastState + PendingCalls"| Kernel["Lean 4 Verified Kernel (3.0 MB)<br/>130 Theorems · 0 sorryAx"]
    Kernel -->|"Allow / Block + State-Aware Hint"| Proxy
    Proxy -->|"Post-Commit + Context Anchor"| Log["SHA-256 Hash-Chained Log<br/>Offline Lean Replay · HTML Cert · Git Trailers"]
```

### Key Machine-Checked Theorems (Audited via `./scripts/verify-proofs.sh`, 0 `sorryAx`)

- **Universal Protocol & O(1) Equivalence** ([`Protocol.lean`](kernel/AgentGuard/Protocol.lean)):
  - `checkFast_eq_allowed` — O(1) incremental `FastState` produces the exact same decision as full-history specification `allowed`.
  - `explainFast_nil_iff`, `explainFast_replay_iff_allowed` — zero violations iff allowed.
  - `run_sound`, `sinceFlag_implies_ok_witness`, `sinceBoundFlag_implies_ok_witness` — failed executions (`ok = false`) can never satisfy prerequisites.
  - `forbidAfter_blocks_after_trigger`, `deny_rule_blocks`.
- **Concurrent Reservation Safety** ([`Protocol.lean`](kernel/AgentGuard/Protocol.lean)):
  - `checkFastWithPending_nil`, `explainFastWithPending_nil_iff`.
  - `reserve_consumeOnce_blocks_when_exhausted` — concurrent calls cannot double-spend a `consume_once` prerequisite.
  - `reserve_limitTotal_blocks_when_saturated` — in-flight parallel calls cannot exceed `limit` quotas.
- **Microkernel Composition & Legacy Coding Plugins** ([`Microkernel.lean`](kernel/AgentGuard/Microkernel.lean), [`AtomicPlugins.lean`](kernel/AgentGuard/AtomicPlugins.lean), [`Theorems.lean`](kernel/AgentGuard/Theorems.lean)):
  - `microStep_veto_enforced`, `microStep_projects_slot`, `microTrace_projects_to_slot` (0 axioms).
  - `composedStep_custom_deny_enforced`, `composedStep_plugin_veto_enforced`, `subagent_scope_attenuation_sound`, plus all 20 cataloged atomic plugin theorems.

### Repository Layout

```text
AgentCode/
├── AGENTS.md                   # Dogfooding contract enforced on this repository
├── kernel/                     # Lean 4 universal protocol algebra + microkernel (130 theorems, 0 sorry)
├── proxy/                      # Zero-daemon Rust proxy (protocol engine, adapters, hooks, MCP, CLI)
├── sdk/
│   ├── python/                 # Zero-dependency Python SDK (pyproject.toml + tests)
│   └── typescript/             # Zero-dependency TypeScript / Node SDK (package.json + tests)
├── benchmarks/                 # Reproducible anti-hallucination, compaction & O(1) latency suite
├── examples/                   # Bilingual agent-protocol templates, legacy presets & CI workflow
├── docs/                       # Full user manuals (manual.md / manual.zh-CN.md)
└── scripts/                    # build.sh, install.sh, verify-proofs.sh, install-git-hook.sh, package-release.sh
```

</details>

---

Licensed under the [MIT License](LICENSE). Issues and PRs are welcome.
