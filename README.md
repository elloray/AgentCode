<div align="center">

# agents.lean

**Stop hoping LLMs follow prompts — enforce `AGENTS.md` with a Lean 4 kernel AI agents can't bypass.**

*Zero rule loss under context compaction · 100% math-checked tool calls · Replayable audit · Coding, Browser, WorkAgents & MCP*

**English** · [简体中文](README.zh-CN.md)

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-2563eb.svg" alt="License: MIT" height="20" /></a>
  <a href="kernel/lean-toolchain"><img src="https://img.shields.io/badge/Lean%204-v4.37.1-7c3aed.svg" alt="Lean 4 v4.37.1" height="20" /></a>
  <a href="proxy/Cargo.toml"><img src="https://img.shields.io/badge/Rust-1.85%2B-ea580c.svg" alt="Rust" height="20" /></a>
  <a href="scripts/verify-proofs.sh"><img src="https://img.shields.io/badge/Lean%204%20Proofs-156%20Theorems%20%7C%200%20sorry-16a34a.svg" alt="156 Theorems, 0 sorry" height="20" /></a>
  <a href="benchmarks/RESULTS.md"><img src="https://img.shields.io/badge/Simulated%20Leak%20Rate-0.0%25%20(208%2F208%20blocked)-0891b2.svg" alt="0% Simulated Leak Rate" height="20" /></a>
  <a href="scripts/fuzz_differential.py"><img src="https://img.shields.io/badge/Diff%20Fuzz-10%2C000%20checks%20%7C%200%20mismatches-0d9488.svg" alt="10,000 Diff Fuzz 0 mismatches" height="20" /></a>
</p>

[Why agents.lean](#why-agentslean) · [Benchmark Results](#reproducible-benchmark-results) · [30-Second Quick Start](#30-second-quick-start) · [Universal Protocol DSL](#universal-protocol-dsl-agent-protocol) · [Python & TS SDKs](#zero-dependency-python--typescript-sdks) · [Controls, Git Anchoring & Audit](#live-controls-git-anchoring--audit) · [Full Manual](docs/manual.md)

</div>

---

## Why agents.lean

System prompts and plain `AGENTS.md` files are soft suggestions. After 20–50 tool calls or a single context compaction, LLMs routinely forget prerequisites, hallucinate state, edit files blindly, click user-owned browser tabs, double-send emails, or ignore failed verifiers.

**agents.lean** moves deterministic rules **out of the prompt and into a compiled Lean 4 runtime engine** sitting on the tool boundary (Claude Code / Codex CLI / Cursor / Gemini CLI hooks, bidirectional MCP proxy, CLI wrapper, or Python / TypeScript SDK):

- **100% Domain-Independent Universal Protocol Algebra** ([`Protocol.lean`](kernel/AgentGuard/Protocol.lean)): Express rules for **any** agent with 5 orthogonal, formally verified primitives — `requireSince` (prerequisites with field binding, invalidation, `consume_once`, & **`valid_for_secs` TTL freshness**), `forbidAfter` (global & **per-entity bound taint isolation**), `workflow` (finite-state phases), `limit` (total / distinct / anti-loop / **`sum_of` aggregate numeric budgets**), and `deny` (stateless invariants).
- **Mathematically Proven O(1) Execution + Complete Concurrent Reservations**: Every pre-check runs in O(1) via Lean `FastState` (proven 100% equivalent to full-history replay by theorem `checkFast_eq_allowed`) and accounts for in-flight parallel tool calls across **every reservation branch** (unbound/bound/TTL `consume_once`, `total`, `distinctBy`, `consecutiveSame`, and `sum_of` budgets) with built-in governance self-protection (`AGENTS.md` / hooks / runtime dir), `$host:*` anti-spoofing, and Safe-Exec shell protection even in Pure Protocol Mode.
- **Lean-Driven OS-Level Sandbox Enforcement (`--os-sandbox`)** ([`os_sandbox.rs`](proxy/src/os_sandbox.rs)): Compiles live Lean 4 state (`phase`, `lockedScopes`, `protectedPaths`, `secretTainted`) directly into **macOS Seatbelt (`/usr/bin/sandbox-exec`)** or **Linux Landlock LSM** (with protected-path directory subtraction and strict fail-closed network isolation) so child processes launched via `exec --os-sandbox` cannot bypass Lean decisions even through raw Python/C syscalls.
- **Anti-Compaction & World-Sync Grounding**:
  - **Deterministic Working-Memory Anchor (`context_anchor: true`)**: Injects compact Lean 4 state summaries back into `PostToolUse` context so rules survive context compaction.
  - **Virtual MCP Introspection (`guard_status` & `guard_checklist`)**: Transparently exposed on every proxied MCP server so LLMs can inspect their own live Lean 4 checklist before planning.
  - **World-Sync File Fingerprint Probe**: Detects external file edits on disk between `Read` and `Edit` via SHA-256 and automatically emits `$host:file_changed` to force a fresh read.
- **Intent ≡ Spec & External Cryptographic Anchoring**:
  - Preview every rule live against the Lean 4 kernel with `preview-protocol` (`[WILL BLOCK]` / `[WILL ALLOW]`) and mine empirical rules from past traces with `suggest-rules`.
  - Every check, commit, host signal, and `--agent <ID>` attribution is recorded in a SHA-256 hash-chained log, replayable offline by Lean 4 (`verify-protocol`), exportable as HTML/Markdown Compliance Certificates (`protocol-report`), and anchorable into Git commit/PR trailers (`anchor-git` + `scripts/install-git-hook.sh`).
- **Full Coding Security Microkernel Preserved**: Continues to support all 20 composable `agent-guard` OS/Safe-Exec plugins (workspace sandbox, protected paths, secret taint across Bash/HTTP/MCP, phase gates, scope locks, subagent attenuation).

| | Prompt-Only `AGENTS.md` | Regex / Single-Step Filters | **agents.lean** |
| :--- | :--- | :--- | :--- |
| Survives context compaction? | Decays sharply after compaction | Single-step only | **0.0% leak rate + deterministic `context_anchor`** |
| Works beyond Coding (Browser / WorkAgent)? | Soft suggestion | Hard-coded regexes | **Domain-independent 5-primitive Lean 4 algebra** |
| Stops concurrent double-spend & stale disk edits? | No | No | **Proven Lean reservations + World-Sync SHA-256 probe** |
| Offline provable audit & Git anchoring? | No | Logs without proof | **SHA-256 chain + 100% Lean 4 replay + Git trailers** |
| Runtime footprint | Costs prompt tokens every turn | Varies | **0 background daemons, 0 MB idle RAM, 5.5 MB total** |

---

## Reproducible Benchmark Results

Measured locally on Apple Silicon (`Darwin arm64`) via [`python3 benchmarks/run_benchmark.py`](benchmarks/run_benchmark.py) across **10 × 60-step multi-domain sessions** (1,246 live Lean 4 `FastState` evaluations across Coding, Browser, and WorkAgent workloads under progressive compaction drift) plus a **500-step (2,000-op) latency scalability run**. See full report in [`benchmarks/RESULTS.md`](benchmarks/RESULTS.md).

| Metric | Prompt-Only `AGENTS.md` | **agents.lean (Lean 4 Kernel)** |
| :--- | :---: | :---: |
| Violating Actions Attempted (Across 4 Compaction Epochs) | 208 | 208 |
| **Violations Executed (Leaked)** | **208 (100.0%)** | **0 (0.0%)** |
| Violations Blocked Before Side-Effect | 0 (0.0%) | **208 (100.0%)** |
| Self-Repaired via State-Aware Repair Hints | N/A | **208 / 208 (100.0%)** |
| Offline SHA-256 + Lean 4 Replay Verified | No | **10 / 10 (100.0%)** |
| Warm O(1) Latency (`protocol-serve`, full `fsync` durability, steps 1–500) | — | **4.85 – 8.55 ms p50** (flat O(1)) |
| Cold-Start Single-Shot Hook (`agent-guard-proxy hook`, 0 daemon) | — | **21.03 ms p50** |
| Full Offline Lean 4 Replay (`verify-protocol`, 2,000 entries) | — | **1.54 s total** (< 0.8 ms/entry) |
| Differential Fuzzing (`scripts/fuzz_differential.py`, 10,000 checks) | — | **0 mismatches** (3,859 checks/s + 25/25 proxy replays PASS) |

> **Benchmark Methodology Note**: The table above measures local deterministic compaction-drift simulations where every tool decision and offline replay executes live through the compiled Lean 4 kernel. To run paired-arm evaluations against live frontier LLMs (`--provider gemini | anthropic | openai`), see [`evals/README.md`](evals/README.md) (offline CI baseline in [`evals/EVAL_RESULTS.md`](evals/EVAL_RESULTS.md)).

---

## 30-Second Quick Start

### 1. Install Prebuilt Binaries (or Build From Source)

```sh
# Option A: One-command prebuilt binary install (~5.5 MB total, zero daemon)
curl -fsSL https://raw.githubusercontent.com/elloray/agents.lean/main/scripts/install.sh | sh

# Option B: Build from source (requires Elan/Lean 4 + Rust 1.85+)
git clone https://github.com/elloray/agents.lean.git && cd agents.lean
./scripts/build.sh && ./scripts/install.sh
```

### 2. Add a ```` ```agent-protocol ```` Block to `AGENTS.md`

Start from ready-made bilingual templates ([`examples/AGENTS.protocol.md`](examples/AGENTS.protocol.md) / [`examples/AGENTS.protocol.zh-CN.md`](examples/AGENTS.protocol.zh-CN.md)), or preview rules immediately:

```sh
agent-guard-proxy init --profile protocol # Or --profile browser / work to scaffold agent-protocol
agent-guard-proxy protocol-presets        # List all 11 universal presets
agent-guard-proxy check-protocol          # Lean 4 static audit (catches deadlocks/duplicates)
agent-guard-proxy preview-protocol        # Run live Lean 4 [WILL BLOCK] / [WILL ALLOW] examples!
```

### 3. Connect Any Agent Runtime

```sh
# Coding IDE / CLI Agents (add `--portable` to emit team-shareable PATH-based Git configs!)
agent-guard-proxy setup-claude --write    # Claude Code PreToolUse + PostToolUse (auto-anchor + test unlock)
agent-guard-proxy setup-codex --write     # OpenAI Codex CLI .codex/hooks.json + config.toml (Bash / apply_patch / MCP; run /hooks to trust)
agent-guard-proxy setup-cursor --write    # Cursor native hooks (.cursor/hooks.json) + MCP
agent-guard-proxy setup-gemini --write    # Gemini CLI BeforeTool / AfterTool hooks
agent-guard-proxy doctor                  # Unified health check (audits agent-protocol + agent-guard + active hooks)
agent-guard-proxy exec --os-sandbox -- cargo test  # OS-sandboxed wrapper (macOS Seatbelt / Linux Landlock)
agent-guard-proxy sandbox-profile                  # Inspect live Seatbelt/Landlock policy derived from Lean 4 state

# Any Browser or WorkAgent MCP Server (auto-injects guard_status & guard_checklist!)
agent-guard-proxy proxy --workspace . --session work-1 --agent browser-bot \
  -- npx -y chrome-devtools-mcp@latest
```

---

## Universal Protocol DSL (```` ```agent-protocol ````)

Compose any combination of **11 official presets** and **5 universal rule primitives** inside `AGENTS.md`:

```markdown
```agent-protocol
presets:
  - coding/strict-pack            # read-before-edit (World-Sync) + test-before-push + anti-loop + blast-radius + secret-taint
  - coding/fresh-test-before-push # Require $host:test_pass after latest edit AND within 600s TTL
  - browser/own-page              # Only interact with active pages opened by new_page (invalidated on close_page)
  - work/draft-before-send        # Require create_draft before send_email/send_message (each draft sent at most once)
  - work/verifier-gate            # Require verify_quality(verdict="pass") after latest edit before deploy/publish/release
  - work/spend-limit              # Aggregate cumulative spend cap (sum_of amount <= 10000, fail-closed on negative/missing)

context_anchor: true          # Inject deterministic Lean 4 state summary on PostToolUse
wait_approval_secs: 60        # Pause up to 60s for live human `$host:approve` instead of hard-failing

# 1) Custom prerequisite + single-use human approval + 300s TTL freshness
- id: approve-prod-drop
  before: drop_table
  require: $host:approve
  consume_once: true
  valid_for_secs: 300
  message: Fresh human approval (within 300s) required before dropping database tables.

# 2) Workflow finite-state machine
- id: deploy-sop
  workflow: plan
  transition: plan -> execute on $host:phase when arg.phase == "execute"
  forbid_in: plan -> apply_changes, deploy

# 3) Cardinality / aggregate numeric budget (total | distinct_by <k> | consecutive_same <k> | sum_of <k>)
- id: session-spend-cap
  limit: transfer_funds
  max: 50000
  mode: sum_of amount
  reset_by: $host:reset_budget

# 4) Entity-scoped taint isolation (taint only the affected browser tab or tenantId)
- id: tab-pii-isolation
  after: read_pii
  forbid: screenshot, export_data
  where: earlier.arg.pageId == this.arg.pageId
  cleared_by: $host:clear_tab
  clear_field: arg.pageId

# 5) Stateless invariant
- id: transfer-ceiling
  deny: transfer_funds
  when: this.arg.amount > 10000

# 6) Output extractor for custom MCP / tool text responses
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
from lean_agent_guard import AgentsLean, ProtocolBlockedError

with AgentsLean(workspace=".", session="s1", agent="mail-worker") as guard:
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
import { AgentsLean } from "./sdk/typescript/lean_agent_guard.ts";

const guard = new AgentsLean({ workspace: ".", session: "s1", agent: "deployer" });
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
./scripts/install-git-hook.sh --repo . --session s1          # Auto-appends agents.lean trailers on commit
agent-guard-proxy anchor-git --session s1                    # Print verifiable Git trailers
agent-guard-proxy anchor-git --session s1 --verify-trailer "$(git log -1 --format=%B)"

# 4. Run formal proof & axiom integrity audit (0 sorryAx) + 10,000-check differential fuzzer
./scripts/verify-proofs.sh
python3 scripts/fuzz_differential.py --policies 200 --steps 50 --sessions 25
python3 evals/run_eval.py --provider simulated --out evals/EVAL_RESULTS.md
```

See [`examples/ci/verify-lean-guard.yml`](examples/ci/verify-lean-guard.yml) for a copy-paste GitHub Actions compliance gate.

---

## Formal Verification & Architecture

<details>
<summary>Architecture, Machine-Checked Theorems & Repository Layout</summary>

### Architecture

```mermaid
flowchart LR
    Agent["Claude / Codex / Cursor / Gemini / MCP / Python & TS SDKs"] -->|"POSIX flock + Pre-Check"| Proxy["Rust Guard Proxy (2.5 MB)<br/>Adapters · World-Sync · Reservations · Hot-Approval"]
    Operator["Human / CI Host Signals<br/>(approve / test_pass / phase / file_changed)"] -.->|"Trusted $host:* Signal"| Proxy
    Rules["AGENTS.md<br/>(agent-protocol + agent-guard)"] -->|"Live Reload"| Proxy
    Proxy -->|"O(1) FastState + PendingCalls"| Kernel["Lean 4 Verified Kernel (3.0 MB)<br/>156 Theorems · 0 sorryAx"]
    Kernel -->|"Allow / Block + State-Aware Hint"| Proxy
    Proxy -->|"Post-Commit + Context Anchor"| Log["SHA-256 Hash-Chained Log<br/>Offline Lean Replay · HTML Cert · Git Trailers"]
```

### Key Machine-Checked Theorems (Audited via `./scripts/verify-proofs.sh`, 0 `sorryAx`)

- **Universal Protocol & O(1) Equivalence** ([`Protocol.lean`](kernel/AgentGuard/Protocol.lean)):
  - `checkFast_eq_allowed` — O(1) incremental `FastState` produces the exact same decision as full-history specification `allowed`.
  - `explainFast_nil_iff`, `explainFast_replay_iff_allowed` — zero violations iff allowed.
  - `run_sound`, `sinceFlag_implies_ok_witness`, `sinceBoundFlag_implies_ok_witness` — failed executions (`ok = false`) can never satisfy prerequisites.
  - `forbidAfter_blocks_after_trigger`, `forbidAfter_bound_blocks_after_trigger`, `deny_rule_blocks`.
- **Concurrent Reservation, Aggregate Budget & TTL Freshness** ([`Protocol.lean`](kernel/AgentGuard/Protocol.lean)):
  - `checkFastWithPending_nil`, `explainFastWithPending_nil_iff`.
  - `reserve_consumeOnce_blocks_when_exhausted`, `reserve_consumeOnce_bound_blocks_when_exhausted`, `reserve_consumeOnce_ttl_blocks_when_exhausted`, `reserve_consumeOnce_bound_ttl_blocks_when_exhausted` — concurrent calls cannot double-spend any unbound, bound, or TTL `consume_once` prerequisite.
  - `reserve_limitTotal_blocks_when_saturated`, `reserve_sumOf_blocks_when_over_budget`, `reserve_distinctBy_blocks_when_saturated`, `reserve_consecutiveSame_blocks_when_saturated`, `sumOf_negative_or_missing_blocks` — parallel calls cannot exceed quotas, blast-radius, anti-loop streaks, or aggregate numeric budgets; negative/missing amounts fail closed.
  - `sinceLatestTs_implies_fresh_ok_witness`, `sinceBoundLatestTs_implies_fresh_ok_witness`, `ttl_expired_blocks` — expired or backdated witnesses fail closed.
- **Microkernel Composition & Legacy Coding Plugins** ([`Microkernel.lean`](kernel/AgentGuard/Microkernel.lean), [`AtomicPlugins.lean`](kernel/AgentGuard/AtomicPlugins.lean), [`Theorems.lean`](kernel/AgentGuard/Theorems.lean)):
  - `microStep_veto_enforced`, `microStep_projects_slot`, `microTrace_projects_to_slot` (0 axioms).
  - `composedStep_custom_deny_enforced`, `composedStep_plugin_veto_enforced`, `subagent_scope_attenuation_sound`, plus all 20 cataloged atomic plugin theorems.

### Repository Layout

```text
agents.lean/
├── AGENTS.md                   # Dogfooding contract enforced on this repository
├── kernel/                     # Lean 4 universal protocol algebra + microkernel (156 theorems, 0 sorry)
├── proxy/                      # Zero-daemon Rust proxy (protocol engine, OS sandbox, adapters, hooks, MCP, CLI)
├── sdk/
│   ├── python/                 # Zero-dependency Python SDK (pyproject.toml + tests)
│   └── typescript/             # Zero-dependency TypeScript / Node SDK (package.json + tests)
├── evals/                      # 12-task Paired-Arm Real-LLM Eval Harness (Gemini / Anthropic / OpenAI / Sim)
├── benchmarks/                 # Reproducible anti-hallucination, compaction & O(1) latency suite
├── examples/                   # Bilingual agent-protocol templates, legacy presets & CI workflow
├── docs/                       # Full user manuals (manual.md / manual.zh-CN.md)
└── scripts/                    # build.sh, install.sh, verify-proofs.sh, fuzz_differential.py, install-git-hook.sh
```

</details>

---

Licensed under the [MIT License](LICENSE). Issues and PRs are welcome.
