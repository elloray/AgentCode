<div align="center">

# LeanAgentGuard

**Zero-opinion formally verified microkernel & composable plugin firewall for AI agents — pick only the proven atomic guards you need, or compose custom rules with mathematically guaranteed non-interference.**

Lean 4 Zero-Opinion Microkernel (`agent-guard-kernel`) · 20 Atomic Law-Carrying Plugins · Unified Multi-Session & Subagent Fence (`agent-guard-proxy`)

**English** · [简体中文](README.zh-CN.md)

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-2563eb.svg" alt="License: MIT" height="20" /></a>
  <a href="kernel/lean-toolchain"><img src="https://img.shields.io/badge/Lean%204-v4.37.1-7c3aed.svg" alt="Lean 4 v4.37.1" height="20" /></a>
  <a href="proxy/Cargo.toml"><img src="https://img.shields.io/badge/Rust-Edition%202024-ea580c.svg" alt="Rust Edition 2024" height="20" /></a>
  <a href="#formal-guarantees--verification"><img src="https://img.shields.io/badge/Proofs-96%20Theorems%20%7C%200%20sorry-16a34a.svg" alt="96 Theorems, 0 sorry" height="20" /></a>
  <a href="#performance--verification"><img src="https://img.shields.io/badge/Decision%20Latency-15--76%20%C2%B5s-0891b2.svg" alt="Decision Latency: 15-76 us" height="20" /></a>
  <a href="#runtime-fence-integration"><img src="https://img.shields.io/badge/Fence-Claude%20%2B%20Cursor%20%2B%20MCP-4f46e5.svg" alt="Claude + Cursor + MCP" height="20" /></a>
</p>

[Why LeanAgentGuard](#why-leanagentguard) · [Formal Guarantees](#formal-guarantees--verification) · [Three-Layer Rules](#three-layer-rule-system) · [Quick Start](#quick-start) · [Manual](docs/manual.md) · [Architecture](#architecture)

</div>

---

## Why LeanAgentGuard

Engineering teams routinely encode critical boundaries in `AGENTS.md` or system prompts — *"never modify migrations or lockfiles"*, *"read a file before overwriting it"*, *"never push to `main` before tests pass"*, *"never exfiltrate `.env` secrets"*. In practice, prompt-only rules degrade as context compacts, break under indirect prompt injection, and fail silently when agents cut corners. Meanwhile, ad-hoc regex or stateless single-call guardrails cannot track cross-step information flow (reading `.env` then calling an allowlisted API) or temporal preconditions (writing code invalidating an earlier test run).

**LeanAgentGuard** compiles `AGENTS.md` policy contracts into a **natively compiled Lean 4 state-transition kernel** wrapped by a thin, fail-closed **Rust MCP stdio proxy** — enforcing mathematically proven single-step and multi-step execution invariants in **tens of microseconds**.

- **Zero-opinion microkernel — NO forced business axioms** — [`Microkernel.lean`](kernel/AgentGuard/Microkernel.lean) contains **zero hardcoded domain rules**. Instead, **20 independent atomic plugins** (each owning a disjoint `PluginSlice` and its own standalone Lean 4 theorem) compose algebraically via `use:` in `AGENTS.md`.
- **Zero-axiom Master Composition Proofs** — Core microkernel lifting theorems (`microStep_veto_enforced`, `microStep_projects_slot`, `microTrace_projects_to_slot`) compile with **ZERO axioms** (pure constructive type theory!) across **96 machine-checked Lean 4 theorems (0 `sorry`s)** — automatically lifting EVERY chosen plugin's multi-step trace theorem to ANY arbitrary combination!
- **Third-party MCP governance & generalized temporal rules** — Declare `tool_capabilities:` (`read_only` / `local_mutate` / `external_network` / `privileged`) so `net/secret-taint` closes cross-MCP exfiltration (e.g. `.env` → Slack/GitHub MCP!), enforce declarative `action_quotas:` (`flow/action-quota`) and Past-LTL `prerequisites:` (`flow/prerequisite`), and spawn attenuated child subagents (`spawn-session`) proven never to widen parent scope or wash taint.
- **Simulation, proof certificates & CI regression gates** — Dry-run policies with `simulate` / `repl`, generate Lean-4 verified PR proof certificates (`report --format md|html`), block `AGENTS.md` security regressions in CI (`policy-diff`), and draft rules from natural language (`draft "..."`).
- **Fail-closed Rust TCB boundary** — Resolves OS symlinks (`realpath`) even for not-yet-created files, eliminates `..`, rejects URL userinfo tricks (`https://allowed.com@evil.com`), strips SQL comments & flags multi-statement SQL, self-protects `AGENTS.md` against tampering, and denies unrecognized tools by default.
- **Proof-guided self-repair** — Blocked MCP tool calls return structured `isError: true` payloads naming the exact violated Lean theorem, violation code, required approval tag, and concrete repair hint so the agent can self-correct instead of looping blindly.

| | Prompt-Only `AGENTS.md` | Stateless Guardrails / Regex | **LeanAgentGuard** |
| :--- | :--- | :--- | :--- |
| **Enforcement Model** | Best-effort LLM compliance | Per-call heuristic or static checks | **Compiled Lean 4 kernel** + Rust MCP firewall |
| **Multi-Step Attacks** | Vulnerable to compaction & injection | Misses secret-read → allowed-host exfil | **Proven `ValidTrace` invariants** (taint, precedence, test gate) |
| **Rule Composition** | Silent contradictions & typos | Custom rules can accidentally punch holes | **Fail-closed parser** + proven **Deny-Override** monotonicity |
| **TCB / Bypass Resistance** | None | String prefix & symlink edge-case bugs | **Segment-list paths (`CanonPath`)**, OS `realpath`, SQL/URL canonicalizer |
| **Runtime Overhead** | Context tokens every turn | Variable (often LLM judge latency) | **15–76 µs** warm native decision over local NDJSON IPC |

---

## Formal Guarantees & Verification

All **96 theorems** across [`Microkernel.lean`](kernel/AgentGuard/Microkernel.lean), [`AtomicPlugins.lean`](kernel/AgentGuard/AtomicPlugins.lean), [`Theorems.lean`](kernel/AgentGuard/Theorems.lean), [`Plugin.lean`](kernel/AgentGuard/Plugin.lean), and [`FinancePlugin.lean`](kernel/AgentGuard/Examples/FinancePlugin.lean) are verified by the Lean 4 (`v4.37.1`) kernel with **zero `sorryAx`** (and the 3 core microkernel lifting theorems depend on **zero axioms** at all).

### Zero-Opinion Microkernel Meta-Theorems

| Theorem | Axioms | Formal Guarantee | Source |
| :--- | :--- | :--- | :--- |
| `microStep_veto_enforced` | **None (0)** | If ANY active atomic plugin slot rejects action `a`, the entire composed microkernel rejects `a`. | [`Microkernel.lean`](kernel/AgentGuard/Microkernel.lean) |
| `microStep_projects_slot` | **None (0)** | Every allowed step advances each plugin slot `i` strictly by its own isolated `stepSlice` (zero cross-plugin state interference). | [`Microkernel.lean`](kernel/AgentGuard/Microkernel.lean) |
| `microTrace_projects_to_slot` | **None (0)** | **Master Multi-Step Lifting**: any `MicroTrace` over ANY chosen list of plugins `[P₁, ..., Pₖ]` projects to a valid `GuardTrace Pᵢ` for every slot `i` — lifting every plugin's multi-step theorem automatically! | [`Microkernel.lean`](kernel/AgentGuard/Microkernel.lean) |
| `composedTrace_lifts_slot_trace` | Standard | Full runtime (`microStep` + Layer-2 declarative `rules:` + Layer-3 `GuardPlugin`s) preserves every atomic plugin's `GuardTrace` invariant. | [`Microkernel.lean`](kernel/AgentGuard/Microkernel.lean) |
| `research_agent_composition_theorem` & `research_agent_allows_http_after_secret_read` | Standard | Composing `[net/host-allowlist, db/readonly, guard/step-budget]` enforces all 3 chosen theorems simultaneously while proving reading `.env` + `GET docs.rs` IS allowed (zero forced base axioms!). | [`AtomicPlugins.lean`](kernel/AgentGuard/AtomicPlugins.lean) |

### Long-Horizon Multi-Step Inductive Trace Theorems (`ValidTrace` / `GuardTrace`)

These **8 crown-jewel theorems** quantify over **arbitrary finite sequences of permitted agent actions** (50, 500, or 5,000 steps) and remain mathematically preserved even when arbitrary Layer-2 custom rules and Layer-3 plugins are active:

| Theorem | Formal Guarantee | Source |
| :--- | :--- | :--- |
| `trace_no_exfiltration_after_secret_read` | If an agent reads any secret path (e.g. `.env`, `id_rsa`) anywhere in a trace, **no subsequent outbound HTTP request** (even to allowlisted hosts) can ever be allowed. | [`Theorems.lean`](kernel/AgentGuard/Theorems.lean) |
| `trace_no_blind_write` | From a fresh session with `requireReadBeforeWrite = true`, `.fsWrite path` can never appear in a valid trace unless `.fsRead path` already succeeded earlier in the trace. | [`Theorems.lean`](kernel/AgentGuard/Theorems.lean) |
| `trace_write_blocks_protected_push_until_host_test` | After any `.fsWrite`, **no sequence of agent actions** can push to a protected branch (`main`/`master`/`production`) until an out-of-band trusted `HostEvent.recordTestPass` arrives. | [`Theorems.lean`](kernel/AgentGuard/Theorems.lean) |
| `trace_budget_never_exceeded` | Starting within budget, every reachable state along any valid trace satisfies `stepCount ≤ maxSteps`. | [`Theorems.lean`](kernel/AgentGuard/Theorems.lean) |
| `trace_explore_phase_immutable` | Starting in `explore` phase, across any trace of any length, **no file write, delete, `git_push`, or destructive SQL** can ever occur (and agents can never self-promote phase). | [`Theorems.lean`](kernel/AgentGuard/Theorems.lean) |
| `trace_locked_scope_never_escaped` | When `lockedScopes` is non-empty, **every file write or delete** anywhere in the trace stays strictly inside `lockedScopes` (and agents can never widen scope). | [`Theorems.lean`](kernel/AgentGuard/Theorems.lean) |
| `trace_blast_radius_bounded` | When `maxModifiedFiles > 0`, cumulative distinct modified/deleted files across the entire trace never exceed `maxModifiedFiles` (refining already-modified files remains allowed). | [`Theorems.lean`](kernel/AgentGuard/Theorems.lean) |
| `trace_write_loop_bounded` | When `maxConsecutiveSameFileWrites > 0`, consecutive rewrites to the same file never exceed the circuit-breaker threshold (breaking infinite edit-fail loops). | [`Theorems.lean`](kernel/AgentGuard/Theorems.lean) |

### Architectural Meta-Theorems & Single-Step Invariants

| Layer / Category | Key Theorems | Guarantee |
| :--- | :--- | :--- |
| **Layer-1 Official Presets** | `preset_coding_strict_properties`, `preset_db_readonly_blocks_all_destructive_sql`, `preset_ops_high_assurance_caps_steps`, `preset_ops_high_assurance_requires_write_approval` | Official rule packs carry machine-checked behavioral guarantees (e.g. `db/readonly` blocks all destructive SQL even if a SQL approval token exists). |
| **Layer-2 Deny-Override** | `custom_rules_never_weaken_official`, `step_allow_implies_baseStep`, `custom_deny_rule_enforced`, `custom_approval_rule_enforced` | Custom declarative rules can only add stricter `deny` or single-use `require_approval` constraints; official safety proofs are inherited automatically. |
| **Layer-3 Plugin Monotonicity** | `plugins_monotonic_hardening`, `stepWithPlugins_allow_implies_step`, `plugin_veto_always_enforced` | Compiled Lean 4 plugins can never weaken official/custom decisions, and every plugin veto is unconditionally enforced. |
| **Core Sandbox & Capabilities** | `unknown_always_denied`, `fsWrite_always_safe`, `fsDelete_requires_approval`, `force_push_requires_approval`, `agent_cannot_forge_approval`, `agent_cannot_forge_test_pass` | Unknown tools fail closed; writes/deletes stay inside `workspaceRoot` and never touch secret or `protect_paths`; agents cannot forge approvals or test passes. |

### Performance & Verification

Measured locally on **Apple Silicon (arm64-apple-darwin)** with the ultra-lightweight **2.7 MB** pure-`Init` Lean 4 `agent-guard-kernel` (**0 `import Lean.*` / 0 `libLean`**) and **1.8 MB** release `agent-guard-proxy` in **Zero-Daemon `flock` Mode** (**0 background processes, 0 MB idle RAM**):

| Check | Result | Notes |
| :--- | :--- | :--- |
| **Binary Footprint & Peak RAM** | **2.7 MB kernel + 1.8 MB proxy** | Pure-`Init` JSON (`MiniJson.lean`, shrunk **111 MB → 2.7 MB**, 41× smaller); **4.5 MB** peak RSS; **0 MB** idle RAM |
| **End-to-End Zero-Daemon Hook Latency** | **~5.1 ms median** (min 4.86 ms) | Full cold cycle: spawn proxy → `flock` → spawn 2.7 MB Lean 4 kernel → O(1) snapshot restore → formal `composedStep` → SHA-256 audit + atomic rename → exit |
| **Lean 4 microkernel & proof check** | **40 / 40 jobs passed** | Zero errors, zero warnings, **96 theorems, 0 `sorryAx`** (core lifting theorems: **0 axioms**) |
| **Rust Safe-Exec, `flock` Store, Policy-Diff & compiler tests** | **28 / 28 unit tests passed** | Covers concurrent `flock`, `--no-verify`, `rg`/`sed`/`find`, `safe_commands`, `tool_capabilities`, `action_quotas`, `prerequisites`, `policy-diff`, NIST SHA-256 |
| **v1.1+ Full-Optimization E2E (`demo-v1`)** | **13 / 13 assertions passed** | Cross-MCP anti-exfil, privileged MCP approval, `action-quota`, Past-LTL `prerequisite`, attenuated `spawn-session`, `report` (md+html), `policy-diff` |
| **Zero-Opinion Microkernel E2E (`demo-microkernel`)** | **13 / 13 assertions passed** | Research Agent (0 forced base axioms) + Practical Coding (`coding/read-before-overwrite`) + checkpoints (`continue-loop`/`extend-files`/`declassify`) + Lean replay |
| **Policy Simulator (`simulate --trace examples/trace.sample.json`)** | **11 / 11 steps passed** | 19–60 µs/step warm trace verification |
| **Root `AGENTS.md` E2E suite (`demo`)** | **19 / 19 assertions passed** | Sub-millisecond warm decisions on the pure-`Init` Lean 4 microkernel |
| **3-Layer E2E suite (`demo-layers`)** | **10 / 10 assertions passed** | Tests preset anti-weakening, `db/readonly`, custom rules, replay guard & `finance` plugin |
| **Live Zero-Daemon Fence E2E (`demo-fence`)** | **15 / 15 assertions passed** | Cross-channel `Bash cat .env` → MCP `http_fetch` taint block, per-`session_id` isolation + SHA-256 & Lean replay audit |
| **Long-Horizon Fence E2E (`demo-long-horizon`)** | **15 / 15 assertions passed** | `explore`→`implement`→`verify`→`release` phase gate, `lock-scope`, `rg` & `safe_commands`, anti-loop, blast-radius + 26-entry Lean replay |
| **Concurrent MCP + 8 Parallel Hooks + Crash Self-Heal** | **100% passed (0 deadlocks)** | Live MCP proxy kept open while 8 concurrent hooks & operator CLI execute; deleting `.state.json` auto-replays `audit.jsonl` fail-closed |

---

## Three-Layer Rule System

Embed one or more fenced ```` ```agent-guard ```` (or ```` ```lean-guard ````) blocks inside your repository's `AGENTS.md`. Regular Markdown prose and other code fences are ignored; unknown keys, unclosed fences, duplicate rule IDs, scalar conflicts across blocks, and attempts to weaken extended official presets are rejected **fail-closed**. The loaded `AGENTS.md` file itself is automatically added to `protectedPaths` to prevent self-tampering.

```markdown
```agent-guard
# Layer 1: Compose official Lean-verified rule packs (monotonic; cannot be weakened)
extends:
  - coding/strict@v1
  - db/readonly@v1

# Layer 3: Activate compiled Lean 4 domain plugins
plugins:
  - finance

# Project-specific configuration
protect_paths:
  - billing
  - infra/terraform
allowed_hosts:
  - api.github.com
  - docs.rs
max_steps: 80

# Layer 2: Declarative custom rules (zero Lean coding required; Deny-Override proven)
rules:
  - id: no-delete-sql
    when:
      action: fs_delete
      path_ext: .sql
    effect: deny
    message: "Deleting .sql files is prohibited in this repository."
    hint: "Create a forward rollback migration instead of deleting existing SQL."

  - id: prod-table-approval
    when:
      action: sql_query
      table_prefix: prod_
    effect: require_approval
    message: "Querying prod_* tables requires single-use DBA approval."
    hint: "Request single-use approval token 'rule:prod-table-approval'."
```
```

> See the complete runnable 3-layer example in [`examples/AGENTS.custom.md`](examples/AGENTS.custom.md) and this repository's own dogfooding contract in [`AGENTS.md`](AGENTS.md).

<details>
<summary>Layer 1 — Official Verified Rule Presets (5)</summary>

| Preset | Version | Core Protections | Key Proven Theorems |
| :--- | :---: | :--- | :--- |
| `core/sandbox` | `v1` | Workspace segment-prefix containment, fail-closed unknown tools, step cap (`100`) | `unknown_always_denied`, `fsRead_always_in_workspace`, `fsWrite_always_safe`, `trace_budget_never_exceeded` |
| `core/anti-exfiltration` | `v1` | Default secret filename catalog (`.env*`, `id_rsa`, `credentials.json`, `.aws`, `.ssh`, …) + deny-by-default outbound hosts | `tainted_blocks_all_http`, `taint_monotone`, `trace_no_exfiltration_after_secret_read`, `http_requires_allowed_host` |
| `coding/strict` | `v1` | Read-before-write, test-before-push on `main`/`master`/`production`, immutable `migrations`/lockfiles/CI, blast-radius cap (`25` files), anti-loop cap (`6` streak) | `trace_no_blind_write`, `trace_write_blocks_protected_push_until_host_test`, `trace_blast_radius_bounded`, `trace_write_loop_bounded` |
| `db/readonly` | `v1` | Hard-denies all mutating / DDL SQL statements (not bypassable even with SQL approval) | `preset_db_readonly_blocks_all_destructive_sql`, `custom_deny_rule_enforced` |
| `ops/high-assurance` | `v1` | Tight caps (`30` steps, `5` modified files, `3` consecutive edits), read-before-write, test gate, single-use human approval required on every `fs_write` & `git_push` | `preset_ops_high_assurance_caps_steps`, `preset_ops_high_assurance_requires_write_approval` |

</details>

<details>
<summary>Layer 2 — Declarative Custom Rule Reference (14 <code>when</code> predicates)</summary>

Every rule in `rules:` defines `id`, `when:`, `effect` (`deny` or `require_approval`), and optional `message` / `hint`. Single-use approvals use the tag `rule:<id>`.

| Predicate | Matches | Example |
| :--- | :--- | :--- |
| `action` | `any`, `fs_read`, `fs_write`, `fs_delete`, `git_read`, `git_push`, `http_request`, `sql_query` | `action: fs_delete` |
| `path_prefix` | Canonicalized path prefix under workspace (symlink-resolved) | `path_prefix: billing/ledger` |
| `path_ext` | Filename suffix on the final path segment | `path_ext: .sql` |
| `branch` / `branch_prefix` | Exact or prefix match on `git_push` branch | `branch_prefix: release/` |
| `force_push` | Boolean match on `git_push` force flag | `force_push: true` |
| `host` / `http_method` | Lowercase host or uppercase HTTP verb on `http_request` | `http_method: POST` |
| `table` / `table_prefix` / `sql_destructive` | Target SQL table or mutating/DDL classification | `table_prefix: prod_` |
| `state_tainted` / `state_tests_passed` / `min_step_count` | Trusted kernel state predicates | `state_tests_passed: false` |

</details>

<details>
<summary>Layer 3 — Authoring Expert Lean 4 Plugins (<code>GuardPlugin</code>)</summary>

Domain teams needing custom stateful invariants (e.g. financial dual-control or deployment blast-radius bounds) can implement `GuardPlugin` in Lean 4 and prove custom theorems directly against `stepWithPlugins` — see [`kernel/AgentGuard/Examples/FinancePlugin.lean`](kernel/AgentGuard/Examples/FinancePlugin.lean):

```lean
def financeLedgerPlugin : GuardPlugin := {
  name := "finance"
  theoremRef := "finance_plugin_protects_ledger"
  check := financeCheck
}

theorem finance_plugin_protects_ledger
    (plugins : List GuardPlugin) (pol : Policy) (s : GuardState) (path : CanonPath)
    (hin : financeLedgerPlugin ∈ plugins)
    (hled : isLedgerPath path = true)
    (hnoapp : s.approvals.contains dualControlTag = false) :
    (stepWithPlugins plugins pol s (.fsWrite path)).isAllow = false := ...
```

</details>

---

## Quick Start

> **Prerequisites:** [Elan](https://github.com/leanprover/elan) (automatically installs Lean `v4.37.1` from [`kernel/lean-toolchain`](kernel/lean-toolchain)) and Rust **1.85+** (edition 2024).

### 1. Build or Install Binaries

```sh
git clone https://github.com/elloray/AgentCode.git && cd AgentCode
./scripts/build.sh

# Optional: install both binaries into ~/.local/bin (auto-discovers agent-guard-kernel)
./scripts/install.sh

# Optional: package a self-contained release tarball + SHA-256 checksum into dist/
./scripts/package-release.sh v0.4.0
```

`scripts/build.sh` compiles and formally verifies all 31 Lean 4 targets (re-signing the native binary on macOS ARM64), runs Rust unit tests, and builds the release `agent-guard-proxy` binary.

### 2. Zero-Syntax & Natural-Language Setup in Your Project (30 Seconds)

Describe your rules in plain Chinese or English and let `agent-guard-proxy draft` auto-generate the contract **and** self-check it against the compiled Lean 4 kernel — or use `draft --llm-prompt` for arbitrary prose, or `init` for preset templates:

```sh
cd /path/to/your/project

# Option A: Natural-language auto-formalizer + automatic Lean 4 kernel self-check!
agent-guard-proxy draft \
  "Start in explore phase. Lock scope to src/auth. Do not modify migrations or billing. Allow running cargo check and cargo test. Max 10 modified files, max 4 consecutive edits to the same file. Never delete .sql files. Only allow hosts api.github.com." \
  --out AGENTS.md

# Option B: Auto-detect repo files & generate from a preset (coding | db-readonly | ops-strict | minimal)
agent-guard-proxy init --profile coding

# Wire into Claude Code (.claude/settings.json) and/or Cursor (.cursor/mcp.json)
agent-guard-proxy setup-claude --write
agent-guard-proxy setup-cursor --write

# Run 5-point workspace health check (or print terminal cheat sheet via `syntax`)
agent-guard-proxy doctor
agent-guard-proxy syntax
```

> Full copy-paste recipes & syntax reference: **[User Manual (English)](docs/manual.md)** · **[使用手册（简体中文）](docs/manual.zh-CN.md)**

### 3. Inspect Presets & Audit `AGENTS.md`

```sh
# List official Lean-verified presets & compiled Layer-3 plugins
./proxy/target/release/agent-guard-proxy list-presets

# Compile, expand presets, and run Lean 4 static policy audit
./proxy/target/release/agent-guard-proxy check-policy --agents-md examples/AGENTS.custom.md
```

### 4. Run End-to-End Verification Demos

```sh
# v1.1 Full-Optimization demo (third-party MCP, cross-MCP anti-exfil, quotas, Past-LTL prerequisites, subagent attenuation, proof reports, policy-diff)
./proxy/target/release/agent-guard-proxy demo-v1

# Dry-run policy simulator & interactive REPL sandbox
./proxy/target/release/agent-guard-proxy simulate --trace examples/trace.sample.json
./proxy/target/release/agent-guard-proxy repl

# Zero-Opinion Microkernel demo (Research Agent + coding/read-before-overwrite + Human Checkpoints + Lean replay)
./proxy/target/release/agent-guard-proxy demo-microkernel

# List all 20 atomic microkernel plugins & their proven theorems
./proxy/target/release/agent-guard-proxy list-plugins

# Long-Horizon Temporal Fence demo (explore->implement->verify->release, lock-scope, anti-loop, blast-radius + Lean replay)
./proxy/target/release/agent-guard-proxy demo-long-horizon

# Live cross-channel Runtime Fence demo (Zero-Daemon flock store + Hooks + MCP + SHA-256 audit replay)
./proxy/target/release/agent-guard-proxy demo-fence

# 19-scenario root AGENTS.md verification demo
./proxy/target/release/agent-guard-proxy demo

# 10-scenario 3-layer demo (Presets + Custom Rules + Finance Lean 4 Plugin)
./proxy/target/release/agent-guard-proxy demo-layers --agents-md examples/AGENTS.custom.md
```

### Runtime Fence Integration (Zero-Daemon Mode)

LeanAgentGuard requires **ZERO background daemon processes** (0 MB idle RAM, zero deadlocks, instant `AGENTS.md` hot-reload). All channels — **built-in Coding Agent tools** (Claude Code / Cursor `PreToolUse` hooks), **external MCP servers** (MCP stdio proxy), and **human operator commands** — synchronize atomically through a per-workspace POSIX `flock` state store (`~/.agent-guard/state/<hash>.state.json`) and a tamper-evident SHA-256 audit log (`~/.agent-guard/audit/<hash>.jsonl`):

```sh
# 1. Generate ready-to-paste Claude Code `.claude/settings.json` hook config
./proxy/target/release/agent-guard-proxy setup-claude --workspace /path/to/your/repo

# 2. Wrap any stdio MCP server transparently (shares the same zero-daemon flock store)
./proxy/target/release/agent-guard-proxy proxy --workspace /path/to/your/repo \
  -- npx -y @modelcontextprotocol/server-filesystem /path/to/your/repo

# 3. Long-horizon & daily operator control commands (in your own terminal)
./proxy/target/release/agent-guard-proxy phase explore --workspace /path/to/your/repo
./proxy/target/release/agent-guard-proxy phase implement --workspace /path/to/your/repo
./proxy/target/release/agent-guard-proxy lock-scope src/auth tests/auth --workspace /path/to/your/repo
./proxy/target/release/agent-guard-proxy status --workspace /path/to/your/repo
./proxy/target/release/agent-guard-proxy run-test --workspace /path/to/your/repo -- cargo test
./proxy/target/release/agent-guard-proxy phase release --workspace /path/to/your/repo
./proxy/target/release/agent-guard-proxy approve --workspace /path/to/your/repo rule:prod-table-approval
./proxy/target/release/agent-guard-proxy verify-audit --workspace /path/to/your/repo
```

<details>
<summary>Example <code>.claude/settings.json</code> &amp; <code>mcpServers</code> JSON</summary>

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Read|Write|Edit|MultiEdit|NotebookEdit|Bash|WebFetch|LS|Glob|Grep|mcp__.*",
        "hooks": [
          {
            "type": "command",
            "command": "/path/to/AgentCode/proxy/target/release/agent-guard-proxy hook --workspace /path/to/your/repo"
          }
        ]
      }
    ]
  }
}
```

```json
{
  "mcpServers": {
    "guarded-workspace": {
      "command": "/path/to/AgentCode/proxy/target/release/agent-guard-proxy",
      "args": [
        "proxy",
        "--workspace", "/path/to/your/repo",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/path/to/your/repo"
      ]
    }
  }
}
```

</details>

---

## Architecture

```mermaid
flowchart LR
    Claude["Claude Code / Cursor<br/>(PreToolUse Hook)"] -->|"POSIX flock"| Store["Zero-Daemon Rust FenceStore<br/>(Safe-Exec + Canonicalizer + Atomic Snapshot)"]
    MCP["MCP stdio Proxy"] -->|"POSIX flock"| Store
    Host["Operator / Host CLI<br/>(phase / lock-scope / run-test / approve)"] -.->|"Out-of-Band HostEvent"| Store
    Contract["AGENTS.md Contract"] -->|"Live Fail-Closed Compiler"| Store
    Store -->|"O(1) Resume + Action (NDJSON)"| Kernel["2.7 MB Pure-Init Lean 4 Microkernel<br/>(96 Theorems, 0 sorry, 20 Atomic Plugins)"]
    Kernel -->|"Allow / Deny + Next Snapshot"| Store
    Store --> Audit["SHA-256 Hash-Chained Audit Log<br/>(Self-Healing Replay + verify-audit)"]
```

- **Trusted Computing Base (TCB) & Safe-Exec (`proxy/src/canonicalizer.rs`, `proxy/src/safe_exec.rs`)** — Projects untrusted hook/MCP arguments into canonical typed actions: resolves deepest-ancestor symlinks via OS `realpath`, honors `payload["cwd"]` for relative paths while enforcing `--workspace` containment, rejects URL userinfo tricks, strips SQL comments & flags multi-statement queries, and enforces a fail-closed Safe-Exec shell subset (blocking `--no-verify`, pipes/chaining/subshells, `rm -rf`, `git -c`, `curl -d @.env`, while projecting `cat .env` → `FsRead(.env)` so shell secret reads taint the shared session).
- **Zero-Daemon `flock` FenceStore & Self-Healing Audit (`proxy/src/store.rs`, `proxy/src/audit.rs`)** — Synchronizes hooks, MCP proxies, and operator CLI with **0 background processes** and **0 MB idle RAM**. Restores the exact Lean 4 `MicroRuntimeState` in O(1) from an atomically renamed snapshot (~5 ms end-to-end per hook), appends every decision & `HostEvent` to a FIPS 180-4 SHA-256 hash-chained `.jsonl` trace, and automatically self-heals via verified Lean 4 replay if a snapshot is ever missing or interrupted by a crash.
- **Pure-`Init` Lean 4 Microkernel (`kernel/AgentGuard/MiniJson.lean`)** — Zero `import Lean.*` compiler linkage (shrunk from 111 MB to **2.7 MB** native binary, **4.5 MB** peak RSS) while executing the exact machine-checked `composedStep` proof kernel.
- **Proof-Guided Feedback (`proxy/src/mcp.rs`, `proxy/src/hook.rs`)** — On denial, returns structured MCP `isError: true` or Claude Code `PreToolUse` `permissionDecision: "deny"` payloads citing the violated Lean theorem, code, approval command, and concrete repair hint.

---

## Repository Layout

```text
AgentCode/
├── AGENTS.md                         # Dogfooding formally enforced contract for this repo
├── examples/
│   ├── AGENTS.custom.md              # Full 3-layer example (extends + rules + plugins)
│   ├── AGENTS.research.md            # Pure zero-opinion microkernel Research Agent (`use:`)
│   └── trace.sample.json             # Regression scenario for `agent-guard-proxy simulate`
├── kernel/                           # Lean 4 verified policy kernel (Lake 5.0 / Lean v4.37.1)
│   ├── AgentGuard/
│   │   ├── Types.lean                # CanonPath, AgentAction (+fsCreate, +mcpTool), HostEvent, Policy, GuardState
│   │   ├── Microkernel.lean          # Zero-opinion slot-isolated microStep + 0-axiom trace lifting proofs
│   │   ├── AtomicPlugins.lean        # 20 atomic law-carrying plugins, standalone proofs & subagent attenuation
│   │   ├── Semantics.lean            # Legacy baseStep, evalCustomRules, auditPolicy
│   │   ├── Presets.lean              # Official verified preset bundles & monotonic join
│   │   ├── Plugin.lean               # Layer-3 GuardPlugin interface & composition meta-theorems
│   │   ├── Examples/FinancePlugin.lean # Compiled Lean 4 domain plugin with domain theorems
│   │   ├── Theorems.lean             # Single-step, meta-, preset & 8 long-horizon ValidTrace proofs
│   │   ├── MiniJson.lean             # Pure-Init RFC 8259 JSON parser/serializer (0 libLean deps -> 2.7 MB binary!)
│   │   └── Codec.lean                # JSON codec, lossless MicroRuntimeState snapshots & fail-closed resolver
│   └── Main.lean                     # 2.7 MB native NDJSON microkernel executable (`agent-guard-kernel`)
├── proxy/                            # 1.8 MB Zero-Daemon Rust fence store, hooks, MCP proxy & compiler
│   └── src/
│       ├── agents_md.rs              # Fail-closed AGENTS.md parser (use, tool_capabilities, quotas, prerequisites)
│       ├── canonicalizer.rs          # Symlink-safe path, FsCreate/FsWrite, URL, SQL & third-party MCP mapping
│       ├── cli_ux.rs                 # Zero-config init, setup-claude/setup-cursor --write, doctor & syntax card
│       ├── nl_draft.rs               # Natural-language (CN/EN) rule auto-formalizer + Lean 4 self-check
│       ├── policy_diff.rs            # Monotonic CI regression gate comparing base vs head AGENTS.md
│       ├── report.rs                 # Lean-4 verified PR Execution Proof Certificate generator (md & html)
│       ├── sim.rs                    # Dry-run trace simulator (`simulate`) & interactive sandbox (`repl`)
│       ├── safe_exec.rs              # Fail-closed Bash subset parser + configurable safe_commands
│       ├── audit.rs                  # Pure-Rust SHA-256 hash-chain audit log & Lean 4 replay verifier
│       ├── store.rs                  # Zero-Daemon POSIX flock FenceStore, atomic snapshots & crash self-heal
│       ├── daemon.rs                 # Workspace ID, audit path & kernel binary discovery helpers
│       ├── hook.rs                   # Claude Code / Cursor PreToolUse hook handler (cwd-aware + session_id)
│       ├── kernel_client.rs          # NDJSON stdio IPC client with O(1) MicroRuntimeState restore
│       ├── mcp.rs                    # Transparent MCP JSON-RPC 2.0 proxy + repair feedback
│       └── main.rs                   # CLI (`draft`, `simulate`, `repl`, `report`, `policy-diff`, `spawn-session`, ...)
└── scripts/
    ├── build.sh                      # One-command Lean proof build + codesign + Rust test/release
    ├── install.sh                    # One-command installer for agent-guard-proxy + agent-guard-kernel
    └── package-release.sh            # Builds self-contained release tar.gz + SHA-256 checksum
```

---

## Development & License

```sh
# Rebuild Lean 4 proofs & Rust release binary + run Rust unit tests
./scripts/build.sh

# Independently verify zero `sorryAx` across core theorems
(cd kernel && lake env lean --stdin <<'EOF'
import AgentGuard
#print axioms AgentGuard.custom_rules_never_weaken_official
#print axioms AgentGuard.trace_no_exfiltration_after_secret_read
#print axioms AgentGuard.trace_no_blind_write
#print axioms AgentGuard.trace_write_blocks_protected_push_until_host_test
#print axioms AgentGuard.plugins_monotonic_hardening
EOF
)
```

Licensed under the [MIT License](LICENSE). Issues and pull requests are welcome.
