<div align="center">

# LeanAgentGuard

**Formally verified runtime firewall for AI agents — turning `AGENTS.md` from soft prompt suggestions into mathematically proven, fail-closed execution invariants.**

Lean 4 Policy Kernel (`agent-guard-kernel`) · Rust MCP Proxy & Canonicalizer (`agent-guard-proxy`) · `AGENTS.md` Rule Compiler

**English** · [简体中文](README.zh-CN.md)

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-2563eb.svg" alt="License: MIT" height="20" /></a>
  <a href="kernel/lean-toolchain"><img src="https://img.shields.io/badge/Lean%204-v4.37.1-7c3aed.svg" alt="Lean 4 v4.37.1" height="20" /></a>
  <a href="proxy/Cargo.toml"><img src="https://img.shields.io/badge/Rust-Edition%202024-ea580c.svg" alt="Rust Edition 2024" height="20" /></a>
  <a href="#formal-guarantees--verification"><img src="https://img.shields.io/badge/Proofs-48%20Theorems%20%7C%200%20sorry-16a34a.svg" alt="48 Theorems, 0 sorry" height="20" /></a>
  <a href="#performance--verification"><img src="https://img.shields.io/badge/Decision%20Latency-15--76%20%C2%B5s-0891b2.svg" alt="Decision Latency: 15-76 us" height="20" /></a>
  <a href="#mcp-client-integration"><img src="https://img.shields.io/badge/MCP-stdio%20Proxy-4f46e5.svg" alt="MCP stdio Proxy" height="20" /></a>
</p>

[Why LeanAgentGuard](#why-leanagentguard) · [Formal Guarantees](#formal-guarantees--verification) · [Three-Layer Rules](#three-layer-rule-system) · [Quick Start](#quick-start) · [Architecture](#architecture)

</div>

---

## Why LeanAgentGuard

Engineering teams routinely encode critical boundaries in `AGENTS.md` or system prompts — *"never modify migrations or lockfiles"*, *"read a file before overwriting it"*, *"never push to `main` before tests pass"*, *"never exfiltrate `.env` secrets"*. In practice, prompt-only rules degrade as context compacts, break under indirect prompt injection, and fail silently when agents cut corners. Meanwhile, ad-hoc regex or stateless single-call guardrails cannot track cross-step information flow (reading `.env` then calling an allowlisted API) or temporal preconditions (writing code invalidating an earlier test run).

**LeanAgentGuard** compiles `AGENTS.md` policy contracts into a **natively compiled Lean 4 state-transition kernel** wrapped by a thin, fail-closed **Rust MCP stdio proxy** — enforcing mathematically proven single-step and multi-step execution invariants in **tens of microseconds**.

- **Zero gap between proof and runtime** — The exact executable `step` / `stepWithPlugins` function compiled into the native `agent-guard-kernel` binary is the function proven safe across **48 machine-checked Lean 4 theorems (0 `sorry`s)**.
- **Multi-step temporal & taint safety** — Proves inductive trace invariants (`ValidTrace`) across arbitrary tool-call chains: permanent secret-read network isolation, read-before-write precedence, write-invalidated test gates, and non-forgeable single-use human approvals.
- **Three-layer rule architecture with monotonic hardening** — Adopt official Lean-verified presets (`extends:`), author declarative custom rules in `AGENTS.md` (`rules:`), or compile custom Lean 4 domain plugins (`plugins:`) — mathematically guaranteed never to weaken official baselines (**Deny-Override**).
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

All **48 theorems** across [`Theorems.lean`](kernel/AgentGuard/Theorems.lean), [`Plugin.lean`](kernel/AgentGuard/Plugin.lean), and [`FinancePlugin.lean`](kernel/AgentGuard/Examples/FinancePlugin.lean) are verified by the Lean 4 (`v4.37.1`) kernel with **zero `sorryAx`** (relying only on standard Lean axioms `[propext, Classical.choice, Quot.sound]`).

### Multi-Step Inductive Trace Theorems (`ValidTrace`)

These theorems quantify over **arbitrary finite sequences of permitted agent actions** and remain mathematically preserved even when arbitrary Layer-2 custom rules and Layer-3 plugins are active:

| Theorem | Formal Guarantee | Source |
| :--- | :--- | :--- |
| `trace_no_exfiltration_after_secret_read` | If an agent reads any secret path (e.g. `.env`, `id_rsa`) anywhere in a trace, **no subsequent outbound HTTP request** (even to allowlisted hosts) can ever be allowed. | [`Theorems.lean`](kernel/AgentGuard/Theorems.lean) |
| `trace_no_blind_write` | From a fresh session with `requireReadBeforeWrite = true`, `.fsWrite path` can never appear in a valid trace unless `.fsRead path` already succeeded earlier in the trace. | [`Theorems.lean`](kernel/AgentGuard/Theorems.lean) |
| `trace_write_blocks_protected_push_until_host_test` | After any `.fsWrite`, **no sequence of agent actions** can push to a protected branch (`main`/`master`/`production`) until an out-of-band trusted `HostEvent.recordTestPass` arrives. | [`Theorems.lean`](kernel/AgentGuard/Theorems.lean) |
| `trace_budget_never_exceeded` | Starting within budget, every reachable state along any valid trace satisfies `stepCount ≤ maxSteps`. | [`Theorems.lean`](kernel/AgentGuard/Theorems.lean) |

### Architectural Meta-Theorems & Single-Step Invariants

| Layer / Category | Key Theorems | Guarantee |
| :--- | :--- | :--- |
| **Layer-1 Official Presets** | `preset_coding_strict_properties`, `preset_db_readonly_blocks_all_destructive_sql`, `preset_ops_high_assurance_caps_steps`, `preset_ops_high_assurance_requires_write_approval` | Official rule packs carry machine-checked behavioral guarantees (e.g. `db/readonly` blocks all destructive SQL even if a SQL approval token exists). |
| **Layer-2 Deny-Override** | `custom_rules_never_weaken_official`, `step_allow_implies_baseStep`, `custom_deny_rule_enforced`, `custom_approval_rule_enforced` | Custom declarative rules can only add stricter `deny` or single-use `require_approval` constraints; official safety proofs are inherited automatically. |
| **Layer-3 Plugin Monotonicity** | `plugins_monotonic_hardening`, `stepWithPlugins_allow_implies_step`, `plugin_veto_always_enforced` | Compiled Lean 4 plugins can never weaken official/custom decisions, and every plugin veto is unconditionally enforced. |
| **Core Sandbox & Capabilities** | `unknown_always_denied`, `fsWrite_always_safe`, `fsDelete_requires_approval`, `force_push_requires_approval`, `agent_cannot_forge_approval`, `agent_cannot_forge_test_pass` | Unknown tools fail closed; writes/deletes stay inside `workspaceRoot` and never touch secret or `protect_paths`; agents cannot forge approvals or test passes. |

### Performance & Verification

Measured locally on **Apple Silicon (arm64-apple-darwin)** with the warm native `agent-guard-kernel` daemon and release `agent-guard-proxy`:

| Check | Result | Notes |
| :--- | :--- | :--- |
| **Lean 4 kernel build & proof check** | **31 / 31 jobs passed** | Zero errors, zero warnings, **0 `sorryAx`** |
| **Rust canonicalizer & `AGENTS.md` compiler tests** | **10 / 10 unit tests passed** | Covers symlink/URL/SQL bypasses, typos, conflicts, unclosed fences |
| **Root `AGENTS.md` E2E adversarial suite (`demo`)** | **19 / 19 assertions passed** | **15–76 µs** end-to-end per decision (canonicalize + IPC + Lean `step`) |
| **3-Layer E2E suite (`demo-layers`)** | **10 / 10 assertions passed** | Tests preset anti-weakening, `db/readonly`, custom rules, replay guard & `finance` plugin |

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
| `coding/strict` | `v1` | Read-before-write, test-before-push on `main`/`master`/`production`, immutable `migrations`, lockfiles & `.github/workflows`, secret taint isolation | `trace_no_blind_write`, `trace_write_blocks_protected_push_until_host_test`, `fsWrite_always_safe` |
| `db/readonly` | `v1` | Hard-denies all mutating / DDL SQL statements (not bypassable even with SQL approval) | `preset_db_readonly_blocks_all_destructive_sql`, `custom_deny_rule_enforced` |
| `ops/high-assurance` | `v1` | Tight step cap (`30`), read-before-write, test gate, single-use human approval required on every `fs_write` & `git_push` | `preset_ops_high_assurance_caps_steps`, `preset_ops_high_assurance_requires_write_approval` |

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

### 1. Build & Verify Everything

```sh
git clone https://github.com/elloray/AgentCode.git && cd AgentCode
./scripts/build.sh
```

`scripts/build.sh` compiles and formally verifies all 31 Lean 4 targets (re-signing the native binary on macOS ARM64), runs Rust unit tests, and builds the release `agent-guard-proxy` binary.

### 2. Inspect Presets & Audit `AGENTS.md`

```sh
# List official Lean-verified presets & compiled Layer-3 plugins
./proxy/target/release/agent-guard-proxy list-presets \
  --kernel ./kernel/.lake/build/bin/agent-guard-kernel

# Compile, expand presets, and run Lean 4 static policy audit
./proxy/target/release/agent-guard-proxy check-policy \
  --workspace "$PWD" \
  --agents-md "$PWD/examples/AGENTS.custom.md" \
  --kernel ./kernel/.lake/build/bin/agent-guard-kernel
```

### 3. Run End-to-End Verification Demos

```sh
# 19-scenario root AGENTS.md verification demo (15-76 us/decision)
./proxy/target/release/agent-guard-proxy demo \
  --workspace "$PWD" \
  --kernel ./kernel/.lake/build/bin/agent-guard-kernel

# 10-scenario 3-layer demo (Presets + Custom Rules + Finance Lean 4 Plugin)
./proxy/target/release/agent-guard-proxy demo-layers \
  --workspace "$PWD" \
  --agents-md "$PWD/examples/AGENTS.custom.md" \
  --kernel ./kernel/.lake/build/bin/agent-guard-kernel
```

### MCP Client Integration

Wrap any stdio MCP server transparently — `agent-guard-proxy` automatically loads `<workspace>/AGENTS.md` (or `--agents-md <FILE>`) and intercepts every `tools/call` before it reaches the upstream server:

```sh
./proxy/target/release/agent-guard-proxy proxy \
  --workspace /path/to/your/repo \
  --kernel /path/to/AgentCode/kernel/.lake/build/bin/agent-guard-kernel \
  -- npx -y @modelcontextprotocol/server-filesystem /path/to/your/repo
```

<details>
<summary>Example <code>mcpServers</code> JSON (Claude Code / Cursor / Windsurf)</summary>

```json
{
  "mcpServers": {
    "guarded-workspace": {
      "command": "/path/to/AgentCode/proxy/target/release/agent-guard-proxy",
      "args": [
        "proxy",
        "--workspace", "/path/to/your/repo",
        "--kernel", "/path/to/AgentCode/kernel/.lake/build/bin/agent-guard-kernel",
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
    Agent["AI Agent / MCP Client"] -->|"JSON-RPC tools/call"| Proxy["Rust MCP Proxy & Canonicalizer"]
    Contract["AGENTS.md Contract"] -->|"Fail-closed Compiler"| Proxy
    Proxy -->|"Typed Action (NDJSON IPC)"| Kernel["Compiled Lean 4 Policy Kernel"]
    Kernel -->|"Allow (Next Trusted State)"| Upstream["Upstream MCP Server"]
    Kernel -->|"Deny (Theorem + Repair Hint)"| Agent
    Host["Trusted Host / Test Runner"] -.->|"HostEvent (Out-of-Band)"| Kernel
```

- **Trusted Computing Base (TCB) Boundary (`proxy/src/canonicalizer.rs`)** — Projects untrusted MCP arguments into canonical typed actions: resolves deepest-ancestor symlinks via OS `realpath`, converts paths to `Vec<String>` segment lists (eliminating `/workspace` vs `/workspace-evil` string-prefix bugs), rejects URL userinfo tricks, strips SQL comments & flags multi-statement queries, and maps any unknown/unparseable tool to `CanonicalAction::Unknown`.
- **Compiled Lean 4 Policy Kernel (`kernel/`)** — Runs as a warm persistent child process (`agent-guard-kernel`) executing `stepWithPlugins` directly over trusted `GuardState`. Out-of-band `HostEvent` (`recordTestPass`, `grantApproval`) is separated at the type level from `AgentAction` so agents can never forge approvals or test passes.
- **Proof-Guided MCP Error Feedback (`proxy/src/mcp.rs`)** — On denial, returns a structured MCP tool error (`isError: true`, `structuredContent`) citing the violated theorem name, code, missing approval tag, and repair hint.

---

## Repository Layout

```text
AgentCode/
├── AGENTS.md                         # Dogfooding formally enforced contract for this repo
├── examples/
│   └── AGENTS.custom.md              # Full 3-layer example (extends + rules + plugins)
├── kernel/                           # Lean 4 verified policy kernel (Lake 5.0 / Lean v4.37.1)
│   ├── AgentGuard/
│   │   ├── Types.lean                # CanonPath, AgentAction, HostEvent, CustomRule, Policy, GuardState
│   │   ├── Semantics.lean            # baseStep, evalCustomRules, step, auditPolicy
│   │   ├── Presets.lean              # Layer-1 official verified presets & monotonic join
│   │   ├── Plugin.lean               # Layer-3 GuardPlugin interface & composition meta-theorems
│   │   ├── Examples/FinancePlugin.lean # Compiled Lean 4 domain plugin with domain theorems
│   │   ├── Theorems.lean             # 42 single-step, meta-, preset & ValidTrace inductive proofs
│   │   └── Codec.lean                # JSON codec & fail-closed preset resolver
│   └── Main.lean                     # Native NDJSON kernel daemon (`agent-guard-kernel`)
├── proxy/                            # Rust thin MCP proxy & AGENTS.md compiler (edition 2024)
│   └── src/
│       ├── agents_md.rs              # Fail-closed AGENTS.md parser & conflict detector
│       ├── canonicalizer.rs          # Symlink-safe path, strict URL & SQL canonicalization
│       ├── kernel_client.rs          # Warm NDJSON stdio IPC client for Lean 4 kernel
│       ├── mcp.rs                    # Transparent MCP JSON-RPC 2.0 proxy + repair feedback
│       └── main.rs                   # CLI (`proxy`, `list-presets`, `check-policy`, `demo`, `demo-layers`)
└── scripts/
    └── build.sh                      # One-command Lean proof build + codesign + Rust test/release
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
