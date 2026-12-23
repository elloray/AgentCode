<div align="center">

# LeanAgentGuard

**Executable next-gen `AGENTS.md` — a Lean 4 runtime guardrail AI agents cannot bypass.**

**English** · [简体中文](README.zh-CN.md)

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-2563eb.svg" alt="License: MIT" height="20" /></a>
  <a href="kernel/lean-toolchain"><img src="https://img.shields.io/badge/Lean%204-v4.37.1-7c3aed.svg" alt="Lean 4 v4.37.1" height="20" /></a>
  <a href="proxy/Cargo.toml"><img src="https://img.shields.io/badge/Rust-1.85%2B-ea580c.svg" alt="Rust" height="20" /></a>
  <a href="#why-you-can-trust-it"><img src="https://img.shields.io/badge/Lean%204%20Proofs-96%20Theorems%20%7C%200%20sorry-16a34a.svg" alt="96 Theorems, 0 sorry" height="20" /></a>
  <a href="#30-second-quick-start"><img src="https://img.shields.io/badge/Runtime-Zero%20Daemon%20%7C%20~5ms-0891b2.svg" alt="Zero Daemon ~5ms" height="20" /></a>
</p>

[What It Solves](#what-it-solves) · [30-Second Quick Start](#30-second-quick-start) · [Writing Rules](#writing-rules) · [Live Controls & Audit](#live-controls--audit) · [Why Trust It](#why-you-can-trust-it) · [Full Manual](docs/manual.md)

</div>

---

## What It Solves

Plain `AGENTS.md` files and system prompts are only polite suggestions — during long sessions or prompt injections, models forget, cut corners, or route around them.

**LeanAgentGuard** upgrades agent rules into a real, executable runtime guardrail sitting in front of every tool call (via Claude Code / Cursor hooks and an MCP wrapper) before any file edit, shell command, HTTP call, or database query runs:

- **Stop accidental edits & deletions**: Protect immutable files (`migrations/`, `Cargo.lock`, `AGENTS.md` itself); require reading an existing file before overwriting it; require one-time human approval for deletes, force-pushes, or destructive SQL.
- **Stop multi-step secret leaks**: Once an agent reads `.env`, `id_rsa`, or other secrets, **all outbound HTTP and external MCP tools (like Slack or GitHub posting) are automatically blocked for the rest of the session** — even across Bash, hooks, and MCP servers.
- **Keep long-horizon tasks on track**:
  - **Workflow phases**: Stay read-only while exploring, edit only during implementation, freeze code during verification/release.
  - **Scope & blast-radius caps**: Lock edits to specific folders (like `src/auth`), cap how many distinct files can be touched, and trip a circuit breaker if the agent loops on the same file repeatedly.
  - **Real test gates**: Editing code locks `git push main` until a real test run exits with code `0`.
  - **Safe subagents**: Spawned child agents can only narrow their parent's permissions — never widen directories or clear secret taint.
- **Self-correcting feedback**: Every block tells the agent *why* it was stopped and *what to do instead* so it can fix its plan instead of getting stuck.
- **Pick only what you need**: **20 independent safety plugins** with zero forced defaults — give a coding agent full protection, or give a research agent just a domain allowlist, read-only DB, and step cap.

| | Prompt-Only `AGENTS.md` | Simple Regex / Single-Step Filters | **LeanAgentGuard** |
| :--- | :--- | :--- | :--- |
| Holds up over long sessions? | Fades on context compaction | Single-step only | **Hard block on every tool call** |
| Stops "read `.env` → exfiltrate"? | No | Can't track cross-step state | **Tracked across Bash, hooks & MCP** |
| Overhead | Costs prompt tokens every turn | Varies | **0 background daemons, 0 MB idle RAM, ~5 ms/hook** |
| Rule reliability | Conflicts fail silently | Easy to miss edge cases | **Core rules mathematically proven in Lean 4 (96 theorems)** |

---

## 30-Second Quick Start

> **Requirements:** [Elan (Lean 4)](https://github.com/leanprover/elan) and Rust 1.85+.

### 1. Build & Install

```sh
git clone https://github.com/elloray/AgentCode.git && cd AgentCode
./scripts/build.sh
./scripts/install.sh   # Installs agent-guard-proxy (1.8 MB) & agent-guard-kernel (2.7 MB) to ~/.local/bin
```

### 2. Generate Rules in Plain English or Chinese (No Syntax Needed)

Run inside your project — LeanAgentGuard turns plain language into `AGENTS.md` rules and immediately self-checks them with Lean 4:

```sh
cd /path/to/your/project

# Option A: Describe rules in plain language + automatic Lean 4 check
agent-guard-proxy draft \
  "Start in explore phase. Lock scope to src/auth. Do not modify migrations. Allow cargo check and cargo test. Read before write. Never delete .sql files. Max 10 modified files, max 4 consecutive edits to the same file. Only allow api.github.com." \
  --out AGENTS.md

# Option B: Start from a ready-made template (coding | research | db-readonly | ops-strict | minimal)
agent-guard-proxy init --profile coding

# Optional: Set a user-wide baseline (~/.agent-guard/global.md) protecting even repos without AGENTS.md
agent-guard-proxy init --global --profile minimal
```

### 3. Connect Claude Code / Cursor / Gemini CLI (or Any Shell Agent)

```sh
agent-guard-proxy setup-claude --write   # Wires Claude Code PreToolUse + PostToolUse hooks
agent-guard-proxy setup-cursor --write   # Wires Cursor native hooks (.cursor/hooks.json) + MCP
agent-guard-proxy setup-gemini --write   # Wires Gemini CLI BeforeTool hook (.gemini/settings.json)
agent-guard-proxy exec -- cargo test     # Universal guard wrapper for Codex / Aider / CI
agent-guard-proxy doctor                 # Verify everything is green
```

Want to see it in action right away? Run the built-in demos inside this repo:

```sh
./proxy/target/release/agent-guard-proxy demo-v1            # Full feature tour (MCP, subagents, reports, diff)
./proxy/target/release/agent-guard-proxy demo-long-horizon  # Phases, scope lock, anti-loop & blast radius
./proxy/target/release/agent-guard-proxy repl               # Interactive sandbox to test rules live
```

---

## Writing Rules

Put a ```` ```agent-guard ```` block inside your repo's `AGENTS.md`. **Edits take effect immediately with no service to restart**, and `AGENTS.md` automatically protects itself so an agent cannot rewrite its own rules.

### Style 1: Pick Exact Plugins (Recommended)

Run `agent-guard-proxy list-plugins` to see all 20 plugins. For example, `coding/read-before-overwrite` lets agents freely create brand-new files while still requiring a read before overwriting existing ones:

```markdown
```agent-guard
use:
  - guard/workspace-sandbox        # Stay inside the workspace
  - guard/protect-paths            # Lock critical files/folders
  - coding/read-before-overwrite   # Allow new files; require read before editing existing ones
  - coding/test-before-push        # Require passing tests before pushing to main
  - net/secret-taint               # Block outbound HTTP & external MCP after reading .env
  - net/host-allowlist             # Only allow listed domains
  - flow/phase-gate                # Enforce explore / implement / verify / release phases
  - flow/blast-radius              # Cap total distinct files modified
  - flow/anti-loop                 # Break repetitive edit loops on the same file

protect_paths: [migrations, Cargo.lock]
allowed_hosts: [api.github.com, docs.rs]
safe_commands: ["cargo check", "cargo test"]
max_modified_files: 15
max_consecutive_same_file_writes: 5
```
```

### Style 2: Start From Presets + Add Custom Rules

Use `extends:` to inherit official rule packs and layer your own rules on top (custom rules can **only make policies stricter**, never poke holes in official packs):

```markdown
```agent-guard
extends:
  - coding/strict@v1
  - db/readonly@v1

# Classify third-party MCP tools (undeclared tools are blocked by default)
tool_capabilities:
  - "mcp__context7__*: read_only"
  - "mcp__slack__post_*: external_network"   # Auto-blocked after reading .env
  - "mcp__github__create_*: privileged"      # Requires one-time human approval

# Custom project rules
rules:
  - id: no-delete-sql
    when: { action: fs_delete, path_ext: .sql }
    effect: deny
    message: "Do not delete .sql files."
    hint: "Add a forward rollback migration instead."

  - id: prod-table-approval
    when: { action: sql_query, table_prefix: prod_ }
    effect: require_approval
    message: "Querying prod_* tables requires one-time human approval."
```
```

> More runnable templates: [`examples/AGENTS.custom.md`](examples/AGENTS.custom.md) and [`examples/AGENTS.research.md`](examples/AGENTS.research.md). Print a one-screen cheat sheet anytime with `agent-guard-proxy syntax` or read the **[Full Manual](docs/manual.md)**.

---

## Live Controls & Audit

Control running agents from a separate terminal — agents cannot forge any of these commands:

```sh
# 0. Open the live operator cockpit (see blocks in real time; press y/c/e/d to respond)
agent-guard-proxy watch

# 1. Control phases & directory scope
agent-guard-proxy phase explore                  # Read-only exploration
agent-guard-proxy phase implement                # Unlock code edits
agent-guard-proxy lock-scope src/auth tests/auth # Restrict writes to these folders

# 2. Run verified tests & grant one-time checkpoints (Claude Code PostToolUse also auto-unlocks `test_commands`)
agent-guard-proxy run-test -- cargo test         # Exit 0 unlocks protected git push
agent-guard-proxy approve <TAG>                  # One-time approval for a blocked action
agent-guard-proxy continue-loop                  # Resume after reviewing an anti-loop break
agent-guard-proxy extend-files 5                 # Raise the modified-file cap by +5
agent-guard-proxy declassify                     # Clear secret taint after manual review

# 3. Parallel sessions & scoped subagents
agent-guard-proxy sessions                       # Inspect all active sessions
agent-guard-proxy spawn-session --parent default --child worker-1 src/auth/jwt

# 4. Dry-run policies, generate PR proof reports & guard CI against rule weakening
agent-guard-proxy simulate --trace examples/trace.sample.json
agent-guard-proxy verify-audit                   # Verify tamper-evident log + Lean 4 replay
agent-guard-proxy report --format html --out proof.html
agent-guard-proxy policy-diff --base old.md --head AGENTS.md
```

Wrap any stdio MCP server transparently with `proxy`:

```sh
agent-guard-proxy proxy --workspace /path/to/your/repo \
  -- npx -y @modelcontextprotocol/server-filesystem /path/to/your/repo
```

---

## Why You Can Trust It

1. **The code that runs IS the code Lean 4 proved**: Instead of writing separate proofs and hand-coded runtime checks, the 2.7 MB decision engine is compiled directly from Lean 4 with **96 machine-checked theorems and 0 `sorry`s**.
2. **Ultra-lightweight with zero background daemon**: No resident server to babysit — just a **2.7 MB** kernel + **1.8 MB** proxy synchronized via OS file locks (`flock`) and atomic snapshots (**0 idle RAM**, **~5 ms** per hook, deadlock-free across parallel hooks/MCP, and crash-resilient via automatic log replay).
3. **Hard to bypass, low false positives**: Allows everyday read-only pipes (`rg foo src | head -n 20`) and safe `cd dir && cargo test`, while blocking `git push --no-verify`, `curl -d @.env`, `rm -rf`, subshells, symlink escapes, and SQL comment tricks — and `cat .env | head` still triggers secret taint. For risk-free Day-1 onboarding, set `mode: observe` to shadow-log would-be blocks, inspect them with `report`, then switch to `enforce`.

<details>
<summary>Technical Details: Architecture, Benchmarks, Proven Theorems & Repo Layout</summary>

### Architecture

```mermaid
flowchart LR
    Agent["Claude Code / Cursor / MCP"] -->|"POSIX flock"| Proxy["Rust Guard Proxy (1.8 MB)<br/>Safe-Exec + Path Normalization + Atomic Snapshot"]
    Operator["Operator CLI<br/>(phase / lock-scope / run-test / approve)"] -.->|"Trusted HostEvent"| Proxy
    Rules["AGENTS.md Rules"] -->|"Live Reload"| Proxy
    Proxy -->|"Typed Action + Snapshot"| Kernel["Lean 4 Verified Kernel (2.7 MB)<br/>96 Theorems · 20 Atomic Plugins"]
    Kernel -->|"Allow / Deny + Repair Hint"| Proxy
    Proxy --> Audit["SHA-256 Hash-Chained Audit Log<br/>(Self-Healing Lean Replay)"]
```

### Measured Locally (Apple Silicon)

- **Footprint**: **2.7 MB** Lean 4 kernel (4.5 MB peak RSS, zero `libLean` dependency via `MiniJson.lean`) + **1.8 MB** Rust proxy; **0 background processes / 0 MB idle RAM**.
- **Latency**: **5.09 ms median** full cold hook round-trip; **19–60 µs** warm step.
- **Verification**: **40/40** Lean 4 build targets (**96 theorems, 0 `sorryAx`**); **33/33** Rust unit tests; all 7 E2E demos + concurrent/crash-recovery + multi-agent (`cursor-hook` / `gemini-hook` / `exec` / `global.md` / `watch` / `observe` / `post-hook`) verification suites pass.

### Highlighted Machine-Checked Theorems

- **Zero-Axiom Microkernel Composition** ([`Microkernel.lean`](kernel/AgentGuard/Microkernel.lean)): `microStep_veto_enforced`, `microStep_projects_slot`, `microTrace_projects_to_slot` (any combination of plugins automatically preserves every selected plugin's multi-step safety theorem with zero cross-plugin interference).
- **Multi-Step Trace Safety** ([`Theorems.lean`](kernel/AgentGuard/Theorems.lean) & [`AtomicPlugins.lean`](kernel/AgentGuard/AtomicPlugins.lean)): `trace_no_exfiltration_after_secret_read`, `atomic_secret_taint_blocks_external_mcp`, `trace_no_blind_write`, `trace_write_blocks_protected_push_until_host_test`, `trace_explore_phase_immutable`, `trace_locked_scope_never_escaped`, `trace_blast_radius_bounded`, `trace_write_loop_bounded`, `atomic_action_quota_trace_bounded`, `atomic_prerequisite_trace_enforced`, `subagent_scope_attenuation_sound`.
- **Monotonicity** ([`Theorems.lean`](kernel/AgentGuard/Theorems.lean) & [`Plugin.lean`](kernel/AgentGuard/Plugin.lean)): `custom_rules_never_weaken_official`, `plugins_monotonic_hardening`.

### Repository Layout

```text
AgentCode/
├── AGENTS.md                   # Dogfooding contract used by this repo
├── examples/                   # Starter templates (custom / research) & simulation trace
├── docs/                       # Full user manual (manual.md / manual.zh-CN.md)
├── kernel/                     # Lean 4 microkernel, 20 plugins, 96 theorems, pure-Init MiniJson
├── proxy/                      # Zero-daemon Rust fence (flock store, hooks, MCP proxy, draft, report, diff)
└── scripts/                    # build.sh / install.sh / package-release.sh
```

</details>

---

Licensed under the [MIT License](LICENSE). Issues and PRs are welcome.
