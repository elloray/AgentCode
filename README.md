# LeanAgentGuard

A formally verified AI Agent runtime constraint firewall that compiles `AGENTS.md` rules into a **Lean 4 machine-checked policy kernel** wrapped by a thin **Rust MCP Proxy**.

## Architecture

1. **`AGENTS.md` → Policy Compiler** ([agents_md.rs](proxy/src/agents_md.rs)):
   - Parses fenced ```` ```agent-guard ```` / ```` ```lean-guard ```` blocks from `AGENTS.md`.
   - **Fail-Closed**: rejects unknown keys (typos like `protect_path`), unclosed fences, and conflicting scalar rules across multiple blocks.
   - **Self-Protecting**: automatically adds the loaded `AGENTS.md` path itself to `protectedPaths` so a prompt-injected agent cannot edit `AGENTS.md` to weaken its own constraints.
2. **Rust Thin MCP Proxy & Canonicalizer** ([canonicalizer.rs](proxy/src/canonicalizer.rs), [mcp.rs](proxy/src/mcp.rs)):
   - Resolves symlinks (`realpath`), eliminates `..`, rejects URL userinfo tricks, strips SQL comments & flags multi-statement SQL, and fails closed on unknown tools.
   - Communicates with the warm native Lean 4 binary over NDJSON stdio (~20–75 µs per decision).
3. **Lean 4 Verified Policy Kernel** ([Types.lean](kernel/AgentGuard/Types.lean), [Semantics.lean](kernel/AgentGuard/Semantics.lean), [Theorems.lean](kernel/AgentGuard/Theorems.lean)):
   - Zero `sorry`s, verified against the exact executable `step` function compiled into `agent-guard-kernel`.
   - Includes static policy audit (`auditPolicy`) and multi-step inductive trace theorems:
     - `fsWrite_always_safe` — Workspace sandbox + secret protection + `AGENTS.md` `protect_paths` immutability.
     - `trace_no_blind_write` — Multi-step **read-before-write precedence**: from a fresh session, `.fsWrite path` can NEVER succeed unless `.fsRead path` already happened earlier in the trace.
     - `trace_no_exfiltration_after_secret_read` — Multi-step **taint non-interference**: reading any secret permanently blocks ALL subsequent outbound HTTP requests (even to allowlisted hosts).
     - `trace_write_blocks_protected_push_until_host_test` — Multi-step **test-before-push gate**: any file write invalidates `testsPassed`, and NO agent action can forge it back to `true`.
     - `agent_cannot_forge_approval` — Single-use out-of-band human approvals cannot be minted or replayed by agents.
     - `trace_budget_never_exceeded` — Step budget never exceeds `maxSteps`.

## Quick Start

Run these commands from the repository root with [Elan](https://github.com/leanprover/elan) and a Rust toolchain supporting edition 2024 installed.

```bash
# Build Lean 4 kernel (verifying all proofs) + Rust release proxy
./scripts/build.sh

# Compile & statically audit AGENTS.md rules via the Lean 4 kernel
./proxy/target/release/agent-guard-proxy check-policy \
  --workspace "$PWD" \
  --agents-md "$PWD/AGENTS.md" \
  --kernel ./kernel/.lake/build/bin/agent-guard-kernel

# Run 19-scenario end-to-end AGENTS.md verification demo
./proxy/target/release/agent-guard-proxy demo \
  --workspace "$PWD" \
  --kernel ./kernel/.lake/build/bin/agent-guard-kernel

# Wrap any stdio MCP server transparently (auto-loads <workspace>/AGENTS.md)
./proxy/target/release/agent-guard-proxy proxy \
  --workspace "$PWD" \
  --kernel ./kernel/.lake/build/bin/agent-guard-kernel \
  -- <your-mcp-server-cmd>
```
