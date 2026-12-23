# AgentCode Engineering Rules (`AGENTS.md`)

This repository uses **LeanAgentGuard** to turn `AGENTS.md` rules from soft prompt suggestions into **mathematically proven, fail-closed runtime invariants** enforced by the compiled Lean 4 policy kernel.

## Human-Readable Guidelines
- Never modify database migrations (`migrations/`), lockfiles (`proxy/Cargo.lock`), CI workflows (`.github/workflows/`), or this `AGENTS.md` file itself.
- Always read a file (`fs_read`) before overwriting it (`fs_write`) — no blind edits.
- Never push to protected branches (`main`, `master`, `production`) before verified tests pass; force-push always requires explicit human approval.
- Never leak secrets (`.env`, private keys, credentials) over the network.

## Formally Enforced Contract (Compiled into Lean 4 Kernel)

```agent-guard
# Immutable files & directories (reads allowed, writes/deletes mathematically blocked)
protect_paths:
  - migrations
  - proxy/Cargo.lock
  - .github/workflows

# Sensitive filenames that permanently taint the session on read (blocks all future HTTP egress)
secret_names:
  - .env
  - .env.local
  - .env.production
  - id_rsa
  - id_ed25519
  - credentials.json

# Read-before-write precedence invariant (enforced by theorem `trace_no_blind_write`)
require_read_before_write: true

# Protected branches & mandatory verified test gate (enforced by `trace_write_blocks_protected_push_until_host_test`)
protected_branches: [main, master, production]
require_tests_before_push: true

# Outbound network allowlist (only usable BEFORE reading any secret)
allowed_hosts:
  - api.github.com
  - docs.rs

# Hard step budget per agent session (enforced by `trace_budget_never_exceeded`)
max_steps: 100
```
