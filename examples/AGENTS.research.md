# Research / Data Agent Policy (Zero-Opinion Microkernel Example)

This example demonstrates **Pure Microkernel Mode (`use:`)** with **ZERO hardcoded base axioms**:
- **Enabled**: only `guard/fail-closed-unknown`, `net/host-allowlist`, `db/readonly`, and `guard/step-budget`.
- **Not forced**: no `net/secret-taint` (so reading an API key file does NOT kill outbound `docs.rs` calls), no `coding/read-before-write`, no `coding/test-before-push`, and no `guard/workspace-sandbox`.
- Every enabled plugin's standalone Lean 4 theorem is automatically lifted to the composed session by `microTrace_projects_to_slot` (proven with zero axioms in `kernel/AgentGuard/Microkernel.lean`).

```agent-guard
use:
  - guard/fail-closed-unknown
  - net/host-allowlist
  - db/readonly
  - guard/step-budget

allowed_hosts:
  - api.github.com
  - docs.rs
  - arxiv.org

max_steps: 80
```
