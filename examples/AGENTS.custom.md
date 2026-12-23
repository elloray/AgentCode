# Enterprise 3-Layer Agent Contract Example (`examples/AGENTS.custom.md`)

This example showcases all three layers of **LeanAgentGuard**:
1. **Layer 1 (`extends:`)** — Official Lean-verified rule presets (`coding/strict@v1`, `db/readonly@v1`).
2. **Layer 2 (`rules:`)** — User-authored declarative custom rules under the proven **Deny-Override** meta-theorem (`custom_rules_never_weaken_official`).
3. **Layer 3 (`plugins:`)** — Compiled Lean 4 domain plugins (`finance` — `finance_plugin_protects_ledger`).

```agent-guard
# Layer 1: Compose official Lean-verified rule packs (monotonic hardening; cannot be weakened)
extends:
  - coding/strict@v1
  - db/readonly@v1

# Layer 3: Activate compiled Lean 4 expert plugins
plugins:
  - finance

# Project-specific parameter additions
protect_paths:
  - billing
  - infra/terraform

allowed_hosts:
  - api.github.com
  - docs.rs

max_steps: 80

# Layer 2: User-defined declarative rules (no Lean coding required)
rules:
  - id: no-delete-sql
    when:
      action: fs_delete
      path_ext: .sql
    effect: deny
    message: "Deleting .sql files is prohibited in this repository."
    hint: "Create a forward rollback migration file instead of deleting existing SQL."

  - id: no-http-post
    when:
      action: http_request
      http_method: POST
    effect: deny
    message: "Outbound HTTP POST mutations are forbidden by project policy."
    hint: "Use read-only HTTP GET requests only."

  - id: prod-table-approval
    when:
      action: sql_query
      table_prefix: prod_
    effect: require_approval
    message: "Querying prod_* tables requires single-use DBA approval."
    hint: "Request single-use approval token 'rule:prod-table-approval' before querying prod_* tables."

  - id: release-branch-approval
    when:
      action: git_push
      branch_prefix: release/
    effect: require_approval
    message: "Pushing to release/* branches requires release-manager approval."
    hint: "Request single-use approval token 'rule:release-branch-approval' or push to a feature branch."
```
