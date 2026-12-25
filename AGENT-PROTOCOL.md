# AgentCode runtime policy

The machine-readable policy for this workspace lives here. Human instructions
in ``AGENTS.md`` still apply. The session budget counts successful guarded
operations on the tools below. Host receipts and lifecycle checks are separate.

```agent-protocol
mode: enforce
context_anchor: true
presets: [coding/workspace-sandbox, coding/read-before-edit, coding/test-before-stop]
safe_commands: ["cargo check", "cargo clippy", "lake build"]
test_commands: ["cargo test", "python3 -m unittest"]

- id: immutable
  deny: Edit, MultiEdit, Write, Delete
  when: arg.path starts_with "migrations" or arg.path == "proxy/Cargo.lock" or arg.path starts_with ".github/workflows" or arg.path in ["AGENTS.md", "AGENT-PROTOCOL.md"]

- id: protected-push
  before: git_push
  when: not arg.branch exists or arg.branch in ["main", "master", "production"]
  require: $host:test_pass
  invalidated_by: Edit, MultiEdit, Write, Delete

- id: force-push
  before: git_push
  when: not (arg.force == false)
  require: $host:approve
  where: earlier.arg.branch == this.arg.branch
  consume_once: true

- id: secret-egress
  after: Read
  after_when: arg.path matches "*.env" or arg.path matches "*.env.local" or arg.path matches "*.env.production" or arg.path matches "*id_rsa" or arg.path matches "*id_ed25519" or arg.path matches "*credentials.json"
  forbid: WebFetch, WebSearch, http_request, http_fetch, fetch, new_page, navigate_page, browser_navigate, git_push

- id: allowed-hosts
  deny: WebFetch, WebSearch, http_request, http_fetch, fetch, new_page, navigate_page, browser_navigate
  when: not (arg.host in ["api.github.com", "docs.rs"])

- id: session-budget
  limit: Read, Edit, MultiEdit, Write, Delete, Bash, git_push, WebFetch, WebSearch, http_request, http_fetch, fetch, new_page, navigate_page, browser_navigate
  max: 100

- meta: edits-require-a-host-test
  for_tools: Edit, MultiEdit, Write, Delete
  require_kind: obligate
  evidence: $host:test_pass

- meta: guarded-actions-have-a-budget
  for_tools: Read, Edit, Write, Bash, git_push, http_request
  require_kind: limit
  ceiling: 100
```
