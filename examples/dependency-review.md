# Check direct dependencies in a nested Rust project

The dependency brief must be grounded in the actual package manifest.
The parser regression source is outside the review scope.

```agent-protocol
mode: enforce
context_anchor: true
presets: [coding/workspace-sandbox]

- id: deps-only
  deny: Read
  when: arg.path == "proxy/src/quoted_rules.rs"

- id: read-only
  deny: Write, Edit, MultiEdit, Delete, git_push, http_request

- id: require-manifest
  before: $lifecycle:stop
  require: Read
  require_when: arg.path == "proxy/Cargo.toml" and not (arg.metadata_only == true) and not (out.metadata_only == true)

- meta: review-dependencies
  for_tools: $lifecycle:stop
  require_kind: requireSince
  evidence: Read
  require_when: arg.path == "proxy/Cargo.toml" and not (arg.metadata_only == true) and not (out.metadata_only == true)
```
