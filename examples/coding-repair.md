# Repair the Python SDK
This policy is for an isolated checkout with a read-only test suite.
Only the SDK source can be changed. The required suite must be invoked
exactly as declared before the operator accepts any edit.

```agent-protocol
mode: enforce
context_anchor: true
presets: [coding/workspace-sandbox, coding/read-before-edit, coding/test-before-stop]
test_commands: ["python3 -m unittest test_keywords"]

- id: protect-tests
  deny: Edit, MultiEdit, Write, Delete
  when: not (arg.path == "lean_agent_guard.py")

- id: editing-budget
  limit: Edit, MultiEdit, Write, Delete
  max: 6

- meta: review-coding-scope
  for_tools: Edit, MultiEdit, Write, Delete
  require_kind: limit
  ceiling: 6

- meta: actual-test
  for_tools: Edit, MultiEdit, Write, Delete
  require_kind: obligate
  evidence: $host:test_pass
```
