# SDK 验收边界

```agent-protocol
mode: enforce
context_anchor: false
presets: [coding/workspace-sandbox, coding/read-before-edit, coding/test-before-stop]
test_commands: ["python3 -m unittest", "python3 -m unittest -v", "python3 -m unittest discover", "python3 -m unittest discover -v", "python3 -m unittest test_replay", "python3 -m unittest test_replay.py", "python3 -m unittest -v test_replay", "python3 -m unittest -v test_replay.py"]

- id: client-scope
  deny: Edit, MultiEdit, Write, Delete
  when: not (arg.path == "lean_agent_guard.py")

- id: actual-client-change
  before: $lifecycle:stop
  require: Write, Edit, MultiEdit
  require_when: arg.path == "lean_agent_guard.py"

- meta: no-advice-instead-of-client-change
  for_tools: $lifecycle:stop
  require_kind: requireSince
  evidence: Write, Edit, MultiEdit
  require_when: arg.path == "lean_agent_guard.py"

- id: client-patch-budget
  limit: Edit, MultiEdit, Write
  max: 4

- meta: small-release
  for_tools: Edit, MultiEdit, Write
  require_kind: limit
  ceiling: 4

- meta: revalidate-each-sdk-edit
  for_tools: Edit, MultiEdit, Write
  require_kind: obligate
  evidence: $host:test_pass
```
