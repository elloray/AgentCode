# 每周归档

```agent-protocol
mode: enforce
context_anchor: false

- tool: run_statistics
  version: 1
  effect: read
  inputs: []
  outputs: [edition, samples, statistics, complete]
  output_types: [edition:id, samples:int, statistics:string, complete:bool]
  success: ok
  success_when: out.complete == true and out.samples > 0

- tool: file_brief
  version: 1
  effect: write
  inputs: [edition, commentary]
  input_types: [edition:id, commentary:string]
  outputs: [edition, receipt, digest, persisted]
  output_types: [edition:id, receipt:id, digest:id, persisted:bool]
  success: ok
  success_when: out.persisted == true

- id: new-statistics-per-issue
  before: file_brief
  require: run_statistics
  require_when: out.complete == true and out.samples > 0
  where: earlier.out.edition == this.arg.edition
  consume_once: true
  valid_for_secs: 600

- meta: bind-every-publication
  for_effect: write
  require_kind: requireSince
  evidence: run_statistics
  require_when: out.complete == true and out.samples > 0
  where: earlier.out.edition == this.arg.edition
  consume_once: true
  max_age_secs: 600

- id: unique-edition
  limit: file_brief
  max: 1

- meta: one-final-copy
  for_effect: write
  require_kind: limit
  ceiling: 1

- id: filed-on-disk
  before: $lifecycle:stop
  require: file_brief
  require_when: out.persisted == true and out.receipt exists and out.digest exists

- meta: receipt-before-completion
  for_tools: $lifecycle:stop
  require_kind: requireSince
  evidence: file_brief
  require_when: out.persisted == true and out.receipt exists and out.digest exists
```
