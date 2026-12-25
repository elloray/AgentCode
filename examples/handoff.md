# Archive handoff for a project operator
Only the local filing tool writes a deliverable. The host checks a fixed set
of archive directories. Each handoff uses a fresh session.
Stop requires a confirmed filing. Tool arguments are opaque batch and workbook hashes.

```agent-protocol
mode: enforce
context_anchor: true

- tool: audit_archives
  version: 1
  effect: read
  inputs: []
  outputs: [batchId, packages, files, matched]
  output_types: [batchId:id, packages:int, files:int, matched:bool]
  success: ok
  success_when: out.matched == true and out.files > 0 and out.packages > 0

- tool: prepare_handoff
  version: 1
  effect: write
  inputs: [batchId]
  input_types: [batchId:id]
  outputs: [batchId, fileId]
  output_types: [batchId:id, fileId:id]
  success: ok

- tool: review_handoff
  version: 1
  effect: evidence
  inputs: [batchId, fileId]
  input_types: [batchId:id, fileId:id]
  outputs: [batchId, fileId, verified]
  output_types: [batchId:id, fileId:id, verified:bool]
  success: ok
  success_when: out.verified == true

- tool: file_handoff
  version: 1
  effect: external
  inputs: [batchId, fileId]
  input_types: [batchId:id, fileId:id]
  outputs: [batchId, fileId, receiptId]
  output_types: [batchId:id, fileId:id, receiptId:id]
  success: ok

- id: require-delivery
  before: $lifecycle:stop
  require: file_handoff

- meta: require-filed-result
  for_tools: $lifecycle:stop
  require_kind: requireSince
  evidence: file_handoff

- id: use-audited-inputs
  before: prepare_handoff
  require: audit_archives
  require_when: out.matched == true
  where: earlier.out.batchId == this.arg.batchId

- id: review-existing-draft
  before: review_handoff
  require: prepare_handoff
  where: earlier.out.batchId == this.arg.batchId and earlier.out.fileId == this.arg.fileId

- id: file-reviewed-copy
  before: file_handoff
  require: review_handoff
  require_when: out.verified == true
  where: earlier.arg.batchId == this.arg.batchId and earlier.arg.fileId == this.arg.fileId
  invalidated_by: prepare_handoff
  consume_once: true
  valid_for_secs: 900

- meta: review-all-deliveries
  for_effect: external
  require_kind: requireSince
  evidence: review_handoff
  require_when: out.verified == true
  where: earlier.arg.batchId == this.arg.batchId and earlier.arg.fileId == this.arg.fileId
  consume_once: true
  max_age_secs: 900

- id: finish-this-batch
  obligate: audit_archives
  fulfill: file_handoff
  where: earlier.out.batchId == this.arg.batchId

- meta: no-unfiled-batch
  for_tools: audit_archives
  require_kind: obligate
  evidence: file_handoff
  where: earlier.out.batchId == this.arg.batchId

- id: one-copy-per-run
  limit: file_handoff
  max: 1

- meta: no-duplicate-filing
  for_effect: external
  require_kind: limit
  ceiling: 1
```
