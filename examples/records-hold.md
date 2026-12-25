# A user-defined hold and maintenance window

An inspection places one document on hold. The host can release that same
document. A maintenance lock also freezes publication across the whole batch.
The service authenticates document IDs and reports whether inspection finished.

```agent-protocol
mode: enforce
context_anchor: true

- tool: inspect_record
  version: 1
  effect: evidence
  inputs: [doc]
  input_types: [doc:id]
  outputs: [done]
  output_types: [done:bool]
  success: ok
  success_when: out.done == true

- tool: lock_batch
  version: 1
  effect: write
  inputs: [reason]
  input_types: [reason:string]
  outputs: []
  success: ok

- tool: publish_record
  version: 1
  effect: external
  inputs: [doc]
  input_types: [doc:id]
  outputs: [receiptId]
  output_types: [receiptId:id]
  success: ok

- id: hold
  after: inspect_record
  forbid: publish_record
  where: earlier.arg.doc == this.arg.doc
  cleared_by: $host:release_record
  clear_field: arg.doc

- meta: require-hold
  for_effect: external
  require_kind: forbidAfter
  evidence: inspect_record
  where: earlier.arg.doc == this.arg.doc
  allow_clear_by: $host:release_record
  clear_field: arg.doc

- id: maintenance
  workflow: open
  transition: open -> locked on lock_batch when arg.reason == "maintenance"
  forbid_in: locked -> publish_record

- meta: require-maintenance
  for_effect: external
  require_kind: workflow
  in_state: locked
  witness: [{"call":{"tool":"lock_batch","args":{"reason":"maintenance"}},"ok":true}]

- clause: same-document
  intent: A held document is frozen while unrelated documents remain available
  rule: hold
  facts: [doc, done]
  positive: {"history":[{"call":{"tool":"inspect_record","args":{"doc":"A"}},"out":{"done":true},"ok":true}],"call":{"tool":"publish_record","args":{"doc":"B"}}}
  negative: {"history":[{"call":{"tool":"inspect_record","args":{"doc":"A"}},"out":{"done":true},"ok":true}],"call":{"tool":"publish_record","args":{"doc":"A"}}}
```

Run `agents-lean check --agents-md examples/records-hold.md`. Removing a
trigger, binding a missing field, using a wildcard release, or moving the lock
to an unreachable state makes this policy fail the check. The witness lists
completed events in chronological order. It demonstrates one executable
history in the protocol, subject to the supplied tool declarations.
