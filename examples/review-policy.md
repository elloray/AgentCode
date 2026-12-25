# Example user policy for a records service

The trusted host resolves authenticated principal IDs and verifies both reviewers
are owners of this contract. The two approvals and the author must refer to the
same immutable revision. The host submits one attestation only after those checks.
Lean checks the distinct IDs, verdict, scope, age and consumption of that attestation.
The only agent-callable tool in this example is the archive service.

```agent-protocol
mode: enforce
context_anchor: true

- tool: archive_contract
  version: 1
  effect: external
  inputs: [contractId, version]
  outputs: [receiptId]
  success: ok

- id: archive-after-review
  before: archive_contract
  require: $host:reviewed
  require_when: arg.verdict == "pass" and distinct(arg.author, arg.reviewer1, arg.reviewer2)
  where: earlier.arg.contractId == this.arg.contractId and earlier.arg.version == this.arg.version
  consume_once: true
  valid_for_secs: 300

- meta: review-every-external-action
  for_effect: external
  require_kind: requireSince
  evidence: $host:reviewed
  require_when: arg.verdict == "pass" and distinct(arg.author, arg.reviewer1, arg.reviewer2)
  where: earlier.arg.contractId == this.arg.contractId and earlier.arg.version == this.arg.version
  consume_once: true
  max_age_secs: 300

- clause: two-independent-reviewers
  intent: Archive only after two different authorized reviewers other than the author approve the same version
  rule: archive-after-review
  facts: [contractId, version, verdict, author, reviewer1, reviewer2]
  positive: {"history":[{"call":{"tool":"$host:reviewed","args":{"contractId":"d","version":1,"author":"ann","reviewer1":"bob","reviewer2":"cy","verdict":"pass"}},"ok":true}],"call":{"tool":"archive_contract","args":{"contractId":"d","version":1}}}
  negative: {"history":[{"call":{"tool":"$host:reviewed","args":{"contractId":"d","version":1,"author":"ann","reviewer1":"bob","reviewer2":"bob","verdict":"pass"}},"ok":true}],"call":{"tool":"archive_contract","args":{"contractId":"d","version":1}}}
```
