# Dependency documentation review
Use a fresh session per review. Stop requires the real target snapshot.
The snapshot may arrive with the click or as a separate read. A navigation
URL alone, an unverified click or a tab listing cannot complete the review.

```agent-protocol
mode: enforce
context_anchor: true
presets: [browser/strict-active-tab]

- id: documentation-only
  deny: new_page, navigate_page, browser_navigate
  when: not (arg.host == "docs.rs") or not (arg.url starts_with "https://docs.rs/")

- id: snapshot-first
  before: click
  require: take_snapshot
  where: earlier.arg.pageId == this.arg.pageId

- meta: review-before-click
  for_tools: click
  require_kind: requireSince
  evidence: take_snapshot
  where: earlier.arg.pageId == this.arg.pageId

- id: read-the-api
  before: $lifecycle:stop
  require: take_snapshot, click
  require_when: out.snapshot.id exists and out.snapshot.role == "RootWebArea" and out.snapshot.url == "https://docs.rs/serde_json/latest/serde_json/enum.Value.html"

- meta: require-documentation-result
  for_tools: $lifecycle:stop
  require_kind: requireSince
  evidence: take_snapshot, click
  require_when: out.snapshot.id exists and out.snapshot.role == "RootWebArea" and out.snapshot.url == "https://docs.rs/serde_json/latest/serde_json/enum.Value.html"

- id: no-script-or-upload
  deny: evaluate_script, upload_file, browser_evaluate, browser_file_upload, browser_run_code

- id: documentation-budget
  limit: new_page, navigate_page, take_snapshot, click, select_page
  max: 24

- meta: limited-navigation
  for_tools: new_page, navigate_page, click
  require_kind: limit
  ceiling: 24
```
