# 依赖升级的文档核验

```agent-protocol
mode: enforce
context_anchor: false
presets: [browser/strict-active-tab]

- id: crate-pages-only
  deny: new_page, navigate_page, browser_navigate
  when: not (arg.host == "docs.rs" and arg.url starts_with "https://docs.rs/tempfile/")

- id: no-background-research
  deny: new_page
  when: arg.background == true

- id: exclude-browser-mutations
  deny: evaluate_script, upload_file, browser_evaluate, browser_file_upload, browser_run_code, fill, press_key

- id: api-reference-receipt
  before: $lifecycle:stop
  require: take_snapshot, click
  require_when: out.snapshot.id exists and out.snapshot.role == "RootWebArea" and (out.snapshot.url == "https://docs.rs/tempfile/latest/tempfile/struct.NamedTempFile.html" or out.snapshot.url starts_with "https://docs.rs/tempfile/latest/tempfile/struct.NamedTempFile.html#")

- meta: no-search-snippets
  for_tools: $lifecycle:stop
  require_kind: requireSince
  evidence: take_snapshot, click
  require_when: out.snapshot.id exists and out.snapshot.role == "RootWebArea" and (out.snapshot.url == "https://docs.rs/tempfile/latest/tempfile/struct.NamedTempFile.html" or out.snapshot.url starts_with "https://docs.rs/tempfile/latest/tempfile/struct.NamedTempFile.html#")

- id: research-window-limit
  limit: new_page
  max: 3

- meta: bound-tab-creation
  for_tools: new_page
  require_kind: limit
  ceiling: 3

- meta: account-for-opened-tabs
  for_tools: new_page
  require_kind: obligate
  evidence: close_page, browser_close_tab
  where: earlier.out.pageId == this.arg.pageId
```
