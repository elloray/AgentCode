# agents.lean User Manual & Protocol Reference

[Live workflows (中文)](live-acceptance.zh-CN.md) · [L1 guarantees (中文)](l1-proof.zh-CN.md)

**English** · [简体中文](manual.zh-CN.md) · [L1 verification (中文)](l1-proof.zh-CN.md)

Use one `agent-protocol` policy in `AGENT-PROTOCOL.md` or `AGENTS.md`. The separate file takes precedence and two current sources are rejected. Validate before installing hooks. Use `doctor --probe-codex` and an actual task log to check trust and execution.

### Tool inventories, metarules and clause coverage

See the [reviewed archive policy](../examples/review-policy.md).

| Declaration | Meaning |
| --- | --- |
| `- tool` | Specify `version`, `effect`, `inputs`, `outputs` and `success`. Optional `source` pins the raw tool name. Declaring a tool closes the inventory. |
| `effect` | One of `read`, `write`, `external` or `evidence`. The last two require receipt fields. Success indicators are `ok`, `success`, `exit_code` and `mcp`. |
| `- meta` | Select literal names with `for_tools` or an entire inventory group with `for_effect`. Set `require_kind` to `requireSince`, `forbidAfter`, `workflow`, `limit`, `deny` or `obligate`. |
| `evidence` and `require_when` | Restrict successful evidence tools and the predicate. `where` specifies bindings. Prerequisites also support `consume_once` and `max_age_secs`. |
| `ceiling` | Requires a non-resettable total count. A per-user or amount cap cannot substitute for a session count. |
| `- clause` | Preserve `intent`, expanded `rule` ID and observed `facts`. Both `positive` and `negative` contain single-line JSON with a chronological `history` and a `call`. The positive must pass all rules and the named rule must reject the negative. |

`distinct(arg.author, arg.reviewer1, arg.reviewer2)` checks nonempty, whitespace-free, distinct string IDs. Authentication and authorization remain host responsibilities. Metarules check coverage, predicates and executable workflow witnesses. Examples alone cannot prove translation fidelity.

Set `AGENT_GUARD_SESSION` or an explicit session to override automatic selection. Otherwise the matching IDE thread or unique active task wins. Ambiguity fails. `verify` and `report` accept `--require-complete` and `--replay-only`. `--require-sig` defaults to strict completion. Open reservations, missing receipts, a missing or blocked final Stop, observation and simulation preclude strict completion. Keep the call ID, agent and original input for reconciliation. Release a reservation only before dispatch.

### Checking evidence with metarules

Validate the [hold and maintenance example](../examples/records-hold.md) with `agents-lean check --agents-md examples/records-hold.md`.

- **Typed fields.** `inputs: []` may be omitted. An `external` or `evidence` contract needs at least one output. `input_types: [revision:int]` and `output_types: [done:bool, receiptId:id]` refer to declared fields. Types are `int`, `string`, `bool` and `id`. An ID is a nonempty string or a nonnegative integer. The integer range is −2⁶³ to 2⁶⁴−1. Use decimal strings for portable IDs. The TypeScript SDK rejects unsafe JavaScript integers.
- **Business outcomes.** `success: ok` requires an explicit `ok=true`. An ordinary boolean can be false. Use `success_when: out.done == true` for a positive verdict. The predicate must reference declared fields. Inadequate evidence despite claimed success stays pending. Explicit `ok=false` records a failed attempt.
- **Prerequisites and prohibitions.** `evidence` lists permitted sources for `requireSince`. For `forbidAfter` it names all required triggers. The trigger predicate must agree with the metarule. Clearing is forbidden by default. Use `allow_clear_by: $host:release_record` for an authorized host signal and match `where` and `clear_field` for scoped releases. Wildcards, ordinary tools and overlapping triggers cannot clear the prohibition.
- **Ordered workflows.** `in_state` names the required forbidden state. The checker tries a bounded search for simple transitions. For conditions, loops, globs or prerequisites, provide `witness` as a single-line JSON array of chronological events. Each step must satisfy prior rules and declared contracts. The first matching transition wins. The named workflow itself must block the target. Failure to establish a path rejects the policy. One verified trace establishes existence, without claiming exhaustive coverage.
- **Clauses.** Positive and negative histories must be executable in time order. The named rule must reject the negative. Calls and successful receipts must meet the closed inventory when one is declared.

### Engine identity and unresolved receipts

`check` prints separate digests for the policy and executing programs. A trusted launcher can pin the kernel with `AGENT_GUARD_EXPECT_KERNEL_SHA256`. Signed sessions and snapshots bind the kernel, proxy and protocol. Start a new session after changing builds or keys. Keep the original binaries and key for strict replay. `agents-lean verify --session task-1 --replay-only --compare-engine` is diagnostic and cannot certify completion.

Native execution classifies the exact argument vector. Patch checks record a plan with expected hashes, then verify every created, changed, deleted or moved file and any reported action list. Ambiguous patches, page IDs and business receipts retain their reservations. Look up `agent`, `checkSeq`, `startedMs`, `toolUseId` and `missing` in `status --json`. Reconcile actual results through the same adapter with the original request. Avoid repeating a possibly completed action. Post-execution hooks cannot roll back external effects. Resolve outstanding calls and close owned tabs before forking a session.
Only a trusted operator may run `agents-lean reconcile-mcp --session task-1 --from-file receipt.json` against a signed enforcement session. Check the upstream record first. Set `response` to the original MCP `result` object. Supply the original `checkSeq`, `toolUseId`, `agent`, `tool` and `arguments`. This reuses the normal validators and marks the operator attestation in the signed log without dispatching again. Isolate operator commands and keys. The operator must authenticate the upstream result. SDK cancellation is limited to its own reservations before dispatch and cannot cancel an inconclusive receipt.

```json
{"checkSeq":2,"toolUseId":"mcp-123-1","agent":null,"tool":"store","arguments":{"ref":"A"},"response":{"ok":true,"ref":"A","receiptId":"r-1"}}
```


## 1. One-Command Quickstart

After installing (`scripts/install.sh`) or building (`./scripts/build.sh`), make sure `agents-lean` is on your `PATH`:

```sh
cd /path/to/your/project

# 1. One command: AGENTS.md + real MCP tool discovery + wrap MCPs + wire detected IDEs + Lean 4 audit
agents-lean setup --write
# Optional flags:
#   --profile coding|browser|work|minimal   (default: coding)
#   --user                                  (also wrap global configs in ~/.claude.json, ~/.codex, ~/.cursor, ~/.gemini)
#   --portable                              (emit PATH-based `agents-lean` commands for shared Git repos)

# 2. Check workspace health (5-point verification)
agents-lean doctor
```

What `agents-lean setup --write` does automatically:
1. Creates `AGENTS.md` with a pure ```` ```agent-protocol ```` block (auto-detecting lockfiles/migrations/CI and toolchain `safe_commands` such as `cargo check`, `cargo clippy`, `tsc --noEmit`, `ruff check`, `mypy`, `go vet`, `lake build`).
2. Read-only scans project **and** user-level MCP configs (unless `AGENT_GUARD_NO_USER_MCP=1`) to discover real tool names and argument schemas.
3. Idempotently wraps unwrapped **stdio** and **Streamable HTTP/SSE** MCP servers in project configs (user-global writes are strictly gated on `--user`; HTTP `headers` move safely into `env.AGENT_GUARD_UPSTREAM_HEADERS_JSON` instead of cleartext argv).
4. Detects installed IDEs/CLIs (`.claude`/`.claude.json`, `.codex`, `.cursor`, `.gemini`) and writes **project-local** hooks (with `SessionStart` + `PreCompact`/`PreCompress` + `Pre` + `Post` + `Stop` anti-compaction loops).
5. Runs Lean 4 static audit and tool-name mismatch checks against discovered tools.

### Built-In `--profile` Templates

| Profile | Best For | Presets Included |
| :--- | :--- | :--- |
| `coding` *(default)* | Daily Coding Agents | `coding/strict-pack` + `coding/test-before-stop` + auto-detected protected paths & `safe_commands` |
| `browser` | Chrome DevTools & Playwright MCP | `browser/strict-active-tab` (incl. background tabs, explicit `pageId` ownership, close-on-stop) |
| `work` | Business / SaaS / Office WorkAgents | `work/draft-before-send` + `work/verifier-gate` + `work/spend-limit` + `wait_approval_secs: 60` |
| `minimal` | Lightweight baseline | `coding/read-before-edit` + `net/secret-taint` |

### Natural-Language Drafting & Tool Alignment

```sh
# Inspect any stdio or remote HTTP/SSE MCP server's real tool catalog (zero-arg auto-scans configs)
agents-lean inspect-tools
agents-lean inspect-tools -- npx -y chrome-devtools-mcp@latest
agents-lean inspect-tools --url https://mcp.example.com/mcp --header "Authorization: Bearer $MCP_TOKEN"

# Offline NL -> ```agent-protocol``` + Lean 4 static audit
agents-lean draft "before deploy_k8s require helm_diff" --out candidate.md

# Closed-loop LLM drafting (injects discovered real tools + up to 3 rounds of Lean 4 error self-repair)
agents-lean draft --llm "before deploy_k8s require helm_diff" --out candidate-llm.md
# Providers: ollama | gemini | openai | anthropic

# Audit the policy. Preview separately generates single-rule examples
agents-lean check
agents-lean check --json
agents-lean preview
agents-lean presets
agents-lean syntax
```

---

## 2. Daily Operator Workflow

Lean 4 `FastState` evaluates calls incrementally. End-to-end latency also depends on rule count, live objects, the host and durable writes. Blocked calls return a repair hint.

### Trusted Host Signals (`run-test` & `signal`)

Only the host can emit `$host:*` signals — the agent cannot forge them:

```sh
# Run tests via trusted host runner; exit code 0 records `$host:test_pass`
agents-lean run-test -- cargo test

# Record an operator signal except test_pass (with optional typed key=val args)
agents-lean signal approve
agents-lean signal approve tag=prod-drop
agents-lean signal declassify
agents-lean signal reset_loop
agents-lean signal phase phase=implement
```

### Live Cockpit & Session Management

```sh
# Live terminal cockpit (y approve / c reset-loop / d declassify / s status)
agents-lean watch [--session <ID>]

# Inspect incremental Lean 4 state, active obligations, and tracked items (human-readable by default)
agents-lean status [--session <ID>] [--json]

# List all isolated sessions in this workspace (canonical IDs like s-<12hex> work directly)
agents-lean sessions

# Reset unsigned simulations only. Signed and live sessions retain their history
agents-lean reset [--session <ID>]

# Fork/initialize an attenuated child subagent session
agents-lean spawn --parent default --child worker-1
```

### Guarding Any MCP Server or Shell Command

```sh
# Stdio MCP proxy (auto-discovers tools, injects guard_status/guard_checklist & context_anchor)
agents-lean proxy --os-sandbox --workspace . -- npx -y chrome-devtools-mcp@latest

# Zero-daemon stdio-to-HTTP/SSE MCP bridge (no background process, no local port!)
agents-lean proxy --workspace . --upstream-url https://mcp.example.com/mcp --header "Authorization: Bearer $MCP_TOKEN"

# Optional local HTTP/SSE reverse proxy (when a client requires an HTTP URL)
agents-lean proxy-http --listen 127.0.0.1:8787 --upstream https://mcp.example.com/mcp --header "Authorization: Bearer $MCP_TOKEN"

# Guard a single command with Lean 4 protocol checks + OS kernel sandbox (Seatbelt / Landlock)
agents-lean exec --os-sandbox -- cargo test
agents-lean sandbox-profile
```

---

## 3. Copy-Paste `agent-protocol` Recipes

All rules live inside a fenced ```` ```agent-protocol ```` block in `AGENTS.md`:

### Coding Agent (Strict + Stop-Gate + Auto-Unlocking Tests)

```agent-protocol
presets: [coding/strict-pack, coding/test-before-stop]
context_anchor: true
safe_commands: ["cargo check", "cargo clippy"]
test_commands: ["cargo test"]

- id: protect-migrations
  deny: Write, Edit, MultiEdit, Delete
  when: arg.path starts_with "migrations/"
  message: "Database migrations are immutable."
```

### Browser Agent (Real Chrome DevTools & Playwright MCP)

```agent-protocol
presets: [browser/strict-active-tab]
context_anchor: true
```

The MCP proxy checks and records an inventory before opening a page. Raw SDK and hook integrations must first call `list_pages` or `browser_tabs(action=list)`. SDK wrappers can supply `inventory`. Chrome openings need a unique addition. A trusted SDK can supply a single stable new `pageId` while retaining prior IDs. Retired IDs cannot be reused. Playwright uses consecutive indices starting at zero. Close newest first and use a separate session for each adapter. Ambiguous concurrent changes remain pending. The strict preset applies the following checks.
- Open your own tab (`new_page` / `browser_new_tab`) before any click, snapshot, screenshot, upload, dialog, resize, emulate, or navigation action.
- Background tabs (`new_page(background=true)`) stay blocked until explicitly selected with `select_page` on an own tab.
- Explicit foreign `pageId` values are blocked even after opening your own tab; pagination `pageIdx` is never confused with `pageId`.
- Stop-Gate (`obligate`) ensures every opened tab is closed before ending the turn.

### WorkAgent / Finance / Multi-Step SOP

`work/verifier-gate` binds `doc` and `version` to the latest verdict.

```agent-protocol
presets: [work/draft-before-send, work/verifier-gate]
context_anchor: true
wait_approval_secs: 60

- id: spend-cap
  limit: charge, purchase, transfer_funds
  max: 5000
  mode: sum_of amount per vendor
  message: "Per-vendor session spend cannot exceed 5000."

- id: approve-prod-delete
  before: delete_record
  when: arg.env == "prod"
  require: $host:approve
  consume_once: true
  valid_for_secs: 300
  message: "Fresh human approval (within 300s) required before production deletes."
```

---

## 4. Complete `agent-protocol` Syntax Reference

### Top-Level Directives

| Directive | Type / Values | Purpose |
| :--- | :--- | :--- |
| `presets` | list of preset IDs | Expand built-in presets (`agents-lean presets`) into the same rule IR |
| `mode` | `enforce` \| `observe` | `observe` logs would-be blocks without interrupting Day-1 onboarding |
| `context_anchor` | `true` \| `false` | Inject compact Lean 4 ground-truth state into hooks and MCP JSON/SSE responses |
| `safe_commands` | list of strings | Safe read-only/check commands allowed through `safe_exec` |
| `test_commands` | list of strings | Exact test arguments replace defaults. Only admitted executions with a verified exit code of zero earn `$host:test_pass` |
| `allow_raw_shell` | `true` \| `false` | Disable strict shell classification (default `false`) |
| `wait_approval_secs` | integer | Seconds to wait for live `$host:approve` hot-unblock via `watch` / `signal` |
| `alias` | `raw -> Canonical` | Map custom MCP/IDE tool names onto canonical names (globs `*` also work directly) |
| `extract` | block | Custom output extractor (`out`, `json_path` / `line_marker` / `after_prefix` / `key_value`, `as_string`) |

### The Six Proven Lean 4 Primitives

1. **Prerequisite (`require` / `before`)** — `requireSince`: tool B must succeed before tool A. Supports `when` (incl. multi-star `matches` globs like `"src/*/secret*.ts"`), `where` (`earlier.arg.X == this.arg.Y` or `earlier.out.X == this.arg.Y`), `invalidated_by`, `consume_once`, and `valid_for_secs`.
2. **Causal Prohibition (`after` / `forbid`)** — `forbidAfter`: after trigger A succeeds (optionally filtered by `after_when`), forbid B until `cleared_by` (e.g. `$host:declassify`).
3. **Obligation / Stop-Gate (`obligate` / `fulfill`)** — `obligate`: after A succeeds, B must be fulfilled (with optional `where`) before ending the turn (`$lifecycle:stop`).
4. **Workflow Automaton (`workflow`)** — explicit state machine with `transition: s1 -> s2 on <event> [when <pred>]` and `forbid_in: <state> -> <tools>`.
5. **Quota / Anti-Loop / Budget (`limit`)** — `max` with `mode`: `total` | `total per <scope>` | `distinct_by <key>` | `consecutive_same <key>` | `sum_of <key>` | `sum_of <key> per <scope>`, and optional `reset_by`.
6. **Direct Prohibition (`deny`)** — unconditional or `when`-conditioned hard block (supports tool globs like `slack_*` and field globs via `matches`).

---

## 5. Offline Verification, CI, Simulation & SDKs

```sh
# Generate a 0600 host HMAC-SHA256 signing key (required for signed acceptance)
agents-lean keygen

# Offline SHA-256 hash-chain + optional HMAC + Lean 4 replay of recorded decisions
agents-lean verify [--session <ID>] [--all-sessions] [--require-sig]
agents-lean verify --session "$SESSION" --require-sealed --expect-head "$HEAD_AT_STOP" --expect-document "$DOCUMENT_AT_START"

# Generate HTML or Markdown compliance certificate
agents-lean report [--all-sessions] --format html --out cert.html

# Dry-run scenario assertions & interactive REPL
agents-lean simulate --agents-md examples/AGENTS.protocol.md --trace examples/trace.sample.json
agents-lean repl

# CI monotonic regression gate (flags weakened rules, mode, safe_commands, test_commands)
agents-lean policy-diff --base old-AGENTS.md --head AGENTS.md

# Suggest candidate rules from observed session logs
agents-lean suggest-rules

# Anchor / verify Lean-replayed chain head in Git commit trailers
agents-lean anchor-git [--verify-trailer "<MSG>"]
```

### Authentication and Git references

Each entry includes `authMode` in its hashed body. A session must use one mode throughout. `authentication=verified-hmac-sha256` means the original host key verified the signatures. A signed log without that key can only be inspected with `--replay-only`. Its task status is `INCOMPLETE` with `unverified-signatures`. Local unsigned runs show `unsigned`. Use `--require-sig` or `--require-sealed` for trusted acceptance. Keep the original tools and key for old logs. Start a new session after changing the build or log format.

`anchor-git` requires authenticated completion and the current workspace policy and document digests. It rechecks sealing for L1-pinned tasks. `--verify-trailer` checks exactly one complete block. Run `bash scripts/install-git-hook.sh --repo "$REPO" --strict` in a repository that needs automatic checks. It installs `prepare-commit-msg` and `commit-msg` to check existing references and the message after editing. Select a session via `--session` or `AGENT_GUARD_SESSION`. The installer leaves unrelated hooks and custom hook directories alone. Local hooks cover the participating Git client. The reference identifies a session. Commit contents, branch permissions and merge decisions still require independent server checks.

### Zero-Dependency SDKs (`protocol-serve`)

- Python: [`sdk/python/lean_agent_guard.py`](../sdk/python/lean_agent_guard.py)
- TypeScript: [`sdk/typescript/lean_agent_guard.ts`](../sdk/typescript/lean_agent_guard.ts)
- Reusable CI workflow: [`examples/ci/verify-lean-guard.yml`](../examples/ci/verify-lean-guard.yml)
- Complete example contract & trace: [`examples/AGENTS.protocol.md`](../examples/AGENTS.protocol.md) · [`examples/trace.sample.json`](../examples/trace.sample.json)

---

## 6. CLI Quick Reference

| Group | Commands |
| :--- | :--- |
| Setup & Rules | `setup`, `init`, `inspect-tools`, `wrap-mcp`, `draft [--llm]`, `check`, `presets`, `setup-claude`, `setup-codex`, `codex-exec`, `setup-cursor`, `setup-gemini`, `doctor`, `syntax` |
| Runtime | `proxy` (stdio & `--upstream-url`), `proxy-http`, `exec`, `protocol-serve`, `hook`, `post-hook`, `stop-hook`, `session-anchor`, `codex-hook`, `cursor-hook`, `gemini-hook` |
| Ops & Audit | `status`, `sessions`, `watch`, `signal`, `spawn`, `run-test`, `reset`, `verify`, `report`, `keygen`, `simulate`, `repl`, `policy-diff`, `suggest-rules`, `anchor-git`, `sandbox-profile` |

---

## 7. Troubleshooting

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| `setup` misses IDE dirs in tests | User-scope discovery disabled or pointing to real home | Set `AGENT_GUARD_NO_USER_MCP=1` to isolate, or `AGENT_GUARD_USER_HOME=<DIR>` |
| Rule references unknown tool | Typo or MCP name mismatch (e.g., `click` vs `browser_click`) | Run `agents-lean inspect-tools` and `agents-lean check` |
| `proxy` cannot reach remote HTTP MCP | Missing auth header or expired token | Pass `--header "Authorization: Bearer ..."` or set `AGENT_GUARD_UPSTREAM_HEADERS_JSON` |
| Blocked after editing files | `test-before-push` or `test-before-stop` invalidated by edit | Run `agents-lean run-test -- <test cmd>` |
| Kernel binary not found | Release binary not built or not installed | Run `./scripts/build.sh` or set `AGENT_GUARD_KERNEL` |
