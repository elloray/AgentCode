# agents.lean User Manual & Protocol Reference

**English** · [简体中文](manual.zh-CN.md)

**agents.lean v3.2.0** enforces arbitrary-domain agent rules (Coding, Browser, Office/WorkAgent, and custom MCPs) through a **single pure `agent-protocol` Lean 4 kernel** (~5.0 MB total, 0 background daemons, 35 core protocol theorems, 0 `sorryAx`).

Rules and runtime state live **outside the model's prompt context**: compaction, long horizons, or hallucinations cannot drop rules, bypass invariants, or forge evidence.

---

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
agents-lean draft \
  "Before deploy_k8s require helm_diff; deny slack_*; limit run_migration to 2; close own browser pages before stop" \
  --out AGENTS.md

# Closed-loop LLM drafting (injects discovered real tools + up to 3 rounds of Lean 4 error self-repair)
agents-lean draft --llm --provider ollama --from-file docs/rules.txt --out AGENTS.md
# Providers: ollama | gemini | openai | anthropic

# Verify rules + live counterexample preview + discovered tool-name check
agents-lean check
agents-lean presets
agents-lean syntax
```

---

## 2. Daily Operator Workflow

Allowed tool calls run in O(1) via Lean 4 `FastState`. Blocked calls return a structured `Repair Hint` so the agent usually self-repairs automatically (e.g., reading a file before editing, or opening its own browser page before clicking).

### Trusted Host Signals (`run-test` & `signal`)

Only the host can emit `$host:*` signals — the agent cannot forge them:

```sh
# Run tests via trusted host runner; exit code 0 records `$host:test_pass`
agents-lean run-test -- cargo test

# Record any host signal manually (with optional typed key=val args)
agents-lean signal approve
agents-lean signal approve tag=prod-drop
agents-lean signal declassify
agents-lean signal reset_loop
agents-lean signal phase phase=implement
```

### Live Cockpit & Session Management

```sh
# Live terminal cockpit (y approve / t test_pass / c reset-loop / d declassify / s status)
agents-lean watch [--session <ID>]

# Inspect O(1) Lean 4 state, active obligations, and tracked items (human-readable by default)
agents-lean status [--session <ID>] [--json]

# List all isolated sessions in this workspace (canonical IDs like s-<12hex> work directly)
agents-lean sessions

# Cleanly reset a session log, snapshot, and pending approval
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
  deny: Write, Edit, MultiEdit, NotebookEdit
  when: this.arg.path starts_with "migrations/"
  message: "Database migrations are immutable."
```

### Browser Agent (Real Chrome DevTools & Playwright MCP)

```agent-protocol
presets: [browser/strict-active-tab]
context_anchor: true
```

`browser/strict-active-tab` enforces:
- Open your own tab (`new_page` / `browser_new_tab`) before any click, snapshot, screenshot, upload, dialog, resize, emulate, or navigation action.
- Background tabs (`new_page(background=true)`) stay blocked until explicitly selected with `select_page` on an own tab.
- Explicit foreign `pageId` values are blocked even after opening your own tab; pagination `pageIdx` is never confused with `pageId`.
- Stop-Gate (`obligate`) ensures every opened tab is closed before ending the turn.

### WorkAgent / Finance / Multi-Step SOP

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
  before: delete_*
  when: this.arg.env == "prod"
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
| `test_commands` | list of strings | Commands whose exit code 0 automatically records `$host:test_pass` |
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
# Generate a 0600 host HMAC-SHA256 signing key (optional, enables tamper-proof signatures)
agents-lean keygen

# Offline SHA-256 hash-chain + optional HMAC + 100% Lean 4 replay
agents-lean verify [--session <ID>] [--all-sessions] [--require-sig]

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

### Zero-Dependency SDKs (`protocol-serve`)

- Python: [`sdk/python/lean_agent_guard.py`](../sdk/python/lean_agent_guard.py)
- TypeScript: [`sdk/typescript/lean_agent_guard.ts`](../sdk/typescript/lean_agent_guard.ts)
- Reusable CI workflow: [`examples/ci/verify-lean-guard.yml`](../examples/ci/verify-lean-guard.yml)
- Complete example contract & trace: [`examples/AGENTS.protocol.md`](../examples/AGENTS.protocol.md) · [`examples/trace.sample.json`](../examples/trace.sample.json)

---

## 6. CLI Quick Reference

| Group | Commands |
| :--- | :--- |
| Setup & Rules | `setup`, `init`, `inspect-tools`, `wrap-mcp`, `draft [--llm]`, `check`, `presets`, `setup-claude`, `setup-codex`, `setup-cursor`, `setup-gemini`, `doctor`, `syntax` |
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
