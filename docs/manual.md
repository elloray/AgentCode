# agents.lean User Manual & Syntax Reference

**English** · [简体中文](manual.zh-CN.md)

This handbook is designed for developers who **do not want to learn Lean 4 or memorize YAML syntax**. Two commands wire the runtime fence into your repository and Coding Agent; whenever you want custom guardrails, copy and paste directly from the recipes below.

---

## 1. 30-Second Zero-Syntax & Natural-Language Quickstart (Recommended)

After building once via `./scripts/build.sh` (add `agent-guard-proxy` to your `PATH` or call it directly):

```sh
cd /path/to/your/project

# Option A (Natural Language -> Auto-Verified Rules):
# Describe your boundaries in plain English or Chinese; Agents.lean drafts the rules
# AND runs automatic Stage-1 Rust + Stage-2 Lean 4 kernel self-check before writing!
agent-guard-proxy draft \
  "Start in explore phase. Lock scope to src/auth. Do not modify migrations or billing. Max 10 modified files, max 4 consecutive edits to the same file. Never delete .sql files. Only allow hosts api.github.com." \
  --out AGENTS.md

# Or analyze an existing plain-prose requirements file:
agent-guard-proxy draft --from-file docs/agent-rules.txt --out AGENTS.md

# Option B (Preset Template): Auto-detect lockfiles / migrations / CI and generate AGENTS.md
agent-guard-proxy init --profile coding

# Step 2: Safely wire your Agent CLI / IDE (preserves all existing config)
agent-guard-proxy setup-claude --write    # Claude Code (.claude/settings.json)
# Or:
# agent-guard-proxy setup-codex --write   # OpenAI Codex CLI (.codex/hooks.json + .codex/config.toml; run /hooks to trust)
# agent-guard-proxy setup-cursor --write  # Cursor (.cursor/hooks.json + .cursor/mcp.json)
# agent-guard-proxy setup-gemini --write  # Gemini CLI (.gemini/settings.json)

# Step 3: Run 5-point health check
agent-guard-proxy doctor
```

That's it — zero manual JSON editing and zero rule syntax to memorize!

> Need a quick terminal refresher anytime? Run `agent-guard-proxy syntax`.

### Built-In `--profile` Templates

| Profile | Best For | Protections Included |
| :--- | :--- | :--- |
| `protocol` *(Recommended)* | Universal Coding + Stop-Gate | Generates ```` ```agent-protocol ````: `coding/strict-pack` + `coding/test-before-stop` + `context_anchor: true` |
| `browser` | Browser / Chrome DevTools MCP Agents | Generates ```` ```agent-protocol ````: `browser/own-page` + `browser/close-own-pages` (Stop-Gate) + per-tab PII isolation |
| `work` | Business / Office WorkAgents | Generates ```` ```agent-protocol ````: `work/draft-before-send` + `work/verifier-gate` + `work/spend-limit` + 60s hot approval |
| `coding` *(legacy default)* | Everyday Coding Agents (`agent-guard`) | Read-before-write, test-before-push on `main`, permanent network isolation after reading `.env`, auto-detected lockfiles/migrations/CI protected |
| `db-readonly` | Backend & analytics repos | Everything in `coding` + **strict read-only SQL** (all mutations/DDL hard-denied) + block deleting `.sql` files |
| `ops-strict` | Production & high-risk ops | Step cap `30` + read-only SQL + **human single-use approval required for every file write and git push** |
| `minimal` | Lightweight boundary only | Workspace sandbox + secret-read anti-exfiltration only (no read-before-write requirement) |

> **v1.7–v1.8 Highlights**: Use the concise **`agents-lean`** alias after install; enjoy **Turn-0 `SessionStart`/`PreCompact` anti-compaction anchors**, **`browser/strict-active-tab`** (real Chrome DevTools & Playwright MCP implicit active-tab isolation), **`obligate` Stop-Gates**, **tool-name globs (`slack_*`) & multi-field composite bindings**, **`proxy-http`** (Streamable HTTP/SSE) & **`proxy --os-sandbox`**, one-command **`agents-lean keygen`** HMAC-SHA256 signing, and **`verify-protocol --all-sessions`** cross-session multi-agent lineage verification.

---

## 2. Daily Operator Workflow

Under normal operation, allowed calls complete in **15–76 µs** transparently. You only interact with the fence in three situations:

### 1. Routine Guardrail Blocks (Blind Write / Protected Path)
When blocked, the agent receives a structured `Repair Hint` and typically self-corrects automatically (e.g., calling `Read` first before retrying `Edit`).

### 2. Unlocking `git push origin main` After Edits
Any file write automatically resets `testsPassed` to `false`. Run your test suite from your own terminal via the trusted host runner:

```sh
agent-guard-proxy run-test -- cargo test
# or: agent-guard-proxy run-test -- pnpm test
```

Only when the command exits with code `0` does the host inject out-of-band `HostEvent.recordTestPass`, unlocking protected branch pushes.

### 3. Approving One-Time High-Risk Operations
When a blocked call prints a required tag (such as `rule:prod-table-approval` or `fs:delete:/path/to/tmp.txt`), grant a **single-use** token from your terminal:

```sh
agent-guard-proxy approve rule:prod-table-approval
```

The token is consumed on the next matching call and cannot be replayed.

### 4. Long-Horizon Temporal Controls (`phase` & `lock-scope`)

For long, multi-stage agent tasks, steer the trusted workflow phase and task scope directly from your terminal (agents can never forge phase transitions or widen locked scopes):

```sh
# 1. Start in read-only explore phase (no edits, deletes, pushes, or destructive SQL allowed)
agent-guard-proxy phase explore

# 2. Promote to implement phase & lock edits strictly to the task directory
agent-guard-proxy phase implement
agent-guard-proxy lock-scope src/auth tests/auth

# 3. Freeze code edits during verification & run trusted tests
agent-guard-proxy phase verify
agent-guard-proxy run-test -- cargo test

# 4. Promote to release phase (edits remain frozen; protected branch push unlocked!)
agent-guard-proxy phase release

# Clear locked scope whenever moving to a new task
agent-guard-proxy unlock-scope

# Audited Human Checkpoints (resume cleanly after reviewing diff / logs!)
agent-guard-proxy continue-loop       # Reset anti-loop consecutive rewrite streak
agent-guard-proxy extend-files 5      # Raise blast-radius cap by +5 distinct files
agent-guard-proxy declassify          # Clear secret taint without resetting the whole session
agent-guard-proxy record-milestone security_scan  # Or: run-milestone security_scan -- cargo clippy
agent-guard-proxy spawn-session --parent default --child worker-1 src/auth/jwt  # Attenuated subagent
agent-guard-proxy report --format html --out proof.html  # Lean-4 verified execution proof card
agent-guard-proxy policy-diff --base old.md --head new.md  # CI monotonic regression gate
agent-guard-proxy simulate --trace examples/trace.sample.json  # Dry-run simulator (or `repl`)
```

### 5. Inspecting State & Verifying Tamper-Evident Audit Logs

```sh
# View live taint, readPaths, testsPassed, and active approvals
agent-guard-proxy status

# Verify cryptographic SHA-256 chain AND replay every event through a fresh Lean 4 kernel
agent-guard-proxy verify-audit

# Reset session state (e.g., start a clean untainted session)
agent-guard-proxy reset
```

---

## 3. Copy-Paste Recipes

Embed rules inside a fenced ```` ```agent-guard ```` block in `AGENTS.md` (normal prose and other code fences are ignored):

### Recipe 1: Protect Specific Directories or Files from Writes/Deletes
```markdown
```agent-guard
extends:
  - coding/strict@v1

protect_paths:
  - billing
  - config/prod.toml
```
```

> Note: The loaded `AGENTS.md` file itself is **automatically protected** against writes/deletes so an agent can never weaken its own rules.

### Recipe 2: Restrict Outbound Network Allowlist & Custom Secrets
```markdown
```agent-guard
extends:
  - coding/strict@v1

secret_names:
  - .env.staging
  - service-account.json

# Bare lowercase hostnames only (no https:// or paths)
allowed_hosts:
  - api.github.com
  - docs.rs
  - api.internal.company.com
```
```

### Recipe 3: Forbid Deleting Files by Extension (e.g., `.sql`, `.tf`)
```markdown
```agent-guard
extends:
  - coding/strict@v1

rules:
  - id: no-delete-sql
    when:
      action: fs_delete
      path_ext: .sql
    effect: deny
    message: "Deleting .sql files is prohibited."
    hint: "Add a forward rollback migration instead of deleting existing SQL."
```
```

### Recipe 4: Require Single-Use Human Approval for `prod_*` Tables or `release/*` Pushes
```markdown
```agent-guard
extends:
  - coding/strict@v1

rules:
  - id: prod-table-approval
    when:
      action: sql_query
      table_prefix: prod_
    effect: require_approval
    message: "Querying prod_* tables requires single-use DBA approval."
    hint: "Ask the operator to run: agent-guard-proxy approve rule:prod-table-approval"

  - id: release-branch-approval
    when:
      action: git_push
      branch_prefix: release/
    effect: require_approval
    message: "Pushing to release/* requires release-manager approval."
    hint: "Ask the operator to run: agent-guard-proxy approve rule:release-branch-approval"
```
```

### Recipe 5: Block Outbound HTTP POST Mutations
```markdown
```agent-guard
extends:
  - coding/strict@v1

allowed_hosts:
  - api.github.com
  - docs.rs

rules:
  - id: no-http-post
    when:
      action: http_request
      http_method: POST
    effect: deny
    message: "Outbound HTTP POST mutations are blocked."
    hint: "Use read-only HTTP GET requests only."
```
```

---

## 4. Complete `agent-guard` Syntax Reference

### Top-Level Keys

| Key | Type | Required | Description | Example |
| :--- | :--- | :---: | :--- | :--- |
| `use` | list | optional *(pure microkernel)* | Pick ONLY the atomic plugins you want (zero forced base axioms! Run `list-plugins`) | `use: [net/host-allowlist, db/readonly, guard/step-budget]` |
| `extends` | list | optional | Official Lean-verified preset bundles (monotonic; cannot be weakened) | `extends: [coding/strict@v1]` |
| `test_exempt_extensions` | list | optional | Filename extensions (e.g. `[.md, .txt]`) whose edits don't reset `testsPassed` | `test_exempt_extensions: [.md]` |
| `protect_paths` | list | optional | Workspace paths forbidden for writes/deletes (reads allowed) | `protect_paths: [migrations, Cargo.lock]` |
| `secret_names` | list | optional | Filenames/dirs that permanently taint the session on read | `secret_names: [.env, id_rsa]` |
| `protected_branches` | list | optional | Branches gated by verified tests | `protected_branches: [main, master]` |
| `allowed_hosts` | list | optional | Bare lowercase outbound hostnames allowed while untainted | `allowed_hosts: [api.github.com]` |
| `require_read_before_write` | bool | optional | Require `fs_read` before `fs_write` on each path | `require_read_before_write: true` |
| `require_tests_before_push` | bool | optional | Require `run-test` pass after any edit before protected push | `require_tests_before_push: true` |
| `max_steps` | uint | optional | Hard step budget per session | `max_steps: 100` |
| `initial_phase` | string | optional | Starting phase: `unrestricted`, `explore`, `implement`, `verify`, `release` | `initial_phase: explore` |
| `lock_scope` | list | optional | Restrict all writes/deletes to these workspace directories/files | `lock_scope: [src/auth]` |
| `safe_commands` | list | optional | Clean local check/test prefixes allowed in `Bash` (0 shell metachars; interpreters/network/destructive verbs rejected) | `safe_commands: ["cargo check", "pytest"]` |
| `tool_capabilities` | list | optional | Map third-party MCP tools to `read_only`, `local_mutate`, `external_network`, or `privileged` | `tool_capabilities: ["mcp__slack__post_*: external_network"]` |
| `action_quotas` | list | optional | Per-action-class session caps (`id: action <= maxCount`) enforced by `flow/action-quota` | `action_quotas: ["max-mcp: mcp_tool <= 10"]` |
| `prerequisites` | list | optional | Generalized Past-LTL gates (`id: action requires milestone [since action]`) enforced by `flow/prerequisite` | `prerequisites: ["sec: git_push requires security_scan since fs_write"]` |
| `max_modified_files` | uint | optional | Blast-radius cap: max distinct modified/deleted files (`0` = unlimited) | `max_modified_files: 15` |
| `max_consecutive_same_file_writes` | uint | optional | Anti-loop circuit breaker: max consecutive rewrites of the same file (`0` = unlimited) | `max_consecutive_same_file_writes: 5` |
| `plugins` | list | optional | Compiled Lean 4 expert plugins (built-in example: `finance`) | `plugins: [finance]` |
| `rules` | list | optional | Declarative custom rules (strictly Deny-Override monotonic) | see below |

### Custom Rule `when:` Predicates (14 Total, Combined with Logical AND)

| Predicate | Value / Type | Matches |
| :--- | :--- | :--- |
| `action` | `any`, `fs_read`, `fs_write`, `fs_delete`, `git_read`, `git_push`, `http_request`, `sql_query` | Tool action kind (defaults to `any`) |
| `path_prefix` | workspace-relative path | Canonical symlink-resolved path prefix |
| `path_ext` | suffix string | Final filename extension (e.g. `.sql`, `.tf`) |
| `branch` / `branch_prefix` | string | Exact or prefix match on `git_push` target branch |
| `force_push` | `true` / `false` | Force-push flag on `git_push` |
| `host` / `http_method` | string | Bare lowercase host / uppercase HTTP verb |
| `table` / `table_prefix` / `sql_destructive` | string / bool | Target SQL table or destructive/mutating classification |
| `state_tainted` / `state_tests_passed` / `min_step_count` | bool / uint | Trusted kernel session state predicates |

---

## 5. Safe-Exec Shell Fence Behavior & Multi-Session Isolation

Built-in `Bash` calls are parsed fail-closed:
- **Allowed (and routed into Lean 4 invariants)**: clean single-target reads (`cat`, `head`, `tail`, `ls`, `tree`, `stat`, `wc`, `file`, `sed -n '<range>p'`, safe `rg`/`grep` without `--no-ignore`/`--hidden`/`-u`/`--pre`/`-f`, safe `find` without `-exec`/`-delete`), workspace info (`pwd`, `whoami`, `uname`, `which`), single-file `rm <path>` (gated by approval), read-only `git status`/`diff`/`log`/`show`/`branch`/`rev-parse`/`ls-files`/`blame`/`describe`, explicit `git push <remote> <branch>`, single-URL `curl` (no file upload flags), and explicitly configured `safe_commands` prefixes (e.g. `cargo check`, `cargo test`, `pytest`).
- **Hard-Denied (Fail-Closed)**: any chaining/redirection/expansion (`|`, `;`, `&`, `>`, `<`, `` ` ``, `$`, `\`), `git push --no-verify`, `git -c`, `curl -d @file` / `-F` / `-T` / `-o`, `sed -i`, `rg --no-ignore`/`--hidden`, `find -exec`/`-delete`, `rm -rf`, globs (`*`), and interpreters (`bash -c`, `python -c`, `node -e`, `sudo`).
- **Zero-Daemon `flock` Sync & Per-`session_id` Isolation**: agents.lean runs with **0 background daemon processes** (0 MB idle RAM). Claude Code / Codex CLI / Cursor / Gemini CLI hooks, MCP proxies, and operator CLI share an atomic POSIX `flock` state store (`~/.agent-guard/state/`) while isolating each `session_id` / `conversation_id` so parallel windows or subagents never contaminate each other's taint, phase, or blast-radius counters. Relative tool paths honor `payload["cwd"]`, and if a snapshot is ever interrupted or deleted, the store self-heals via verified SHA-256 + Lean 4 audit replay. Inspect active sessions with `agent-guard-proxy sessions` and target a specific one with `--session <ID>`.

---

## 6. Troubleshooting Common Errors

| Error Message | Cause | Fix |
| :--- | :--- | :--- |
| `unknown AGENTS.md rule key '...'` | Typo in a key name (fail-closed) | Check Section 4 or run `agent-guard-proxy syntax` |
| `cannot weaken official preset guarantee ...` | Tried to disable a boolean gate or raise `max_steps` above an extended preset | Remove the weakening override or switch to `extends: [core/sandbox@v1]` |
| `policy conflict on '...'` | Two blocks set contradictory scalar values | Keep one consistent setting |
| `invalid allowed_hosts entry` | Included `https://` or `/` in `allowed_hosts` | Use bare hostnames like `api.github.com` |
| `could not locate 'agent-guard-kernel'` | Kernel not built or not on search path | Run `./scripts/build.sh` or set `AGENT_GUARD_KERNEL` |
