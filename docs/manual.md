# LeanAgentGuard User Manual & Syntax Reference

**English** · [简体中文](manual.zh-CN.md)

This handbook is designed for developers who **do not want to learn Lean 4 or memorize YAML syntax**. Two commands wire the runtime fence into your repository and Coding Agent; whenever you want custom guardrails, copy and paste directly from the recipes below.

---

## 1. 30-Second Zero-Syntax Quickstart (Recommended)

After building once via `./scripts/build.sh` (add `agent-guard-proxy` to your `PATH` or call it directly):

```sh
cd /path/to/your/project

# Step 1: Auto-detect lockfiles / migrations / CI and generate AGENTS.md
agent-guard-proxy init --profile coding

# Step 2: Safely merge the PreToolUse hook into .claude/settings.json (preserves existing config)
agent-guard-proxy setup-claude --write

# Step 3: Run 5-point health check
agent-guard-proxy doctor
```

That's it — zero manual JSON editing and zero rule syntax to memorize!

> Need a quick terminal refresher anytime? Run `agent-guard-proxy syntax`.

### Built-In `--profile` Templates

| Profile | Best For | Protections Included |
| :--- | :--- | :--- |
| `coding` *(default)* | Everyday Coding Agents | Read-before-write, test-before-push on `main`, permanent network isolation after reading `.env`, auto-detected lockfiles/migrations/CI protected |
| `db-readonly` | Backend & analytics repos | Everything in `coding` + **strict read-only SQL** (all mutations/DDL hard-denied) + block deleting `.sql` files |
| `ops-strict` | Production & high-risk ops | Step cap `30` + read-only SQL + **human single-use approval required for every file write and git push** |
| `minimal` | Lightweight boundary only | Workspace sandbox + secret-read anti-exfiltration only (no read-before-write requirement) |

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

### 4. Inspecting State & Verifying Tamper-Evident Audit Logs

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
| `extends` | list | optional *(recommended)* | Official Lean-verified presets (monotonic; cannot be weakened) | `extends: [coding/strict@v1]` |
| `protect_paths` | list | optional | Workspace paths forbidden for writes/deletes (reads allowed) | `protect_paths: [migrations, Cargo.lock]` |
| `secret_names` | list | optional | Filenames/dirs that permanently taint the session on read | `secret_names: [.env, id_rsa]` |
| `protected_branches` | list | optional | Branches gated by verified tests | `protected_branches: [main, master]` |
| `allowed_hosts` | list | optional | Bare lowercase outbound hostnames allowed while untainted | `allowed_hosts: [api.github.com]` |
| `require_read_before_write` | bool | optional | Require `fs_read` before `fs_write` on each path | `require_read_before_write: true` |
| `require_tests_before_push` | bool | optional | Require `run-test` pass after any edit before protected push | `require_tests_before_push: true` |
| `max_steps` | uint | optional | Hard step budget per session | `max_steps: 100` |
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

## 5. Safe-Exec Shell Fence Behavior

Built-in `Bash` calls are parsed fail-closed:
- **Allowed (and routed into Lean 4 invariants)**: clean single-target reads (`cat`, `head`, `tail`, `ls`, `stat`, `wc`, `file` — `cat .env` taints the session!), single-file `rm <path>` (gated by approval), read-only `git status`/`diff`/`log`/`show`/`branch`, explicit `git push <remote> <branch>`, and single-URL `curl` (no file upload flags).
- **Hard-Denied (Fail-Closed)**: any chaining/redirection/expansion (`|`, `;`, `&`, `>`, `<`, `` ` ``, `$`, `\`), `git push --no-verify`, `git -c`, `curl -d @file` / `-F` / `-T` / `-o`, `rm -rf`, globs (`*`), and interpreters (`bash -c`, `python -c`, `node -e`, `sudo`).

---

## 6. Troubleshooting Common Errors

| Error Message | Cause | Fix |
| :--- | :--- | :--- |
| `unknown AGENTS.md rule key '...'` | Typo in a key name (fail-closed) | Check Section 4 or run `agent-guard-proxy syntax` |
| `cannot weaken official preset guarantee ...` | Tried to disable a boolean gate or raise `max_steps` above an extended preset | Remove the weakening override or switch to `extends: [core/sandbox@v1]` |
| `policy conflict on '...'` | Two blocks set contradictory scalar values | Keep one consistent setting |
| `invalid allowed_hosts entry` | Included `https://` or `/` in `allowed_hosts` | Use bare hostnames like `api.github.com` |
| `could not locate 'agent-guard-kernel'` | Kernel not built or not on search path | Run `./scripts/build.sh` or set `AGENT_GUARD_KERNEL` |
