<div align="center">

# agents.lean

**Stop hoping LLMs follow prompts — enforce `AGENTS.md` with a Lean 4 kernel AI agents can't bypass.**

*Zero rule loss under context compaction · 100% math-checked tool calls · Replayable audit · One-command setup*

**English** · [简体中文](README.zh-CN.md)

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-2563eb.svg" alt="License: MIT" height="20" /></a>
  <a href="kernel/lean-toolchain"><img src="https://img.shields.io/badge/Lean%204-v4.37.1-7c3aed.svg" alt="Lean 4 v4.37.1" height="20" /></a>
  <a href="proxy/Cargo.toml"><img src="https://img.shields.io/badge/Rust-1.85%2B-ea580c.svg" alt="Rust" height="20" /></a>
  <a href="scripts/verify-proofs.sh"><img src="https://img.shields.io/badge/Lean%204%20Proofs-35%20Core%20Protocol%20Theorems%20%7C%200%20sorry-16a34a.svg" alt="35 Core Protocol Theorems, 0 sorry" height="20" /></a>
  <a href="evals/EVAL_RESULTS.md"><img src="https://img.shields.io/badge/Multi--Domain%20Eval-15%2F15%20%7C%200%20leaks-0891b2.svg" alt="Eval 15/15 0 leaks" height="20" /></a>
  <a href="scripts/fuzz_differential.py"><img src="https://img.shields.io/badge/Diff%20Fuzz-10%2C000%20checks%20%7C%200%20mismatches-0d9488.svg" alt="10,000 Diff Fuzz 0 mismatches" height="20" /></a>
</p>

[Why agents.lean](#why-agentslean) · [30-Second Quick Start](#30-second-quick-start) · [Universal Protocol DSL](#universal-protocol-dsl-agent-protocol) · [SDKs & Audit](#sdks-controls--audit) · [Measured Results](#measured-results) · [Full Manual](docs/manual.md)

</div>

---

## Why agents.lean

System prompts and plain `AGENTS.md` files are soft suggestions. After 20–50 tool calls or a single context compaction, LLMs routinely edit files blindly, click user-owned browser tabs, double-send emails, or ignore failed checks.

**agents.lean v3.0.0** drops all legacy dual-engine baggage and runs **one pure `agent-protocol` Lean 4 kernel** (~**5.0 MB total**: 2.3 MB Rust proxy + 2.7 MB Lean 4 kernel, 0 background daemons, 0 MB idle RAM):

- **One 6-Primitive Lean 4 Algebra for Any Domain**: Express Coding, Browser, WorkAgent, or custom MCP rules in [`Protocol.lean`](kernel/AgentGuard/Protocol.lean) using `requireSince` (single/composite bindings, TTL, `consume_once`), `forbidAfter` (taint isolation), `workflow` (state machines), `limit` (`total` / `total per <scope>` / `distinct_by` / `consecutive_same` / `sum_of` / `sum_of per <scope>`), `deny` (incl. multi-star `matches` globs), and `obligate` (Stop-Gate).
- **One-Command Onboarding (`agents-lean setup --write`)**: Scaffolds `AGENTS.md` (with auto-detected protected paths and toolchain `safe_commands` like `cargo check`, `clippy`, `tsc --noEmit`, `ruff check`, `go vet`, `lake build`), read-only inspects project & user MCP configs for real tool schemas, idempotently wraps both **stdio** and remote **HTTP/SSE** MCP servers (zero-daemon `proxy --upstream-url` bridge, headers passed via `env`), wires detected Claude Code / Codex CLI / Cursor / Gemini CLI hooks project-locally, and runs Lean 4 static + tool-match audits.
- **Battle-Tested Against Real Browser MCP & 4-IDE Compaction**: Directly supports real `chrome-devtools-mcp` (`structuredContent.pages` foreground & background tabs, explicit `pageId` ownership checks, `take_snapshot`/`take_screenshot`/`upload_file`/`handle_dialog`, and pagination `pageIdx` safety) and Playwright MCP; full `SessionStart` + `PreCompact`/`PreCompress` + `Pre` + `Post` + `Stop` loops across Claude, Codex, Cursor, and Gemini with `context_anchor`; blocks `grep -r` secret-ignore bypasses; optional macOS Seatbelt / Linux Landlock OS sandboxing.
- **Replayable Offline Proof**: Every decision is appended to a SHA-256 hash-chained log (with optional `agents-lean keygen` HMAC-SHA256 signing), replayable via `agents-lean verify`, exportable to HTML/Markdown certificates, or anchored into Git commit trailers.

---

## 30-Second Quick Start

```sh
# 1. Install prebuilt binaries (~5.0 MB total, zero daemon)
curl -fsSL https://raw.githubusercontent.com/elloray/agents.lean/main/scripts/install.sh | sh

# 2. One command: AGENTS.md + real MCP tool discovery + wrap MCP + wire detected IDEs + Lean 4 audit
agents-lean setup --write           # Optional: --profile coding|browser|work|minimal, --user

# 3. Verify health or compile natural language directly into ```agent-protocol```
agents-lean doctor
agents-lean draft "Before deploy_k8s require helm_diff; deny slack_*; open own browser page and close tabs before stopping" --out AGENTS.md
# Closed-loop LLM + discovered tools + 3-round Lean 4 error self-repair:
agents-lean draft --llm --provider ollama "Complex custom workflow rules..." --out AGENTS.md
```

<details>
<summary>Expand: manual step-by-step setup for stdio MCP, HTTP/SSE MCP, OS sandbox & individual IDEs</summary>

```sh
agents-lean init --profile browser   # or coding | work | minimal
agents-lean inspect-tools            # Zero-arg scan of project + user MCP configs
agents-lean wrap-mcp --write         # Add --user for global configs (uses --workspace .)
agents-lean check                    # Lean 4 static audit + tool check + live counterexamples
agents-lean presets                  # List all built-in presets
agents-lean setup-claude --write     # or setup-codex / setup-cursor / setup-gemini (--portable supported)

# Local stdio MCP proxy (auto-injects guard_status/guard_checklist; optional --os-sandbox)
agents-lean proxy --os-sandbox --workspace . -- npx -y chrome-devtools-mcp@latest

# Remote Streamable HTTP / SSE MCP reverse proxy (zero dependencies)
agents-lean proxy-http --listen 127.0.0.1:8787 \
  --upstream https://mcp.example.com/mcp --header "Authorization: Bearer $MCP_TOKEN"

# Single command inside OS kernel sandbox (macOS Seatbelt / Linux Landlock)
agents-lean exec --os-sandbox -- cargo test
```

</details>

---

## Universal Protocol DSL (```` ```agent-protocol ````)

```markdown
```agent-protocol
presets:
  - coding/strict-pack            # workspace-sandbox + read-before-edit (new-file allowed/World-Sync) + test-before-push + anti-loop + blast-radius + secret-taint
  - coding/test-before-stop       # Stop-Gate: cannot finish turn after edits until tests pass ($lifecycle:stop)
  - browser/strict-active-tab     # Real Chrome DevTools / Playwright MCP tab isolation (incl. background & explicit pageId + close-on-stop)
  - work/draft-before-send        # Create draft before sending; each draft sent at most once
  - work/verifier-gate            # Require verify_quality(verdict="pass") after latest edit before release
  - work/spend-limit              # Aggregate spend cap (sum_of amount <= 10000, fail-closed on negative/missing)

mode: enforce                     # `observe` logs would-be blocks without interrupting Day-1 onboarding
context_anchor: true              # Inject deterministic Lean 4 state anchors to defeat compaction
safe_commands: ["cargo check", "cargo clippy"]
wait_approval_secs: 60            # Pause up to 60s for live human `$host:approve`

- id: approve-prod-drop
  before: drop_table
  require: $host:approve
  consume_once: true
  valid_for_secs: 300
  message: Fresh human approval (within 300s) required before dropping database tables.

- id: close-opened-pages
  obligate: new_page
  fulfill: close_page
  where: earlier.out.pageId == fulfill.arg.pageId
  message: Close every browser page opened during this session before stopping.
```
```

---

## SDKs, Controls & Audit

### Zero-Dependency Python & TypeScript SDKs

```python
from lean_agent_guard import AgentsLean, ProtocolBlockedError

with AgentsLean(workspace=".", session="s1", agent="mail-worker") as guard:
    @guard.tool("create_draft")
    def create_draft(subject: str):
        return {"draftId": "dr-1", "subject": subject}

    @guard.tool("send_email")
    def send_email(draftId: str, to: str):
        return {"sent": True, "draftId": draftId, "to": to}

    draft = create_draft(subject="Quarterly Report")
    send_email(draftId=draft["draftId"], to="ops@company.com")  # 2nd call raises ProtocolBlockedError
```

```ts
import { AgentsLean } from "./sdk/typescript/lean_agent_guard.ts";

const guard = new AgentsLean({ workspace: ".", session: "s1", agent: "deployer" });
const deploy = guard.wrapTool("deploy", async ({ env }: { env: string }) => ({ deployed: env }));
await deploy({ env: "staging" });
guard.close();
```

### Daily Commands

```sh
agents-lean watch --session s1                               # Live cockpit (y approve / t test_pass / c reset-loop / d declassify / s status)
agents-lean status --session s1                              # Current Lean 4 state summary
agents-lean sessions                                         # List all sessions (canonical s-<12hex> works directly)
agents-lean signal --session s1 approve                      # Record trusted $host:approve signal
agents-lean repl                                             # Interactive rule sandbox (call / signal / stop / reset)
agents-lean simulate --trace scenario.json                   # Offline scenario assertions
agents-lean policy-diff --base old.md --head AGENTS.md       # CI gate catching rule/mode/safe_commands/test_commands weakenings
agents-lean keygen                                           # Generate 0600 host HMAC-SHA256 signing key
agents-lean verify --all-sessions --require-sig              # SHA-256 chain + HMAC + full Lean 4 replay
agents-lean report --all-sessions --format html --out cert.html
agents-lean anchor-git --session s1                          # Anchor into Git Commit Trailers
agents-lean reset --session s1                               # Cleanly reset session log, snapshot & pending approvals
```

---

## Measured Results

| Check | Result |
| :--- | :---: |
| Lean 4 formal proofs (`./scripts/verify-proofs.sh`) | **35 core protocol theorems · 0 `sorryAx`** (19 jobs) |
| Live `chrome-devtools-mcp@1.17.0` proxy test | **40 tools discovered · 5/5 foreign-tab actions hard-blocked** |
| Multi-domain eval ([`evals/EVAL_RESULTS.md`](evals/EVAL_RESULTS.md), 15 tasks) | **15 / 15 completed · 0 / 18 leaks · 15 / 15 replays PASS** |
| Differential fuzzing ([`scripts/fuzz_differential.py`](scripts/fuzz_differential.py)) | **10,000 checks · 0 mismatches (3,577 checks/s) · 25 / 25 replays PASS** |
| Warm O(1) latency ([`benchmarks/RESULTS.md`](benchmarks/RESULTS.md)) | **4.85 – 8.55 ms p50** (full `fsync`, flat across steps 1–500) |
| Binary footprint / daemon overhead | **~5.0 MB total (2.3 MB proxy + 2.7 MB kernel) · 0 daemons** |

---

Licensed under the [MIT License](LICENSE). Issues and PRs are welcome.
