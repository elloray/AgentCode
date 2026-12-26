# agents.lean

[简体中文](README.zh-CN.md) · [Manual](docs/manual.md) · [Acceptance notes](docs/acceptance.zh-CN.md) · [Live acceptance (中文)](docs/live-acceptance.zh-CN.md) · [L1 plan (中文)](docs/l1-plan.zh-CN.md) · [L1 proof (中文)](docs/l1-proof.zh-CN.md)

Define your own tool contracts, business rules and metarules. Lean 4 checks the expanded policy at load time and decides whether each recorded call is allowed. The Rust host projects inputs, tracks receipts and coordinates IDE hooks, MCP proxies and SDKs.

The [L1.6–L1.10 plan](docs/l1-deployment-plan.zh-CN.md) and [deployment guide](docs/l1-runtime.zh-CN.md) cover a separate measured macOS package. It runs JavaScript agents in a confined process and checks the managed volume, test receipts and private Git refs. Its guarantees apply only to that deployment.

For Codex App Server, Vim, Sublime Text and Apple's clangd, see the [L1.11–L1.16 plan](docs/l1-managed-plan.zh-CN.md) and [managed workspace guide](docs/l1-managed.zh-CN.md). The [macOS launcher](scripts/l1_workspace.py) creates confined client instances and a private, versioned volume. The [VS Code provider](sdk/vscode-managed/README.md) has a Node contract test only. Ordinary desktop sessions and the source directory retain their existing permissions.

The [L1.17–L1.22 plan](docs/l1-owner-plan.zh-CN.md) and [owner guide](docs/l1-owner.zh-CN.md) cover the `owner-*` commands. A separate native process authenticates clients, checks sealed pages with Lean and commits through one append-only witness. The [example](examples/l1-owner/demo.sh) uses a synthetic import. Both deployment options trust macOS and the operator account.

The [L1.23–L1.28 plan](docs/l1-external-plan.zh-CN.md) and [operating guide](docs/l1-external.zh-CN.md) describe the separate `authority-local` profile. Confined Codex, Vim and Sublime Text clients propose actions. Lean and Rust check the same captured bytes before the authority records a decision. A separate operator path controls a conditional Git update. The [synthetic example](examples/l1-external/demo.sh) uses a new private bare repository. The build rejects requests for a desktop-compromise guarantee.

## Try it in this repository

```sh
bash scripts/build.sh
export PATH="$PWD/proxy/target/release:$PATH"
agents-lean check
agents-lean check --agents-md examples/review-policy.md
agents-lean simulate --agents-md examples/AGENTS.protocol.md --trace examples/trace.sample.json
```

Only `agent-protocol` is executable. The default source is `AGENT-PROTOCOL.md` when present, otherwise `AGENTS.md`. A current policy in both locations is ambiguous and fails. This repository uses a [separate policy](AGENT-PROTOCOL.md) alongside protected human instructions. Missing, empty, unsupported and malformed policies fail closed. Use `--agents-md` to check a specific file.

## Define rules about rules

This policy requires two reviewers for a revision. The metarule applies to every registered external tool. Add another external tool without the required guard and the policy fails both static checking and runtime initialization.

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
```

The [complete example](examples/review-policy.md) includes a source clause, required facts and executable positive and negative cases. The trusted host authenticates the principals and checks their authority. Lean checks the distinct IDs, verdict, revision, age and consumption of the recorded attestation. Once a `tool` is declared the inventory is closed. Missing success indicators or mandatory output fields leave a reservation pending until reconciled.

The [hold and maintenance example](examples/records-hold.md) binds a hold to a document, restricts release to a named host signal and demonstrates a reachable workflow state. A `forbidAfter` metarule requires every listed trigger and forbids clearing by default. Use `input_types`, `output_types` and `success_when` for typed evidence and business success. Validate it with `agents-lean check --agents-md examples/records-hold.md`.

## Connect a new workspace

Review `AGENT-PROTOCOL.md` in your project. Preview with `setup --codex`. Adding `--write` installs project hooks, records the approved policy outside the project and provisions a local key. Only select `--trust-guard-hooks` if you trust the five generated project hooks. Each task checks the files and host again. See [first use, MCP services and the paired trials](docs/first-use.zh-CN.md).

```sh
agents-lean setup --codex --trust-guard-hooks --write
agents-lean task "Check direct project dependencies"
agents-lean verify --require-sig --require-sealed
```

For browser and WorkAgent projects, use `agents-lean setup --mcp-only --service FILE --write` and then `agents-lean task "GOAL"` for a single reviewed MCP service.

- **Coding** Read existing files before editing and run verified tests after changes. A single active IDE task is shared with the SDK, MCP and test runner. For concurrent tasks set `AGENT_GUARD_SESSION` or pass `--session`.
- **Browser** Wrap the browser server with `agents-lean proxy -- <MCP command>`. The proxy checks and records an inventory before opening a page. An SDK can use an `inventory` callback or list pages explicitly. Select background pages, use only owned page IDs and close them before Stop.
- **WorkAgent** The [Python](sdk/python/README.md) context manager checks Stop on normal exit. In [TypeScript](sdk/typescript/README.md) use `await guard.finish()`. `close()` only disconnects. The verifier preset binds `doc` and `version` across review and publication.
- **Change review** `draft` refuses to write unmapped source clauses. `policy-diff --base base.md --head candidate.md` reports regressions and flags changes it cannot order for review.
- **Audit** Use `verify --replay-only` to investigate unfinished tasks. `--require-sig` defaults to requiring completion as well. `--require-complete` can be used separately. Signed sessions bind the kernel, proxy and protocol. Start a fresh session after changing builds. `--replay-only --compare-engine` is for comparisons. Comparisons, observation and simulation cannot establish strict completion.

Inspect rules, metarules, tools and the document digest with `check --json`. Compare independently retained receipts with `verify --require-sealed --expect-head "$HEAD_AT_STOP" --expect-document "$DOCUMENT_AT_START"`.

## Verify the build

Use an authenticated Codex CLI, real docs.rs pages and existing experiment archives for [live tasks and negative controls](docs/live-acceptance.zh-CN.md). Set `CODEX_BIN` and `CHROME_MCP_JS` and supply actual archive paths to `--archives`. The run writes a reviewed Excel handoff in a new private directory.

```sh
bash scripts/acceptance.sh --live --mode both --daily --archives "$ARCHIVE_A" "$ARCHIVE_B"
```

Run local regression checks separately.

```sh
bash scripts/acceptance.sh
bash scripts/acceptance.sh --full
```

Set `CODEX_BIN` and `CHROME_MCP_JS` for the real host tests. Missing optional hosts are reported as skipped. Tests use disposable projects, scripted local provider responses, SQLite and an offline outbox.

`checkFast_eq_allowed` establishes equivalence between the fast checker and the history semantics for representable rules without pending calls. Metarules cover the declared inventory. Deployment depends on faithful projection, exclusive routing, trusted evidence issuers and a protected audit trail. The proofs cannot certify unobserved actions or the meaning of arbitrary prose.
