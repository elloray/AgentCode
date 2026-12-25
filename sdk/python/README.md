# `lean-agent-guard` (Python SDK)

Zero-dependency Python client wrapping `agent-guard-proxy protocol-serve` (backed by the compiled Lean 4 universal protocol kernel).

A synchronous or async tool decorator checks calls against the workspace policy and records the actual result. Named arguments, defaults and `**kwargs` all appear at the top level, so a policy can check `arg.collection` regardless of the function signature. Ambiguous keyword/positional-only collisions are rejected before dispatch.

## Verifying a signed L1 session

Before the first operation, configure a host signing key and set `AGENT_GUARD_L1_REFERENCE=typed` for your own policy. The host must isolate the key from untrusted tools. `@guard.tool` requests a one-use dispatch and records the result. Any exception, including an I/O error from a read, leaves the result unresolved. Look up the original tool ID in `guard.status()["pending"]` and use `post_commit` with the same arguments and the independently established result. To report a known failure directly, return a failure receipt such as `{"isError": true}`.

Use `guard.l1_snapshot()` to inspect a prefix, `stop = guard.finish()` to seal and `guard.verify(require_sealed=True, expected_head=stop["chainHead"])` to verify it. Low-level `pre_check` only reserves unless you pass `dispatch=True, tool_use_id=id`. Both `allow` and `issued` must be true before you execute. Keep the final head in separate trusted storage. See the [proof and deployment assumptions](../../docs/l1-proof.zh-CN.md).

## Install

```sh
# 1. Build the matching CLI and kernel and put the CLI on PATH
bash scripts/build.sh
export PATH="$PWD/proxy/target/release:$PATH"

# 2. Install the Python SDK from this repo (or copy lean_agent_guard.py directly — zero deps!)
pip install ./sdk/python
```

## Quick Start

Initialize a new workspace with `agents-lean init --profile work` or add `work/draft-before-send`. Normal context exit checks Stop and disconnects. `finish_on_exit=False` is for a shared, unfinished task. Its owner must call `finish()`. `close()` alone never certifies completion. `guard.verify(require_complete=True)` checks the final state. A missing receipt must be reconciled with the original tool, arguments and call ID.

```python
from lean_agent_guard import AgentsLean, ProtocolBlockedError

with AgentsLean(workspace=".", session="task-42", agent="email-worker") as guard:
    @guard.tool("create_draft")
    def create_draft(subject: str, body: str):
        return {"draftId": "dr-001", "subject": subject}

    @guard.tool("send_email")
    def send_email(draftId: str, to: str):
        return {"sent": True, "draftId": draftId, "to": to}

    # Blocked mathematically by Lean 4 (`work/draft-before-send`) if no draft exists:
    try:
        send_email(draftId="dr-fake", to="ops@company.com")
    except ProtocolBlockedError as exc:
        print(exc)

    draft = create_draft(subject="Weekly Report", body="All green.")
    send_email(draftId=draft["draftId"], to="ops@company.com")  # Allowed once!
```

## Browser inventory

Supply the trusted browser adapter's raw listing function. The wrapper checks it and commits its result before each open. A blocked or failed listing prevents the open. Without the callback, explicitly check and commit `list_pages` or Playwright `browser_tabs` with `action=list` before opening a tab.

```python
@guard.tool("new_page", inventory=browser.list_pages)
async def open_page(url):
    return await browser.new_page(url=url)
```

An asynchronous tool can use a synchronous or asynchronous listing function. A synchronous tool requires a synchronous listing function.

Use a separate session per browser adapter. Chrome can return a stable new `pageId` or a complete page list. Playwright must return a complete list with consecutive indices. Close owned tabs before finishing. See the [policy manual](../../docs/manual.md).

## Run Tests

```sh
python3 -m unittest discover -s sdk/python/tests -v
```

## Inspecting a historical session

Use `guard.verify(replay_only=True)` when the signing key is unavailable. The report can show successful decision replay alongside `INCOMPLETE` and `unverified-signatures`. Treat it as a diagnostic view. Expected head and document pins still apply. The SDK rejects this option in combination with signature, completion, seal or L1 requirements. For acceptance use strict verification with the original key and an independent chain head.
