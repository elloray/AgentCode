# `lean-agent-guard` (TypeScript / Node.js SDK)

Zero-dependency TypeScript / Node.js client wrapping `agent-guard-proxy protocol-serve` (backed by the compiled Lean 4 universal protocol kernel).

Works natively with Node 22.6+/25 (type stripping), Deno, Bun, Vercel AI SDK, LangGraph.js, Mastra, and custom Node agents.

## Verifying a signed L1 session

Before the first operation, configure a host signing key and set `AGENT_GUARD_L1_REFERENCE=typed` for your own policy. The host must isolate the key from untrusted tools. `wrapTool` requests a one-use dispatch and records the result. Tool arguments must round-trip through JSON unchanged. A thrown exception leaves the dispatch unresolved. Reconcile the original request before proceeding.

Use `await guard.l1Snapshot()` to inspect a prefix, `const stop = await guard.finish()` to seal and `guard.verify({requireSealed: true, expectedHead: stop.chainHead})` to verify it. Low-level `preCheck` only reserves unless you pass `{dispatch: true, toolUseId: id}`. Both `allow` and `issued` must be true before you execute. Keep the final head in separate trusted storage. See the [proof and deployment assumptions](../../docs/l1-proof.zh-CN.md).

## Quick Start

Build the CLI with `bash scripts/build.sh`. Run `agents-lean init --profile work` in a new workspace or add the `work/draft-before-send` preset. Use `await guard.finish()` to run the Stop gate and release the sidecar. `close()` only disconnects. Reconcile a missing receipt by submitting the actual result with the original tool, arguments and ID. Never retry a possible external dispatch automatically.

```ts
import { AgentsLean, ProtocolBlockedError } from "./lean_agent_guard.ts";

const guard = new AgentsLean({
  workspace: ".",
  session: "task-1",
  agent: "ts-worker",
});

const createDraft = guard.wrapTool("create_draft", async ({ title }: { title: string }) => ({
  draftId: "dr-1",
  title,
}));

const sendEmail = guard.wrapTool("send_email", async ({ draftId, to }: { draftId: string; to: string }) => ({
  sent: true,
  draftId,
  to,
}));

try {
  await sendEmail({ draftId: "dr-fake", to: "ceo@corp.com" }); // Throws ProtocolBlockedError!
} catch (err) {
  if (err instanceof ProtocolBlockedError) console.error(err.message);
}

const draft = await createDraft({ title: "Release Notes" });
await sendEmail({ draftId: draft.draftId, to: "ceo@corp.com" }); // Allowed once!
await guard.finish();
console.log(guard.verify({ requireComplete: true }));
```

When the sidecar exits or cannot start, outstanding requests reject. A later request can start a fresh process. Inspect the previous session before deciding whether a tool dispatch completed. The client never retries that dispatch automatically.

## Browser inventory

Supply the trusted browser adapter's raw listing function. The wrapper checks it and commits its result before each open. A blocked or failed listing prevents the open. Without the callback, explicitly check and commit `list_pages` or Playwright `browser_tabs` with `action=list` before opening a tab.

```ts
const openPage = guard.wrapTool(
  "new_page",
  ({ url }: { url: string }) => browser.newPage(url),
  { inventory: () => browser.listPages() }
)
```

Use decimal strings for IDs larger than `Number.MAX_SAFE_INTEGER`. The SDK rejects unsafe integers before sending them.

Use a separate session per browser adapter. Chrome can return a stable new `pageId` or a complete page list. Playwright must return a complete list with consecutive indices. Close owned tabs before finishing. See the [policy manual](../../docs/manual.md).

## Run Tests

```sh
node sdk/typescript/test.ts
```

## Inspecting a historical session

Use `guard.verify({ replayOnly: true })` when the signing key is unavailable. The report can show successful decision replay alongside `INCOMPLETE` and `unverified-signatures`. Treat it as a diagnostic view. Expected head and document pins still apply. The SDK rejects this option in combination with signature, completion, seal or L1 requirements. For acceptance use strict verification with the original key and an independent chain head.
