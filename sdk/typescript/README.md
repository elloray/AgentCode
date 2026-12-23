# `lean-agent-guard` (TypeScript / Node.js SDK)

Zero-dependency TypeScript / Node.js client wrapping `agent-guard-proxy protocol-serve` (backed by the compiled Lean 4 universal protocol kernel).

Works natively with Node 22.6+/25 (type stripping), Deno, Bun, Vercel AI SDK, LangGraph.js, Mastra, and custom Node agents.

## Quick Start

```ts
import { LeanAgentGuard, ProtocolBlockedError } from "./lean_agent_guard.ts";

const guard = new LeanAgentGuard({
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
guard.close();
```

## Run Tests

```sh
node sdk/typescript/test.ts
```
