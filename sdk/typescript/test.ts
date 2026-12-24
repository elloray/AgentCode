import * as assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { LeanAgentGuard, ProtocolBlockedError } from "./lean_agent_guard.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../..");
const proxyBin = path.join(repoRoot, "proxy/target/release/agent-guard-proxy");
const kernelBin = path.join(repoRoot, "kernel/.lake/build/bin/agent-guard-kernel");

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ag-ts-sdk-"));

try {
  fs.writeFileSync(
    path.join(tmpDir, "AGENTS.md"),
    "```agent-protocol\npresets: [work/draft-before-send, work/verifier-gate]\ncontext_anchor: true\n```\n",
    "utf-8"
  );

  const guard = new LeanAgentGuard({
    workspace: tmpDir,
    session: "ts-sdk-1",
    agent: "ts-worker",
    proxyBin,
    kernelBin,
  });

  const createDraft = guard.wrapTool("create_draft", async (args: { subject: string }) => ({
    draftId: "dr-ts-42",
    subject: args.subject,
  }));

  const sendEmail = guard.wrapTool("send_email", async (args: { draftId: string; to: string }) => ({
    sent: true,
    draftId: args.draftId,
    to: args.to,
  }));

  const verifyQuality = guard.wrapTool("verify_quality", async (args: { pass: boolean }) => ({
    verdict: args.pass ? "pass" : "fail",
  }));

  const deploy = guard.wrapTool("deploy", async (args: { env: string }) => ({
    deployed: args.env,
  }));

  // 1. Sending without draft must throw ProtocolBlockedError
  await assert.rejects(
    () => sendEmail({ draftId: "dr-fake", to: "ops@example.com" }),
    (err: unknown) => err instanceof ProtocolBlockedError && err.message.includes("work:draft-before-send")
  );

  // 2. Create draft -> send once succeeds -> second send blocked (consume_once)
  const draft = await createDraft({ subject: "Launch" });
  assert.equal(draft.draftId, "dr-ts-42");
  const sent = await sendEmail({ draftId: "dr-ts-42", to: "ops@example.com" });
  assert.equal(sent.sent, true);

  await assert.rejects(
    () => sendEmail({ draftId: "dr-ts-42", to: "ops@example.com" }),
    (err: unknown) => err instanceof ProtocolBlockedError
  );

  // 3. Verifier gate: fail keeps deploy blocked; pass unlocks deploy!
  await assert.rejects(() => deploy({ env: "prod" }), ProtocolBlockedError);
  await verifyQuality({ pass: false });
  await assert.rejects(() => deploy({ env: "prod" }), ProtocolBlockedError);
  await verifyQuality({ pass: true });
  const dep = await deploy({ env: "prod" });
  assert.equal(dep.deployed, "prod");

  // 4. Introspection checklist, contextAnchor & stopGate
  const chk = (await guard.checklist()) as { ok: boolean; rules: unknown[] };
  assert.equal(chk.ok, true);
  assert.equal(chk.rules.length, 2);

  const anchor = await guard.contextAnchor({ source: "compact" });
  assert.ok(anchor.includes("Ground-Truth Memory Anchor (compact)"), anchor);

  const sg = await guard.stopGate({ throwOnBlock: true });
  assert.equal(sg.allow, true);

  guard.close();

  // 5. Offline Lean 4 replay verification (via built-in SDK verify() helper)
  const out = guard.verify();
  assert.ok(out.includes("VERDICT        : PASS"), out);
  console.log("PASS: TypeScript SDK live test (incl. stopGate + contextAnchor + verify) verified.");
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
