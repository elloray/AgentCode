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

  const verifyQuality = guard.wrapTool("verify_quality", async (args: { doc: string; version: number; pass: boolean }) => ({
    verdict: args.pass ? "pass" : "fail",
  }));

  const deploy = guard.wrapTool("deploy", async (args: { doc: string; version: number; env: string }) => ({
    ok: true, deployed: args.env,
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
  await assert.rejects(() => deploy({ doc: "app", version: 1, env: "prod" }), ProtocolBlockedError);
  await verifyQuality({ doc: "app", version: 1, pass: false });
  await assert.rejects(() => deploy({ doc: "app", version: 1, env: "prod" }), ProtocolBlockedError);
  await verifyQuality({ doc: "app", version: 1, pass: true });
  await assert.rejects(() => deploy({ doc: "other", version: 1, env: "prod" }), ProtocolBlockedError);
  await assert.rejects(() => deploy({ doc: "app", version: 2, env: "prod" }), ProtocolBlockedError);
  const dep = await deploy({ doc: "app", version: 1, env: "prod" });
  assert.equal(dep.deployed, "prod");

  // A transport timeout can happen after the external write.
  const interrupted = guard.wrapTool("create_draft", async (_args: { subject: string }) => {
    const err = new Error("transport timeout");
    err.name = "TimeoutError";
    throw err;
  });
  await assert.rejects(() => interrupted({ subject: "retry" }), /Unresolved execution/);
  const pending = (await guard.status()).pending as { toolUseId: string; missing: string }[];
  assert.equal(pending.length, 1);
  assert.ok(pending[0].missing);
  assert.equal((await guard.stopGate()).allow, false);
  await guard.postCommit("create_draft", { subject: "retry" }, { ok: false }, { toolUseId: pending[0].toolUseId });

  // 4. Introspection checklist, contextAnchor & stopGate
  const chk = (await guard.checklist()) as { ok: boolean; rules: unknown[] };
  assert.equal(chk.ok, true);
  assert.equal(chk.rules.length, 3);

  const anchor = await guard.contextAnchor({ source: "compact" });
  assert.ok(anchor.includes("Ground-Truth Memory Anchor (compact)"), anchor);

  const sg = await guard.stopGate({ throwOnBlock: true });
  assert.equal(sg.allow, true);

  assert.match(sg.chainHead, /^[0-9a-f]{64}$/);
  const finalStop = await guard.finish();
  assert.throws(() => guard.verify({ expectedHead: sg.chainHead }), /independently/);

  // 5. Offline Lean 4 replay verification (via built-in SDK verify() helper)
  assert.throws(() => guard.verify({ expectedDocument: "0".repeat(64) }), /policy document/);
  const out = guard.verify({ requireComplete: true, expectedHead: finalStop.chainHead });
  assert.ok(out.includes("VERDICT        : PASS"), out);
  fs.writeFileSync(path.join(tmpDir, "AGENTS.md"),
    "```agent-protocol\npresets: [browser/strict-active-tab]\n```\n");
  const browser = new LeanAgentGuard({ workspace: tmpDir, session: "ts-browser", proxyBin, kernelBin });
  const calls: string[] = [];
  const open = browser.wrapTool("new_page", () => {
    calls.push("open");
    return { pageId: 3 };
  }, { inventory: async () => {
    calls.push("list");
    return { ok: true, pages: [{ id: 2 }] };
  } });
  const blocked = browser.wrapTool("new_page", () => assert.fail("unexpected dispatch"),
    { inventory: () => ({ ok: false }) });
  await assert.rejects(() => blocked({}), /inventory/);
  await assert.rejects(() => browser.preCheck("close_page", { pageId: Number.MAX_SAFE_INTEGER + 1 }), RangeError);
  await open({});
  assert.deepEqual(calls, ["list", "open"]);
  assert.equal((await browser.preCheck("close_page", { pageId: 2 })).allow, false);
  await browser.wrapTool("close_page", () => ({ ok: true }))({ pageId: 3 });
  await browser.finish();
  assert.ok(browser.verify({ requireComplete: true }).includes("COMPLETE"));
  // A process may disappear after reading a request. Reject every waiter
  // without dispatching the tool, even if a new child immediately follows.
  const interruptedPath = path.join(tmpDir, "interrupted sidecar");
  fs.writeFileSync(interruptedPath, "#!/bin/sh\nIFS= read -r line\nexit 3\n", { mode: 0o700 });
  const disconnected = new LeanAgentGuard({
    workspace: tmpDir, session: "restarted", proxyBin: interruptedPath, kernelBin
  });
  const closedTool = disconnected.wrapTool("new_page", () => assert.fail("unguarded dispatch"));
  const broken = new LeanAgentGuard({ workspace: tmpDir, proxyBin: path.join(tmpDir, "missing binary") });
  const deadline = setTimeout(() => assert.fail("transport error left an unresolved promise"), 5_000);
  try {
    await Promise.all([assert.rejects(() => closedTool({}), /sidecar/),
                       assert.rejects(() => disconnected.status(), /sidecar/)]);
    await assert.rejects(() => broken.status(), /sidecar/);
    fs.renameSync(interruptedPath, interruptedPath + ".closed");
    fs.symlinkSync(proxyBin, interruptedPath);
    await disconnected.finish();
  } finally {
    clearTimeout(deadline);
    disconnected.close();
    broken.close();
  }
  // A sealed task can be verified after disconnecting and cannot append another Stop.
  const priorHome = process.env.AGENT_GUARD_HOME;
  const priorRef = process.env.AGENT_GUARD_L1_REFERENCE;
  const sealed = new LeanAgentGuard({ workspace: tmpDir, session: "ts-sealed", proxyBin, kernelBin });
  try {
    process.env.AGENT_GUARD_HOME = path.join(tmpDir, "sealed-home");
    process.env.AGENT_GUARD_L1_REFERENCE = "typed";
    execFileSync(proxyBin, ["keygen", "--workspace", tmpDir]);
    const closed = await sealed.finish();
    assert.match(sealed.verify({ requireSealed: true, expectedHead: closed.chainHead }), /L1 sealed\s+: true/);
    const previousKey = process.env.AGENT_GUARD_SIGNING_KEY;
    try {
      process.env.AGENT_GUARD_SIGNING_KEY = "off";
      const replay = sealed.verify({ replayOnly: true, expectedHead: closed.chainHead });
      assert.match(replay, /Replay\s+: PASS/);
      assert.match(replay, /INCOMPLETE .*unverified-signatures/);
      assert.doesNotMatch(replay, /L1 verification: PASS/);
      assert.throws(() => sealed.verify(), /sign/i);
      assert.throws(() => sealed.verify({ replayOnly: "false" as unknown as boolean }), /boolean/);
      for (const strict of [{ requireComplete: true }, { requireSig: true }, { requireSealed: true },
                            { requireL1: true }, { l1Reference: "typed" as const }]) {
        assert.throws(() => sealed.verify({ replayOnly: true, ...strict }), /strict/);
      }
      assert.throws(() => sealed.verify({ replayOnly: true, expectedHead: "1".repeat(64) }), /independently/);
      assert.throws(() => sealed.verify({ replayOnly: true, expectedDocument: "2".repeat(64) }), /policy document/);
    } finally {
      if (previousKey === undefined) delete process.env.AGENT_GUARD_SIGNING_KEY;
      else process.env.AGENT_GUARD_SIGNING_KEY = previousKey;
    }
    const repeated = await sealed.finish();
    assert.equal(repeated.seq, closed.seq);
    assert.equal(repeated.chainHead, closed.chainHead);
    await assert.rejects(() => sealed.preCheck("list_pages", {}, { dispatch: true, toolUseId: "after-seal" }), /sealed/i);
  } finally {
    sealed.close();
    if (priorHome === undefined) delete process.env.AGENT_GUARD_HOME;
    else process.env.AGENT_GUARD_HOME = priorHome;
    if (priorRef === undefined) delete process.env.AGENT_GUARD_L1_REFERENCE;
    else process.env.AGENT_GUARD_L1_REFERENCE = priorRef;
  }
  console.log("PASS: TypeScript transport exit, failed spawn and queue recovery.");
  console.log("PASS: TypeScript SDK live test (incl. stopGate + contextAnchor + verify) verified.");
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
