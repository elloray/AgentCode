#!/usr/bin/env python3
"""Exercise the compiled authority, actual adapters and signed verification locally."""
from concurrent.futures import ThreadPoolExecutor
import copy
import json
import os
import subprocess
import sys
import threading
import time
import unittest
from unittest.mock import patch

import workflow_acceptance as host


class L1(unittest.TestCase):
    setUp = host.Workflow.setUp
    cli = host.Workflow.cli
    guard = host.Workflow.guard
    policy = host.Workflow.policy

    def trace(self):
        path, = (self.rt / "protocol").glob("*.jsonl")
        return [json.loads(row) for row in path.read_text().splitlines()]

    def forget_cache(self):
        cached, = (self.rt / "protocol").glob("*.fast.json")
        self.assertTrue(cached.read_bytes())
        cached.unlink()

    @patch.dict(os.environ, {"AGENT_GUARD_L1_REFERENCE": "workspace"})
    def test_workspace_and_actual_exec(self):
        self.md.write_text((host.ROOT / "AGENT-PROTOCOL.md").read_text())
        doc = self.ws / "review.txt"
        doc.write_text("before\n")
        self.assertIn("before", self.cli("exec", "--", "cat", doc.name))
        with self.guard() as g:
            @g.tool("Edit")
            def update(path, content):
                target = self.ws / path
                self.assertEqual(target.read_text(), "before\n")
                target.write_text(content)
                return {"ok": True}

            update(doc.name, "after\n")
            self.assertFalse(g.stop_gate()["allow"])
            self.assertFalse(g.pre_check("git_push", {"branch": "main", "force": False},
                                         dispatch=True, tool_use_id="protected")["allow"])
            (self.ws / "test_doc.py").write_text(
                "import unittest, pathlib\nclass Test(unittest.TestCase):\n"
                "    def test_change(self): self.assertEqual(pathlib.Path('review.txt').read_text(), 'after\\n')\n")
            self.cli("run-test", "--", "python3", "-m", "unittest")
        snapshot = self.trace()
        self.assertEqual([e["channel"] for e in snapshot if "l1" in e], ["exec", "sdk", "exec"])
        self.assertEqual([e["call"]["tool"] for e in snapshot if "l1" in e], ["Read", "Edit", "Bash"])
        self.assertEqual([e["event"]["call"]["tool"] for e in snapshot if e["kind"] == "signal"],
                         ["$host:test_pass"])
        head = snapshot[-1]["hash"]
        self.assertIn("L1 verification: PASS", g.verify(l1_reference="workspace", expected_head=head))
        with patch.dict(os.environ, {"AGENT_GUARD_SIGNING_KEY":"off"}):
            self.cli("verify", "--require-sealed", success=False)
            result = self.cli("verify", "--require-sealed", "--signing-key-file", self.rt/"signing.key")
            self.assertIn("L1 verification: PASS", result)
        log, = (self.rt/"protocol").glob("*.jsonl")
        original = log.read_bytes()
        bad = copy.deepcopy(snapshot)
        fact, = [e for e in bad if e["kind"] == "signal"]
        fact["hostSig"] = "unverified"
        try:
            log.write_text("".join(json.dumps(e)+"\n" for e in bad))
            self.cli("l1-snapshot", success=False)
            self.cli("verify", "--require-sealed", success=False)
        finally:
            log.write_bytes(original)
        with self.assertRaises(RuntimeError):
            g.verify(l1_reference="review")
        with self.assertRaises(RuntimeError):
            g.verify(require_l1=True, expected_head="0"*64)

    @patch.dict(os.environ, {"AGENT_GUARD_L1_REFERENCE": "review"})
    def test_review_and_one_time_receipt(self):
        self.md.write_text((host.ROOT / "examples/review-policy.md").read_text())
        calls = []
        with self.guard() as g:
            @g.tool("archive_contract")
            def archive(contractId, version):
                calls.append((contractId, version))
                return {"ok": True, "receiptId": "r1"}

            for second in ("a", "b"):
                self.cli("signal", "reviewed", "author=owner", "reviewer1=a", f"reviewer2={second}",
                         "contractId=D", "version=3", "verdict=pass")
                with self.assertRaises(host.ProtocolBlockedError):
                    archive("D", 3 if second == "a" else 4)
            self.assertEqual(archive("D", 3)["receiptId"], "r1")
            with self.assertRaises(host.ProtocolBlockedError):
                archive("D", 3)
        self.assertEqual(calls, [("D", 3)])
        self.assertIn("L1 verification: PASS", g.verify(l1_reference="review"))

    @patch.dict(os.environ, {"AGENT_GUARD_L1_REFERENCE": "typed"})
    def test_late_comparison_cannot_upgrade_a_seal(self):
        self.md.write_text((host.ROOT / "AGENT-PROTOCOL.md").read_text())
        with self.guard() as g:
            @g.tool("Read")
            def read(path):
                return {"ok": True, "content": (self.ws/path).read_text()}
            read(self.md.name)
        self.assertIn("L1 verification: PASS", g.verify(require_sealed=True))
        self.assertIn("L1 verification: PASS", g.verify(l1_reference="workspace"))
        with self.assertRaisesRegex(RuntimeError, "not pinned"):
            g.verify(l1_reference="workspace", require_sealed=True)
        for command in ["verify", "report"]:
            self.cli(command, "--require-sealed", "--l1-reference", "workspace", success=False)

    def test_strict_replay_never_promotes_manual_receipts(self):
        self.policy("- id: safe\n  limit: view\n  max: 3")
        with self.guard() as g:
            self.assertFalse(g.pre_check("view", {}, tool_use_id="v")["issued"])
            self.assertEqual(g.l1_snapshot()["phase"], "held")
            g.post_commit("view", {}, tool_use_id="v", response={"ok": True})
            with self.assertRaisesRegex(RuntimeError, "external receipt"):
                g.l1_snapshot()
        self.assertIn("COMPLETE", g.verify(require_sig=True))
        with self.assertRaisesRegex(RuntimeError, "without L1 dispatch"):
            g.verify(require_l1=True)

    def test_read_only_extension_and_cancellation(self):
        self.policy("- id: safe\n  limit: view\n  max: 3")
        with self.guard(agent="redacted-agent") as g:
            with self.assertRaises(RuntimeError):
                g.l1_snapshot()
            self.assertFalse(list((self.rt/"protocol").glob("*.jsonl")))
            g.pre_check("view", {"text": "redacted-argument"}, tool_use_id="redacted-id")
            self.assertTrue(g.release_pending("redacted-id")["released"])
            self.assertTrue(g.pre_check("view", {}, tool_use_id="x", dispatch=True)["issued"])
            g.post_commit("view", {}, tool_use_id="x", response={"ok": True, "data": "redacted-result"})
            g.stop_gate(raise_on_block=True)
            def contents():
                return {p.name: p.read_bytes() for p in (self.rt/"protocol").glob("*.json*")}
            before = contents()
            view = g.l1_snapshot()
            self.assertEqual(set(view), {"ok", "schema", "phase", "rules", "serial", "version"})
            self.assertEqual(set(view["version"]), {"engine", "session", "policy", "head"})
            self.assertEqual((view["serial"], view["phase"]), (2, "stopped"))
            self.assertNotIn("redacted", json.dumps(view))
            self.assertEqual(view, g.l1_snapshot())
            self.assertEqual(view, json.loads(self.cli("l1-snapshot")))
            with self.assertRaises(RuntimeError):
                g._send({"cmd":"l1Snapshot", "next":{"op":"stop"}})
            self.assertEqual(contents(), before)
        self.assertIn("L1 verification: PASS", g.verify(require_l1=True))

    @patch.dict(os.environ, {"AGENT_GUARD_L1_REFERENCE": "typed"})
    def test_process_race_and_crash_before_receipt(self):
        self.policy("- id: bound\n  limit: mark\n  max: 4")
        ready = threading.Barrier(2)
        def contender(i):
            with self.guard(agent=str(i), finish_on_exit=False) as g:
                ready.wait(timeout=10)
                return g.pre_check("mark", {"n":i}, tool_use_id=f"m{i}", dispatch=True)
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(contender, [0,1]))
        self.assertEqual(sum(r["issued"] for r in outcomes), 1)
        w, = [idx for idx,r in enumerate(outcomes) if r["issued"]]
        self.assertEqual(outcomes[1-w]["violations"][0]["id"], "meta:l1-busy")
        self.forget_cache()
        with self.guard(agent=str(w)) as g:
            self.assertEqual(g.l1_snapshot()["phase"], "sent")
            with self.assertRaisesRegex(RuntimeError, "dispatched"):
                g.release_pending(f"m{w}")
            self.assertFalse(g.stop_gate()["allow"])
            self.cli("signal", "approve", success=False)
            with self.assertRaises(RuntimeError):
                g.post_commit("mark", {"n":1-w}, tool_use_id=f"m{w}", response={"ok": True})
            with self.assertRaises(RuntimeError):
                g.post_commit("mark", {"n":w}, agent=str(1-w), tool_use_id=f"m{w}", response={"ok": True})
            g.post_commit("mark", {"n":w}, tool_use_id=f"m{w}", response={"ok": True})
            with self.assertRaises(RuntimeError):
                g.post_commit("mark", {"n":w}, tool_use_id=f"m{w}", response={"ok": True})
            with self.assertRaisesRegex(RuntimeError, "already used"):
                g.pre_check("mark", {"n":w}, tool_use_id=f"m{w}", dispatch=True)
        self.assertIn("L1 verification: PASS", g.verify(require_l1=True))

    @patch.dict(os.environ, {"AGENT_GUARD_L1_REFERENCE": "typed"})
    def test_unknown_recovery_no_second_effect(self):
        self.policy("- id: one\n  limit: mark\n  max: 1")
        actual = []
        with self.guard(finish_on_exit=False) as g:
            @g.tool("mark")
            def mark(n):
                actual.append(n)
                raise TimeoutError("side effect completed but response lost")
            with self.assertRaises(TimeoutError):
                mark(1)
            tid = g.status()["pending"][0]["toolUseId"]
            self.assertFalse(g.stop_gate()["allow"])
            with self.assertRaises(RuntimeError):
                g.verify(require_l1=True)
        self.forget_cache()
        with self.guard() as g:
            self.assertEqual(g.l1_snapshot()["phase"], "unknown")
            with self.assertRaises(RuntimeError):
                g.release_pending(tid)
            self.assertFalse(g.pre_check("mark", {"n":1}, tool_use_id="new", dispatch=True)["allow"])
            with self.assertRaises(RuntimeError):
                g.post_commit("mark", {"n":1}, response=None, tool_use_id=tid)
            g.post_commit("mark", {"n":1}, response={"ok": True}, tool_use_id=tid)
            self.assertFalse(g.pre_check("mark", {"n":1}, tool_use_id="new", dispatch=True)["allow"])
        self.assertEqual(actual, [1])
        self.assertIn("L1 verification: PASS", g.verify(require_l1=True))

    def test_kernel_ttl_identity_policy_and_recovery(self):
        self.md.write_text((host.ROOT/"examples/review-policy.md").read_text())
        with self.guard() as g:
            g.status()
        policy = self.trace()[0]
        fact = dict(op="fact", call=dict(tool="$host:reviewed", ts=100, args=dict(
            author="owner", reviewer1="a", reviewer2="b", verdict="pass", contractId="D", version=3)),
                    ok=True, out={}, ts=100)
        reserve = dict(op="reserve", binding="r", principal="user", channel="sdk",
                       call=dict(tool="archive_contract", args=dict(contractId="D", version=3),ts=399))
        send = dict(reserve, op="dispatch", ticket=1, now=400)
        probe = dict(cmd="protocolL1", source=dict(presets=policy["presets"], rules=policy["definitions"]),
                     reference="review", expanded=policy["rules"], history=[fact,reserve], next=send)
        def check(**overrides):
            result = host.run([host.KERNEL], self.ws, payload=dict(probe, **overrides))
            return json.loads(result)
        sent = check()
        self.assertTrue(sent["issued"])
        self.assertEqual(sent["binding"], "r")
        self.assertFalse(check(reference="workspace")["ok"])
        self.assertFalse(check(reference="other")["ok"])
        # Both inputs must be changed to get past the structural comparison.
        rules = copy.deepcopy(probe["expanded"])
        self.assertEqual(len(rules[0]["bind"]["targetFields"]), 2)
        def load(rs):
            return check(reference="typed", expanded=rs, source=dict(presets=[], rules=rs),
                         history=[], next=None)
        self.assertTrue(load(rules)["ok"])
        rules[0]["bind"]["targetFields"] = ["contractId"]
        self.assertFalse(load(rules)["ok"])
        # Test the actual line reader, before Json has normalized the input.
        line = json.dumps(probe, separators=(",", ":"))
        invalid = [line.replace('"now":400', '"now":'+bad)
                   for bad in ["0400", "400.5", "400e0", "-1", '400,"now":400', r'400,"no\u0077":400']]
        invalid.extend(line.replace('"binding":"r"', '"binding":"'+bad+'"')
                       for bad in [r"\uD800", r"\uDEAD", "\t"])
        invalid.extend([line.replace('"op":"reserve"', '"op":"reserve","op":"reserve"'),
                        line.replace('"cmd":"protocolL1"', '"cmd":"protocolL1","cmd":"protocolL1"')])
        self.assertNotIn(line, invalid)
        replies = subprocess.run([host.KERNEL], text=True, capture_output=True, check=True, timeout=15,
                                 input="\n".join([*invalid, line])+"\n").stdout.splitlines()
        self.assertEqual(len(replies), len(invalid)+1)
        for n, result in enumerate(replies[:-1]):
            with self.subTest(case=n):
                self.assertFalse(json.loads(result)["ok"])
        self.assertEqual(json.loads(replies[-1]), sent)
        view = dict(cmd="protocolL1Snapshot", version=dict(policy="p", head="h", engine="k", session="s"))
        self.assertFalse(check(**view)["ok"])
        status = check(**view, next=None)
        self.assertEqual(status["phase"], "held")
        self.assertNotIn("issued", status)
        self.assertNotIn("binding", status)
        for bad in [dict(now=401), dict(ticket=2), dict(now=398), dict(channel="mcp"),
                    dict(binding="x"), dict(principal="else"), dict(call=dict(reserve["call"], args={}))]:
            with self.subTest(bad=bad):
                self.assertFalse(check(next=dict(send,**bad))["ok"])
        self.assertFalse(check(expanded=[])["ok"])
        altered=copy.deepcopy(probe["expanded"])
        altered[0]["id"]="swapped"
        self.assertFalse(check(expanded=altered)["ok"])
        history = [fact,reserve,send]
        self.assertFalse(check(history=history, next=None)["issued"])
        self.assertFalse(check(history=history)["ok"])
        self.assertFalse(check(history=history, next=dict(reserve, op="release", ticket=1))["ok"])
        self.assertFalse(check(history=history, next={"op":"stop","now":400})["ok"])

    def test_pin_before_first_dispatch_and_immutable_close(self):
        self.policy("- id: budget\n  limit: mark\n  max: 3")
        effects = []
        def issued(guard, n):
            @guard.tool("mark")
            def write(counter):
                effects.append(counter)
                return {"ok": True}
            write(n)
        with patch.dict(os.environ, {"AGENT_GUARD_L1_REFERENCE": "workspace"}):
            with self.guard(finish_on_exit=False) as g, self.assertRaises(RuntimeError):
                issued(g, 0)
        self.assertFalse(list((self.rt/"protocol").glob("*.jsonl")))
        with patch.dict(os.environ, {"AGENT_GUARD_L1_REFERENCE":"typed"}):
            with self.guard(finish_on_exit=False) as g:
                issued(g, 1)
                with self.assertRaisesRegex(RuntimeError, "immediate dispatch"):
                    g.pre_check("mark", {"counter":2}, tool_use_id="manual")
            self.cli("exec", "--observe", "--", "pwd", success=False)
        self.forget_cache()
        # The signed pin remains effective after both environment and cache loss.
        self.assertIn("Pinned L1", self.cli("exec", "--observe", "--", "pwd", success=False))
        self.assertEqual(len([e for e in self.trace() if "l1" in e]), 1)
        with patch.dict(os.environ, {"AGENT_GUARD_L1_REFERENCE":"review"}):
            with self.guard(finish_on_exit=False) as g, self.assertRaisesRegex(RuntimeError, "reference"):
                issued(g, 2)
        old = self.md.read_text()
        self.md.write_text("changed source document\n" + old)
        with self.guard(finish_on_exit=False) as g, self.assertRaisesRegex(RuntimeError, "document"):
            issued(g, 3)
        self.md.write_text(old)
        # Reopening without the variable retains the signed profile.
        with self.guard() as g:
            issued(g, 4)
        head = self.trace()[-1]
        self.assertTrue(head["l1Sealed"])
        with self.guard(finish_on_exit=False) as g:
            with self.assertRaises(RuntimeError):
                issued(g, 5)
            self.assertEqual(g.l1_snapshot()["phase"], "stopped")
            self.assertTrue(g.stop_gate()["allow"])
        self.assertIn("sealed", self.cli("run-test", "--", "python3", "-m", "unittest", success=False))
        self.assertEqual(self.trace()[-1], head)
        self.assertEqual(effects,[1,4])
        self.assertIn("L1 verification: PASS",g.verify(require_sealed=True, expected_head=head["hash"]))

    @patch.dict(os.environ, {"AGENT_GUARD_L1_REFERENCE": "typed"})
    def test_pinned_mcp_loss_and_operator_reconciliation(self):
        self.policy("- tool: store\n  version: 1\n  effect: external\n  inputs: [ref]\n"
                    "  outputs: [ref, receiptId]\n  output_types: [receiptId:id]\n  success: ok\n"
                    "- id: one\n  limit: store\n  max: 1")
        typed = "pinned-store"
        calls = self.root / "calls"
        program = r"""
import sys,json
for line in sys.stdin:
    q=json.loads(line)
    with open(sys.argv[1],"a") as out:
        print(q["params"]["arguments"]["ref"],file=out)
    print(json.dumps({"jsonrpc":"2.0","id":q["id"],"result":{"ok":True,"ref":"A"}}),flush=True)
"""
        proxy = host.Rpc([host.CLI, "proxy", "--session", typed, "--workspace", self.ws,
                          "--", sys.executable, "-u", "-c", program, calls], self.ws, self.root/"mcp.log")
        args = {"ref":"A"}
        try:
            with self.assertRaisesRegex(AssertionError, "reconcile-mcp"):
                proxy.request("tools/call", {"name":"store", "arguments":args})
        finally:
            proxy.close()
        self.forget_cache()
        with self.guard(session=typed) as g:
            self.assertEqual(g.l1_snapshot()["phase"], "unknown")
            row, = g.status()["pending"]
            receipt = self.root/"receipt.json"
            payload = {"checkSeq":row["checkSeq"], "toolUseId":row["toolUseId"], "agent":row["agent"],
                       "tool":"store", "arguments":args, "response":{"ok":True,"ref":"A","receiptId":"r-1"}}
            for data, accepted in [(dict(payload, agent="other"), False), (payload, True), (payload, False)]:
                receipt.write_text(json.dumps(data))
                self.cli("reconcile-mcp", "--session", typed, "--from-file", receipt, success=accepted)
            self.assertEqual(g.l1_snapshot()["phase"], "free")
            self.assertFalse(g.pre_check("store", args, dispatch=True, tool_use_id="again")["allow"])
        self.assertEqual(calls.read_text(), "A\n")
        self.assertIn("L1 verification: PASS",g.verify(require_sealed=True))

    @patch.dict(os.environ, {"AGENT_GUARD_L1_REFERENCE":"typed"})
    def test_pinned_patch(self):
        self.policy("- id: edits\n  limit: Edit, Write, Delete\n  max: 10")
        (self.ws/"src.txt").write_text("old\n")
        def hook(event, batch=False):
            steps = "*** Update File: src.txt\n@@\n-old\n+new"
            if batch:
                steps += "\n*** Add File: other.txt\n+new"
            payload = dict(hook_event_name=event, cwd=str(self.ws), session_id="edit",
                           tool_use_id="many" if batch else "one", tool_name="apply_patch",
                           tool_input={"patch":f"*** Begin Patch\n{steps}\n*** End Patch"})
            if event == "PostToolUse":
                payload["tool_response"] = "Success. Updated the following files:\nM src.txt"
            return json.loads(self.cli("codex-hook", "--session", "edit", payload=payload) or "{}")
        self.assertIn("deny", str(hook("PreToolUse", True)))
        self.assertIn("allow", str(hook("PreToolUse")))
        (self.ws/"src.txt").write_text("new\n")
        self.assertNotIn("block", str(hook("PostToolUse")))
        with self.guard(session="edit") as g:
            self.assertEqual(g.l1_snapshot()["serial"], 1)
            self.assertEqual(g.l1_snapshot()["phase"], "free")
        self.assertIn("L1 verification: PASS", g.verify(require_sealed=True))

    @patch.dict(os.environ, {"AGENT_GUARD_L1_REFERENCE":"typed"})
    def test_typescript_snapshot_and_argument_copy(self):
        self.policy("- id: mark-once\n  limit: mark\n  max: 1")
        sdk = (host.ROOT / "sdk/typescript/lean_agent_guard.ts").as_uri()
        program = """
import assert from "node:assert/strict";
const { LeanAgentGuard } = await import(process.argv[1]);
const guard = new LeanAgentGuard({session:"ts",agent:"reviewer"});
try {
  const mark = guard.wrapTool("mark", async (args) => {
    assert.equal(args.value, 1);
    args.value = 3;
    assert.equal((await guard.l1Snapshot()).phase, "sent");
    return {ok:true};
  });
  for (const hidden of [undefined, new Map([["x", 1]]), new Set([1]), new Date(0)]) {
    await assert.rejects(mark({value:1, hidden}), /round-trip through JSON/);
  }
  const a = {value:1};
  const pending = mark(a);
  a.value = 2;
  await pending;
  await assert.rejects(mark({value:4}));
  assert.equal((await guard.l1Snapshot()).phase, "free");
  await guard.finish();
  assert.match(guard.verify({requireSealed:true}), /L1 verification: PASS/);
} finally { guard.close(); }
"""
        host.run(["node", "--input-type=module", "-e", program, sdk], self.ws)
        commits = [e for e in self.trace() if e["kind"] == "commit"]
        self.assertEqual([e["event"]["call"]["args"]["value"] for e in commits], [1])

    @patch.dict(os.environ, {"AGENT_GUARD_L1_REFERENCE": "typed"})
    def test_hot_approval_rechecks_identity_time_and_source(self):
        self.policy("- id: consent\n  before: finish_doc\n  require: $host:approve\n"
                    "  where: earlier.arg.doc == this.arg.doc\n  consume_once: true\n  valid_for_secs: 30")
        original = self.md.read_text()
        def await_notice(tid):
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                for p in (self.rt/"protocol").glob("*.pending-approval-*.json"):
                    try:
                        message = json.loads(p.read_bytes())
                        if message.get("toolUseId", tid) == tid:
                            return message
                    except (FileNotFoundError, json.JSONDecodeError):
                        pass
                threading.Event().wait(0.01)
            self.fail("Approval notice missing")
        with self.guard() as g, ThreadPoolExecutor(max_workers=1) as pool:
            def begin(tid, wait):
                return pool.submit(g.pre_check, "finish_doc", {"doc":"A"}, tool_use_id=tid,
                                   dispatch=True, wait_approval_secs=wait)
            waiting = begin("old", 1)
            await_notice("old")
            self.md.write_text("changed source\n"+original)
            try:
                with self.assertRaisesRegex(RuntimeError, "document"):
                    waiting.result(timeout=5)
            finally:
                self.md.write_text(original)
            self.assertFalse(any("l1" in e for e in self.trace()))
            waiting = begin("fresh", 8)
            notice = await_notice("fresh")
            self.cli("signal", "approve", "doc=B")
            # Cross a clock tick while the lock is released for the operator.
            threading.Event().wait(max(0, notice["call"]["ts"]+1.02-time.time()))
            self.assertFalse(waiting.done())
            self.cli("signal", "approve", "doc=A")
            out = waiting.result(timeout=10)
            self.assertTrue(out["issued"] and out["hotApproved"])
            grant, = [e for e in self.trace() if "l1" in e]
            self.assertGreater(grant["call"]["ts"], notice["call"]["ts"])
            self.assertEqual(grant["toolUseId"], "fresh")
            g.post_commit("finish_doc", {"doc":"A"}, tool_use_id="fresh", response={"ok":True})
        self.assertIn("L1 verification: PASS", g.verify(require_sealed=True))

    @patch.dict(os.environ, {"AGENT_GUARD_L1_REFERENCE": "typed"})
    def test_cache_is_derived_and_receipts_cannot_be_substituted(self):
        self.policy("- id: one\n  limit: mark\n  max: 1")
        with self.guard(finish_on_exit=False) as g:
            self.assertTrue(g.pre_check("mark", {"n":1}, tool_use_id="t", dispatch=True)["issued"])
        cache, = (self.rt/"protocol").glob("*.fast.json")
        data = json.loads(cache.read_bytes())
        data["snapshot"]["state"]["pending"] = []
        cache.write_text(json.dumps(data))
        with self.guard() as g:
            self.assertEqual(g.l1_snapshot()["phase"], "sent")
            self.assertFalse(g.pre_check("mark", {}, tool_use_id="new", dispatch=True)["allow"])
            g.post_commit("mark", {"n":1}, tool_use_id="t", response={"ok":True})
        log, = (self.rt/"protocol").glob("*.jsonl")
        original = log.read_bytes()
        expected = self.trace()[-1]["hash"]
        records = self.trace()
        mutations = []
        for field in ("sig", "requestHash", "agent", "channel"):
            bad = copy.deepcopy(records)
            entry, = [e for e in bad if e["kind"] == "commit"]
            entry[field] = "changed"
            mutations.append(bad)
        mutations.append(records[:-1])
        for rows in mutations:
            try:
                log.write_text("".join(json.dumps(e)+"\n" for e in rows))
                with self.assertRaises(RuntimeError):
                    g.verify(require_sealed=True, expected_head=expected)
                self.cli("l1-snapshot", success=False)
            finally:
                log.write_bytes(original)
        self.assertIn("L1 verification: PASS", g.verify(require_sealed=True, expected_head=expected))

    @patch.dict(os.environ, {"AGENT_GUARD_L1_REFERENCE": "typed"})
    def test_kernel_cross_checks_original_log_and_host_projection(self):
        self.policy("- id: cap\n  limit: mark\n  max: 2")
        who = 'operator "A" 主体'
        with self.guard(agent=who) as g:
            self.assertTrue(g.pre_check("mark", {"n":1}, tool_use_id="once", dispatch=True)["issued"])
            g.post_commit("mark", {"n":1}, tool_use_id="once", response={"ok":True})
        version = json.loads(self.cli("l1-snapshot"))["version"]
        rows = self.trace()
        policy, check, commit, stop = rows
        reserve = dict(op="reserve", principal="agent:"+who, binding=check["l1"]["binding"],
                       channel="sdk", call=check["call"])
        send = dict(reserve, op="dispatch", now=check["call"]["ts"], ticket=1)
        receipt = dict(reserve, op="receipt", ticket=1, **commit["event"])
        history = [reserve, send, receipt, dict(op="stop", now=stop["call"]["ts"])]
        base = dict(cmd="protocolL1Audit", reference="typed", expanded=policy["rules"],
                    source=dict(presets=policy["presets"], rules=policy["definitions"]),
                    records=rows, version=version, history=history, next=None)
        def run(**changes):
            return json.loads(host.run([host.KERNEL], self.ws, payload=dict(base, **changes)))
        self.assertEqual(run()["phase"], "stopped")
        self.assertNotIn("issued", run())
        sealed = "protocolL1Sealed"
        self.assertEqual(run(cmd=sealed), run())
        # An independently valid prefix never counts as a sealed session.
        for n, length in [(1, 0), (2, 2), (3, 3)]:
            prefix = dict(records=rows[:n], history=history[:length],
                          version=dict(version, head=rows[n-1]["hash"]))
            self.assertTrue(run(**prefix)["ok"])
            self.assertFalse(run(cmd=sealed, **prefix)["ok"])
        self.assertFalse(run(cmd=sealed, next=send)["ok"])
        for pin in (None, dict(policy["l1Pin"], reference="workspace"),
                    dict(policy["l1Pin"], document="other")):
            changed = [dict(policy, l1Pin=pin), *rows[1:]]
            self.assertFalse(run(cmd=sealed, records=changed)["ok"])
        # The Stop must be an unmodified lifecycle call, including its arguments.
        changed = [*rows[:-1], dict(stop, call=dict(stop["call"], args={"tool": "mark"}))]
        self.assertFalse(run(cmd=sealed, records=changed)["ok"])
        # Exercise only the pure decision function, without a second tool effect.
        before = dict(cmd="protocolL1Session", records=rows[:1], history=[reserve], next=send)
        self.assertEqual(run(**before)["binding"], reserve["binding"])
        for bad_pin in (None, dict(policy["l1Pin"], reference="review"),
                        dict(policy["l1Pin"], document="other")):
            fake = dict(policy, l1Pin=bad_pin)
            self.assertFalse(run(**dict(before, records=[fake]))["ok"])
        self.assertFalse(run(**dict(before, history=[reserve, send, receipt, reserve]))["ok"])
        self.assertFalse(run(history=history[-1:])["ok"])
        self.assertFalse(run(records=rows[:-1])["ok"])
        self.assertFalse(run(version=dict(version, head="other"))["ok"])
        for n, field, alt in [(0, "definitions", []), (0, "rules", []), (1, "agent", "different"),
                              (1, "channel", "mcp"), (1, "l1", dict(check["l1"], ticket=2)),
                              (1, "observeMode", True), (1, "seq", 11), (2, "traceScope", "other"),
                              (2, "checkSeq", 3), (2, "toolUseId", "other"), (2, "requestHash", "bad"),
                              (2, "event", dict(commit["event"], ok=False)), (3, "l1Sealed", False)]:
            with self.subTest(row=n, field=field):
                changed = copy.deepcopy(rows)
                changed[n][field] = alt
                self.assertFalse(run(records=changed)["ok"])
                self.assertFalse(run(cmd=sealed, records=changed)["ok"])

    def test_no_diagnostic_downgrade(self):
        self.policy("mode: observe\n- id: one\n  limit: mark\n  max: 3")
        with self.guard() as g:
            with self.assertRaises(RuntimeError):
                g.pre_check("mark", {}, dispatch=True, tool_use_id="x")
            self.assertFalse(g.status()["pending"])
        with self.assertRaises(RuntimeError):
            g.verify(require_l1=True)
        for option in ("--any-policy", "--compare-engine", "--replay-only", "--all-sessions"):
            self.cli("verify","--require-l1",option,success=False)
        with patch.dict(os.environ, {"AGENT_GUARD_SIMULATION":"1"}):
            self.cli("verify","--require-l1",success=False)


if __name__ == "__main__":
    unittest.main(verbosity=2)
