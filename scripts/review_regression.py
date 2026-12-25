#!/usr/bin/env python3
"""Regression suite for the reviewed snapshot. Real Rust and Lean processes, local fixtures."""
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import unittest
from unittest.mock import patch

import workflow_acceptance as host

ELAN_ROOT = os.environ.get('ELAN_HOME', str(Path.home()/'.elan'))

sys.path.insert(0, str(host.ROOT / "benchmarks"))
import run_benchmark as benchmark


def pages(*ids, selected=None):
    return {"isError": False, "structuredContent": {
        "pages": [{"id": n, "selected": n == selected} for n in ids]
    }}


class Review(unittest.TestCase):
    setUp = host.Workflow.setUp
    cli = host.Workflow.cli
    guard = host.Workflow.guard
    policy = host.Workflow.policy

    def callback(self, command, event, tool, args, response=None, sid="review"):
        payload = dict(hook_event_name=event, cwd=str(self.ws), session_id=sid,
                       tool_use_id="task1", tool_name=tool, tool_input=args)
        if response is not None:
            payload["tool_response"] = response
        return json.loads(self.cli(command, "--session", sid, payload=payload) or "{}")

    def test_all_live_policy_deletions_are_detected(self):
        # Remove every declaration, including Meta and tool declarations.
        count=0
        for name in ["coding-repair","docs-review","handoff","dependency-review"]:
            base=host.ROOT/"examples"/(name+".md")
            text=base.read_text()
            self.cli("policy-diff","--base",base,"--head",base)
            for match in re.finditer(r"^(?:- (?:id|tool|meta): [^\n]+\n(?:^  [^\n]*\n)*|"
                                     r"(?:presets|test_commands|context_anchor): .+\n)",text,re.M):
                with self.subTest(name=name,deleted=match.group().splitlines()[0]):
                    self.md.write_text(text[:match.start()]+text[match.end():])
                    self.cli("policy-diff","--base",base,"--head",self.md,success=False)
                    count+=1
        self.assertGreaterEqual(count,38)

    def test_no_hidden_or_malformed_policy_blocks(self):
        valid="```agent-protocol\n- id: audit\n  deny: erase\n```\n"
        extra="- id: approval\n  deny: publish\n"
        for opening in ["~~~agent-protocol", "````agent-protocol", "```agent_protocol",
                        "```md\n```agent-protocol", "> ```agent-protocol", "```Agent-Protocol"]:
            with self.subTest(opening=opening):
                self.md.write_text(valid+opening+"\n"+extra+"```\n")
                self.cli("check",success=False)
        self.md.write_text(valid+"```agent-protocol\n# No declarations\n```\n")
        self.cli("check",success=False)
        self.md.write_text("~~~sh\nls\n~~~\n"+valid+"```agent-protocol\n"+extra+"```\n")
        check=self.cli("check")
        for rule in ("audit","approval"):
            self.assertIn(rule,check)
        self.md.rename(self.ws/"AGENT-PROTOCOL.md")
        self.md.write_text("~~~agent-protocol\n"+extra+"~~~\n")
        self.cli("check",success=False)

    def test_lists_aliases_and_workflow_patterns_are_unambiguous(self):
        good="- id: audit\n  deny: erase"
        for intro in ["presets: [coding/read-before-edit", "presets: coding/read-before-edit]",
                      "presets: [coding/read-before-edit,]", "presets: []", "presets:",
                      "presets: [coding/read-before-edit,coding/read-before-edit]",
                      "presets:\n  - coding/read-before-edit\n  - coding/read-before-edit",
                      'test_commands: ["cargo test"', 'safe_commands: ["cargo check"',
                      "safe_commands:", "alias: one -> two\nalias: two -> three",
                      "alias: one -> two\nalias: two -> one", "alias: one -> *",
                      "alias: missing -> read_file", "alias: odd, raw -> erase"]:
            with self.subTest(declaration=intro):
                self.policy(intro+"\n"+good)
                self.cli("check",success=False)
        for rule in ["deny: [[archive]]", "deny: archive,,erase", "deny: archive, ANY",
                     "deny: archive erase", "deny: [archive, archive]",
                     "workflow: open\n  transition: open -> done on [archive,]",
                     "workflow: open\n  forbid_in: open -> [*, erase]",
                     "before: file\n  require: check\n  where: earlier.arg.x == this.arg.y == 1",
                     "before: file\n  require: check\n  where: earlier.arg.x == this.arg.y\n"
                     "  invalidated_by: edit\n  invalidate_field: arg.x,"]:
            with self.subTest(rule=rule):
                self.policy("- id: invalid\n  "+rule)
                self.cli("check",success=False)
        self.policy("alias: raw -> publish\n- id: restrict\n  deny: raw, delete")
        with self.guard(session="alias",finish_on_exit=False) as g:
            for name in ("raw","publish","mcp__office__raw","delete"):
                self.assertEqual([x["id"] for x in g.pre_check(name,{})["violations"]],["restrict"])

    def test_literal_where_preserves_embedded_conjunction(self):
        self.policy('- id: signoff\n  before: file\n  require: review\n'
                    '  where: earlier.arg.unit == "Audit and Risk"')
        with self.guard(session="where-literal",finish_on_exit=False) as g:
            self.assertFalse(g.pre_check("file",{})["allow"])
            for i,unit in enumerate(["Audit","Audit and Risk"]):
                args=dict(unit=unit)
                g.pre_check("review",args,tool_use_id=str(i),raise_on_block=True)
                g.post_commit("review",args,response={"ok":True},tool_use_id=str(i))
                self.assertEqual(g.pre_check("file",{},tool_use_id="go")["allow"],bool(i))
            g.release_pending("go")
            self.assertTrue(g.stop_gate()["allow"])
        self.cli("verify","--session","where-literal","--require-sig","--require-complete")

    def test_static_check_inventory_is_the_exact_signed_manifest(self):
        for name in ["coding-repair","docs-review","handoff","dependency-review"]:
            with self.subTest(policy=name):
                self.md.write_text((host.ROOT/"examples"/(name+".md")).read_text())
                audit=json.loads(self.cli("check","--json"))
                self.assertTrue(audit["ok"])
                text=self.cli("check")
                self.assertNotIn("WILL ALLOW",text)
                self.assertNotIn("WILL BLOCK",text)
                for rule in audit["manifest"]["rules"]:
                    self.assertIn(rule.get("id",rule.get("name")),text)
                with self.guard(session=name,finish_on_exit=False) as g:
                    g.stop_gate()
                first=[json.loads(path.read_text().splitlines()[0]) for path in (self.rt/"protocol").glob("*.jsonl")]
                record=next(e for e in first if e["policyHash"] == audit["policyHash"])
                for key in ["rules","manifest","runtime"]:
                    self.assertEqual(audit[key],record[key])
                preview=self.cli("preview")
                self.assertIn("Generated examples for individual rules",preview)
                self.assertNotIn("WILL ALLOW",preview)

    def test_json_ambiguity_fails_before_tool_decisions_or_stop(self):
        self.policy('- id: internal-only\n  deny: file\n  when: arg.target == "external"')
        def raw(op, line):
            result=subprocess.run([host.CLI,op,"--workspace",self.ws],cwd=self.ws,
                                  input=line+"\n",text=True,capture_output=True,timeout=10)
            return json.loads(result.stdout)
        with self.subTest(stage="sidecar"):
            reply=raw("protocol-serve",r'{"cmd":"preCheck","session":"ambiguous","tool":"file",'
                      r'"args":{"target":"external","t\u0061rget":"internal"}}')
            self.assertFalse(reply["ok"])
            self.assertIn("duplicate",reply["error"].lower())
        with self.subTest(stage="codex"):
            reply=raw("codex-hook",r'{"hook_event_name":"PreToolUse","session_id":"codex","tool_name":"file",'
                      r'"tool_input":{"target":"external","target":"internal"}}')
            self.assertIn("deny",json.dumps(reply))
        with self.subTest(stage="stop"):
            reply=raw("stop-hook",r'{"session_id":"original","session_id":"different"}')
            self.assertEqual(reply.get("decision"),"block")
        self.assertFalse(list((self.rt/"protocol").glob("*.jsonl")))

    def test_duplicate_keys_cannot_change_the_visible_signed_history(self):
        self.policy('- id: internal-only\n  deny: file\n  when: arg.target == "external"')
        with self.guard(session="duplicates") as g:
            self.assertFalse(g.pre_check("file",{"target":"external"})["allow"])
        path=next((self.rt/"protocol").glob("*.jsonl"))
        self.cli("verify","--require-sig","--require-complete","--session","duplicates")
        lines=path.read_text().splitlines()
        index=next(i for i,s in enumerate(lines) if '"allow":false' in s)
        lines[index]=lines[index].replace('"allow":false','"allow":true,"allow":false',1)
        path.write_text("\n".join(lines)+"\n")
        error=self.cli("verify","--require-sig","--require-complete","--session","duplicates",success=False)
        self.assertIn("duplicate",error.lower())

    def test_document_pin_and_canonical_policy_identity(self):
        self.policy("- id: unchanged\n  deny: publish")
        first=json.loads(self.cli("check","--json"))
        expected=hashlib.sha256(self.md.read_bytes()).hexdigest()
        self.assertEqual(expected,first["documentSha256"])
        with self.guard(session="doc",finish_on_exit=False) as g:
            stop=g.stop_gate(raise_on_block=True)
            self.assertIn("L1 verification: PASS",g.verify(require_l1=True,
                          expected_head=stop["chainHead"],expected_document=expected))
        self.md.write_text("# Owner note\n"+self.md.read_text())
        second=json.loads(self.cli("check","--json"))
        self.assertEqual(first["policyHash"],second["policyHash"])
        self.assertNotEqual(first["documentSha256"],second["documentSha256"])
        with patch.dict(os.environ, {"AGENT_GUARD_EXPECT_DOCUMENT_SHA256":expected}):
            self.assertIn("pinned",self.cli("check",success=False))
        # A non-sealed signed session must also keep the exact policy text
        # on both the snapshot path and cold reconstruction.
        trace=next((self.rt/"protocol").glob("*.jsonl"))
        raw=trace.read_bytes()
        for cached in [True,False]:
            if not cached:
                for snap in (self.rt/"protocol").glob("*.fast.json"):
                    snap.unlink()
            with self.guard(session="doc",finish_on_exit=False) as restarted:
                with self.assertRaisesRegex(RuntimeError,"policy changed"):
                    restarted.stop_gate()
            self.assertEqual(raw,trace.read_bytes())
        for cmd in ("verify","report"):
            for selection in (["--session","doc"],["--all-sessions"]):
                self.assertIn("signed policy document",self.cli(cmd,*selection,"--require-sig",success=False))
            self.assertIn("signed policy document",self.cli(cmd,"--session","doc","--require-sig",
                          "--expect-document",second["documentSha256"],success=False))
        self.assertIn("L1 verification: PASS",g.verify(require_l1=True,expected_document=expected))

    def test_certificate_distinguishes_replay_from_sealing(self):
        self.policy("- id: limit\n  limit: mark\n  max: 1")
        document = hashlib.sha256(self.md.read_bytes()).hexdigest()
        with self.guard(session="regular", finish_on_exit=False) as g:
            stop = g.finish()
        self.assertIn("L1 verification: PASS", g.verify(require_l1=True))
        with self.assertRaisesRegex(RuntimeError, "final seal"):
            g.verify(require_sealed=True)
        for command in ["verify", "report"]:
            self.assertIn("final seal",self.cli(command,"--require-sealed","--session","regular",success=False))
            for option in ["--replay-only","--any-policy","--compare-engine","--all-sessions"]:
                self.assertIn("L1 verification", self.cli(command,"--require-sealed",option,success=False))
        with patch.dict(os.environ, {"AGENT_GUARD_L1_REFERENCE":"typed"}):
            guard = self.guard(session="signed",finish_on_exit=False)
            @guard.tool("mark")
            def mark():
                return {"ok": True}
            mark()
            head = guard.finish()["chainHead"]
        self.assertIn("L1 sealed      : true", guard.verify(require_sealed=True, expected_head=head,
                                                             expected_document=document))
        for fmt in ["md", "html"]:
            report = self.cli("report","--require-sealed","--session","signed","--format",fmt,
                              "--expect-head",head,"--expect-document",document)
            for tag in [document, head, "sealed=true", "L1 verified"]:
                self.assertIn(tag, report)
        path = self.root / "should-not-exist.html"
        self.cli("report","--require-sealed","--session","signed","--expect-head","1"*64,
                 "--format","html","--out",path,success=False)
        self.assertFalse(path.exists())

    def test_operator_pin_protects_the_first_action(self):
        self.policy("- id: unchanged\n  deny: publish")
        policy=re.search(r"Policy Hash\s*:\s*([a-f0-9]+)",self.cli("check"))[1]
        with patch.dict(os.environ, {"AGENT_GUARD_EXPECT_POLICY_SHA256":policy}):
            self.cli("check")
            self.policy("- id: unchanged\n  deny: something_else")
            self.assertIn("pinned",self.cli("check",success=False))
            with self.guard(session="pinned",finish_on_exit=False) as g:
                with self.assertRaisesRegex(RuntimeError,"pinned"):
                    g.pre_check("publish",{})
        self.assertEqual(list((self.rt/"protocol").glob("*.jsonl")),[])

    def test_signed_completion_needs_a_key_even_when_not_explicitly_requested(self):
        self.policy("- id: limit\n  limit: mark\n  max: 1")
        with self.guard(session="receipts", finish_on_exit=False) as g:
            self.assertTrue(g.finish()["allow"])
        args = ["--session","receipts"]
        self.assertIn("verified-hmac-sha256",self.cli("verify",*args,"--require-complete"))
        with patch.dict(os.environ, {"AGENT_GUARD_SIGNING_KEY":"off"}):
            self.cli("anchor-git",*args,success=False)
            for cmd in ("verify","report"):
                for selection in (args,["--all-sessions"]):
                    for options in ([],["--require-complete"]):
                        self.assertIn("signing key", self.cli(cmd,*selection,*options,success=False))
                    view=self.cli(cmd,*selection,"--replay-only")
                    self.assertIn("unverified-signatures",view)
                    self.assertIn("INCOMPLETE",view)
                    self.assertNotIn("verified-hmac-sha256",view)
                self.assertIn("verified-hmac-sha256",self.cli(cmd,*args,"--require-complete",
                              "--signing-key-file",self.rt/"signing.key"))
            with self.guard(session="unsigned",finish_on_exit=False) as g:
                self.assertTrue(g.finish()["allow"])
            self.assertIn("authentication=unsigned",self.cli("verify","--session","unsigned"))
            self.cli("anchor-git","--session","unsigned",success=False)

    def test_signature_scope_is_fixed_by_the_record(self):
        self.policy("- id: private\n  deny: publish")
        args=["--session","receipts"]
        with patch.dict(os.environ, {"AGENT_GUARD_SESSION":"receipts"}):
            self.cli("signal","reviewed","doc=A")
        with self.guard(session="receipts",finish_on_exit=False) as g:
            self.assertTrue(g.finish()["allow"])
        original,=(self.rt/"protocol").glob("*.jsonl")
        source=original.read_bytes()
        rows=[json.loads(line) for line in source.splitlines()]
        self.assertTrue(all(r["authMode"]=="hmac-sha256" for r in rows))
        signal,=[i for i,r in enumerate(rows) if "hostSig" in r]
        self.assertIn("host_signals=1",self.cli("anchor-git",*args))
        for mode in ("missing","all-missing","signal","extra","unknown","null","mixed","wrong"):
            with self.subTest(case=mode):
                dst=self.root/mode/original.name
                dst.parent.mkdir()
                copy=json.loads(json.dumps(rows))
                if mode=="missing": del copy[-1]["sig"]
                if mode=="all-missing":
                    for record in copy:
                        record.pop("sig")
                        record.pop("hostSig",None)
                if mode=="signal": del copy[signal]["hostSig"]
                if mode=="extra": copy[0]["hostSig"]=copy[signal]["hostSig"]
                if mode=="unknown": del copy[0]["authMode"]
                if mode=="null": copy[-1]["sig"]=None
                if mode=="mixed": copy[-1]["authMode"]="unsigned"
                if mode=="wrong": copy[-1]["sig"]="0"*64
                dst.write_text("".join(json.dumps(e)+"\n" for e in copy))
                for cmd in ("verify","report","anchor-git"):
                    self.cli(cmd,*args,"--log",dst,success=False)
                with patch.dict(os.environ, {"AGENT_GUARD_SIGNING_KEY":"off"}):
                    self.cli("verify",*args,"--log",dst,"--require-complete",success=False)
                self.assertEqual(source,original.read_bytes())

    def test_anchor_matches_document_head_and_the_entire_message(self):
        self.policy("- id: dry-run\n  deny: publish")
        args=["--session","release"]
        with patch.dict(os.environ, {"AGENT_GUARD_L1_REFERENCE":"typed"}):
            with self.guard(session="release",finish_on_exit=False) as g:
                self.assertTrue(g.finish()["allow"])
        text=self.cli("anchor-git",*args,"--require-sealed").strip()
        head=text.splitlines()[0]
        self.assertIn("Agents-Lean-Document-SHA256: "+hashlib.sha256(self.md.read_bytes()).hexdigest(),text)
        self.cli("anchor-git",*args,"--verify-trailer","Release notes\n\n"+text+"\n")
        for changed in (head,head+"\n"+text,text+"\n"+head.lower(),text+"\nLeanAgentGuard-Chain-Head: x",
                        text.replace("hmac-sha256","unchecked"),text.replace("failed=0","failed=1"),
                        text.replace("Agents-Lean-Theorem", "Missing"),text.replace("Checks: ","Checks: 0"),
                        text.replace("\n","\nUnrelated text\n",1)):
            self.cli("anchor-git",*args,"--verify-trailer",changed,success=False)
        self.cli("anchor-git",*args,"--verify-trailer",head,"--verify-trailer",text,success=False)
        for option in (["--expect-head","1"*64],["--expect-document","2"*64],["--any-policy"],
                       ["--all-sessions"],["--replay-only"],["--compare-engine"]):
            self.cli("anchor-git",*args,*option,success=False)
        self.md.write_text("# Revised note\n"+self.md.read_text())
        self.cli("anchor-git",*args,success=False)

    def test_strict_git_hook_validates_preexisting_and_edited_messages(self):
        # Real temporary Git history. Do not install hooks or commit in the source checkout.
        self.policy("- id: review\n  deny: publish")
        installer=host.ROOT/"scripts/install-git-hook.sh"
        def git(*args,success=True):
            return host.run(["git","-c","user.name=Acceptance","-c","user.email=acceptance@localhost",
                             *args],self.ws,success=success)
        isolated=dict(GIT_CONFIG_GLOBAL=os.devnull,GIT_CONFIG_NOSYSTEM="1",AGENT_GUARD_STRICT_GIT_HOOK="0")
        with patch.dict(os.environ,isolated):
            for name in ("GIT_DIR","GIT_WORK_TREE","GIT_INDEX_FILE","GIT_COMMON_DIR","GIT_OBJECT_DIRECTORY",
                         "GIT_ALTERNATE_OBJECT_DIRECTORIES","GIT_CONFIG_COUNT","GIT_CONFIG_PARAMETERS"):
                os.environ.pop(name,None)
            git("init","-q")
            cmd=["bash",installer,"--repo",self.ws,"--proxy",host.CLI,"--kernel",host.KERNEL,
                 "--session","review","--strict"]
            for _ in range(2): host.run(cmd,self.ws)
            for name in ("prepare-commit-msg","commit-msg"):
                self.assertEqual((self.ws/".git/hooks"/name).read_text().count("# >>> Agents.lean"),1)
            commit=["commit","--allow-empty","-m"]
            bad="SDK release check\n\nAgents-Lean-Chain-Head: none"
            git(*commit,bad,success=False)
            git(*commit,"Without a session",success=False)
            git("rev-parse","--verify","HEAD",success=False)
            with self.guard(session="review",finish_on_exit=False) as g:
                g.finish()
            git(*commit,"Read-only SDK release review")
            head=git("rev-parse","HEAD").strip()
            msg=git("log","-1","--format=%B")
            self.assertEqual(msg.count("Agents-Lean-Chain-Head:"),1)
            self.cli("anchor-git","--session","review","--verify-trailer",msg)
            git(*commit,bad,success=False)
            git(*commit,msg+"\nAgents-Lean-Signed: stale",success=False)
            with patch.dict(os.environ, {"AGENT_GUARD_SIGNING_KEY":"off"}):
                git(*commit,msg,success=False)
            # Edit the message after prepare-commit-msg. commit-msg must reject it.
            editor=self.root/"remove-metadata"
            editor.write_text('#!/bin/sh\nprintf "edited\\n" > "$1"\n')
            editor.chmod(0o700)
            with patch.dict(os.environ,{"GIT_EDITOR":shlex.quote(str(editor))}):
                git("commit","--allow-empty","--edit","-m","Edited",success=False)
            self.assertEqual(head,git("rev-parse","HEAD").strip())
            git(*commit,msg)
            self.assertEqual(git("log","-1","--format=%B").count("Agents-Lean-Chain-Head:"),1)

    def test_signed_trace_matches_workspace_session_and_independent_head(self):
        self.policy("- id: not-published\n  deny: publish")
        with self.guard(session="first") as g:
            self.assertFalse(g.pre_check("publish",{})["allow"])
        trace=next((self.rt/"protocol").glob("*.jsonl"))
        raw=trace.read_bytes()
        first=json.loads(raw.splitlines()[-1])
        self.assertEqual(first["traceScope"],trace.stem)
        with self.guard(session="second") as g:
            self.assertTrue(g.stop_gate()["allow"])
        other=next(f for f in trace.parent.glob("*.jsonl") if f!=trace)
        for cmd in ("verify","report"):
            self.cli(cmd,"--session","first","--log",trace,"--require-sig","--expect-head",first["hash"])
            self.assertIn("workspace/session",self.cli(cmd,"--session","second","--log",trace,
                    "--require-sig",success=False))
            self.assertIn("independently",self.cli(cmd,"--session","first","--require-sig",
                    "--expect-head","1"*64,success=False))
            self.cli(cmd,"--all-sessions","--log",trace,success=False)
            self.cli(cmd,"--session","first","--expect-head",first["hash"],"--expect-head",first["hash"],success=False)
        self.cli("anchor-git","--session","second","--log",trace,"--require-sig",success=False)
        for f in (other,other.with_suffix(".fast.json")):
            f.read_bytes()
            shutil.copyfile(trace.with_suffix(f.name[len(other.stem):]),f)
        for cmd in ("verify","status"):
            self.assertIn("workspace/session",self.cli(cmd,"--session","second",success=False))
        self.cli("verify","--all-sessions","--require-sig",success=False)
        with self.guard(session="second",finish_on_exit=False) as g:
            with self.assertRaises(RuntimeError):
                g.pre_check("publish",{})
        separate=self.root/"unrelated"
        separate.mkdir()
        (separate/"AGENT-PROTOCOL.md").write_text(self.md.read_text())
        self.assertIn("different workspace",host.run([host.CLI,"verify","--log",trace,"--require-sig"],
                      separate,success=False))
        self.cli("verify","--session","first","--require-sig","--require-complete")

    def test_modified_interior_and_authenticated_prefix_cannot_resume(self):
        self.policy("- id: unchanged\n  deny: publish")
        with self.guard(session="durable") as g:
            self.assertFalse(g.pre_check("publish",{"tag":"aaa"})["allow"])
        trace=next((self.rt/"protocol").glob("*.jsonl"))
        start=trace.read_bytes()
        with self.guard(session="durable") as g:
            self.assertFalse(g.pre_check("publish",{"tag":"bbb"})["allow"])
        raw=trace.read_bytes()
        stamp=trace.stat()
        self.assertIn(b'"aaa"',raw)
        trace.write_bytes(raw.replace(b'"aaa"',b'"ccc"'))
        os.utime(trace,ns=(stamp.st_atime_ns,stamp.st_mtime_ns))
        for cmd in ("verify","status"):
            self.assertIn("modified",self.cli(cmd,"--session","durable",success=False))
        trace.read_bytes()
        trace.write_bytes(start)
        for cmd in ("verify","status"):
            self.assertIn("rollback",self.cli(cmd,"--session","durable",success=False))
        # Moving an authentic prefix away from the latest snapshot still
        # fails when the independent head is required.
        archived=self.root/trace.name
        archived.write_bytes(start)
        opts=["--session","durable","--log",archived,"--require-sig"]
        self.assertIn("independently",self.cli("verify",*opts,"--expect-head",
                      json.loads(raw.splitlines()[-1])["hash"],success=False))
        trace.read_bytes()
        trace.write_bytes(raw)
        self.cli("verify","--session","durable","--require-sig")

    def test_work_is_not_completed_by_an_empty_tool_history(self):
        for policy,signal,rule in (("docs-review","begin_review","read-the-api"),
                                   ("handoff","begin_handoff","require-delivery")):
            with self.subTest(policy=policy):
                self.md.write_text((host.ROOT/"examples"/(policy+".md")).read_text())
                with self.guard(session=signal,finish_on_exit=False) as g:
                    stop=g.stop_gate()
                    self.assertFalse(stop["allow"])
                    self.assertIn(rule,[v["id"] for v in stop["violations"]])
                    with self.assertRaisesRegex(RuntimeError,"reserved"):
                        g.pre_check("$host:"+signal,{})
                self.cli("verify","--session",signal,"--require-sig","--require-complete",success=False)
                self.cli("verify","--session",signal,"--require-sig","--replay-only")

    def test_real_routing_literals_reach_lean_unchanged(self):
        self.policy(r"""
- tool: submit
  version: 1
  effect: write
  inputs: [unit, title]
  input_types: [unit:string, title:string]
  success: ok
- id: region
  deny: submit
  when: arg.unit in ["华南, 亚太", "O'Brien", "R&D \"A\" #1", 'Sales #2'] # owner
- id: label
  deny: submit
  when: arg.title == "One in Two contains three" or arg.title == "R&D \"A and B\" or C"
""")
        with self.guard(session="literal",finish_on_exit=False) as g:
            for unit in ["华南, 亚太","O'Brien",'R&D "A" #1',"Sales #2"]:
                res=g.pre_check("submit",dict(unit=unit,title="OK"))
                self.assertEqual([x["id"] for x in res["violations"]],["region"])
            for title in ["One in Two contains three",'R&D "A and B" or C']:
                res=g.pre_check("submit",dict(unit="亚太",title=title))
                self.assertEqual([x["id"] for x in res["violations"]],["label"])
            self.assertTrue(g.pre_check("submit",dict(unit="华南",title="OK"),tool_use_id="clear")["allow"])
            g.release_pending("clear")
            self.assertTrue(g.stop_gate()["allow"])
        self.cli("verify","--session","literal","--require-sig","--require-complete")

    def test_inventory_covers_ordinary_rules_not_only_meta(self):
        md = (host.ROOT/"examples/handoff.md").read_text()
        self.md.write_text(md)
        self.assertIn("Meta Rules    : 4", self.cli("check"))
        for addition in [
            "deny: file_handof",
            "before: file_handoff\n  require: $lifecycle:stop",
            "before: $lifecycle:stopp\n  require: file_handoff",
            'before: $lifecycle:stop\n  when: arg.skip == true\n  require: file_handoff',
            'deny: file_handoff\n  when: arg.flieId == "restricted"',
            'deny: file_handoff\n  when: not (arg.batchld == "ok")',
            'deny: file_handoff\n  when: out.receiptId exists',
            'before: file_handoff\n  require: review_handoff\n  require_when: out.verified == "true"',
            'before: file_handoff\n  require: review_handoff\n  where: earlier.arg.flieId == this.arg.fileId',
            'after: review_handoff\n  forbid: file_handoff\n  where: earlier.arg.fileId == this.arg.filelD',
            'obligate: prepare_handoff\n  fulfill: file_handof',
            'workflow: open\n  transition: open -> locked on wrong\n  forbid_in: locked -> file_handoff',
        ]:
            with self.subTest(addition=addition):
                self.md.write_text(md.replace("- id: use-audited-inputs",
                    "- id: check-name\n  "+addition+"\n\n- id: use-audited-inputs"))
                self.assertIn("check-name",self.cli("check",success=False))
        self.md.write_text(md.replace("- id: use-audited-inputs",
            "- tool: export_copy\n  version: 1\n  effect: external\n  outputs: [receipt]\n  success: ok\n\n- id: use-audited-inputs"))
        self.cli("check",success=False)
        with self.guard(session="bad-inventory",finish_on_exit=False) as g:
            with self.assertRaises(RuntimeError):
                g.pre_check("audit_archives",{})

    def test_order_and_cycle_cannot_strand_a_started_batch(self):
        base="""- tool: open_case
  version: 1
  effect: write
  success: ok
- tool: review_case
  version: 1
  effect: evidence
  outputs: [receipt]
  success: ok
- tool: archive_case
  version: 1
  effect: external
  outputs: [receipt]
  success: ok
- id: archive-after-review
  before: archive_case
  require: review_case
- id: finish
  obligate: open_case
  fulfill: archive_case
- meta: review-all
  for_effect: external
  require_kind: requireSince
  evidence: review_case"""
        self.policy(base)
        self.assertIn("Stop reachable from all", self.cli("check"))
        for suffix in ["before: review_case\n  require: archive_case",
                       "after: open_case\n  forbid: review_case"]:
            self.policy(base+"\n- id: stuck\n  "+suffix)
            self.assertIn("No path to Stop after open_case",self.cli("check",success=False))
        self.policy(base+"\n- id: close\n  after: open_case\n  forbid: review_case\n"
                    "- id: ensure-first\n  before: open_case\n  require: review_case")
        self.assertIn("Stop reachable from all",self.cli("check"))

    def test_terminal_requirements_analyzed_without_obligate_trigger(self):
        base="""- tool: finish
  version: 1
  effect: write
  success: ok
- id: required
  before: $lifecycle:stop
  require: finish
- meta: result
  for_tools: $lifecycle:stop
  require_kind: requireSince
  evidence: finish"""
        self.policy(base)
        self.assertIn("Stop reachable from all",self.cli("check"))
        self.policy(base+"\n- id: impossible\n  deny: finish")
        self.assertIn("No path to Stop",self.cli("check",success=False))
        self.policy("- id: never\n  deny: $lifecycle:stop")
        self.assertIn("denies every Stop",self.cli("check",success=False))
        for bad in ["require: $lifecycle:stop","require: $lifecycle:stopp"]:
            self.policy("- id: invalid\n  before: finish\n  "+bad)
            self.cli("check",success=False)

    def test_open_rules_never_erase_referenced_values(self):
        self.policy("""- id: cost
  deny: record_item, record_*
  when: arg.line.amount > 100
- id: ordinary
  limit: describe_item
  max: 3
- id: mixed
  deny: reconcile
  when: arg.ref == 123 or arg.ref == "old"
- id: output
  after: review_item
  after_when: out.review.hold == true
  forbid: finalize_item""")
        marker=self.ws/"written"
        with patch.dict(os.environ, {"AGENT_GUARD_L1_REFERENCE":"typed"}):
            with self.guard(session="cost") as g:
                @g.tool("record_item")
                def record(**fields):
                    with marker.open("a") as out:
                        out.write(json.dumps(fields)+"\n")
                    return {"ok":True}

                for amount in [101,100.1,"101",True,None,[101],{"raw":101},2**66]:
                    with self.subTest(amount=amount),self.assertRaises(host.ProtocolBlockedError):
                        record(line={"amount":amount})
                with self.assertRaises(host.ProtocolBlockedError):
                    record(line=[{"amount":101}])
                self.assertFalse(marker.exists())
                record(line={"amount":99},unrelated=[1,2])
                self.assertEqual(len(marker.read_text().splitlines()),1)
                # Same spelling on another tool is independent. A rule using
                # mixed literal kinds accepts both legitimate scalar kinds.
                for i,(tool,args) in enumerate([("describe_item",{"line":{"amount":[100.5]}}),
                                               ("reconcile",{"ref":99}),("reconcile",{"ref":"new"})]):
                    g.pre_check(tool,args,tool_use_id=str(i),dispatch=True,raise_on_block=True)
                    g.post_commit(tool,args,tool_use_id=str(i),response={"ok":True})
            self.cli("verify","--session","cost","--require-sealed")
            for i,data in enumerate([
                    {"review":{"hold":[True]}},
                    {"review.hold":False,"review":{"hold":True}},
                    {"review":{"hold":True},"structuredContent":{"ok":True,"review":{"hold":False}}},
                    {"content":[{"type":"text","text":'{"review":{"hold":false}}'}]},
                    {"review":{"hold":"true"}},
                ]):
                with self.subTest(receipt=data),self.guard(session=f"open-{i}",finish_on_exit=False) as g:
                    g.pre_check("review_item",{},tool_use_id="v",dispatch=True,raise_on_block=True)
                    with self.assertRaisesRegex(RuntimeError,"out.review.hold"):
                        g.post_commit("review_item",{},tool_use_id="v",response={"ok":True,**data})
                    self.assertFalse(g.stop_gate()["allow"])
                    self.assertFalse(g.pre_check("finalize_item",{},tool_use_id="pending",dispatch=True)["allow"])
                    g.post_commit("review_item",{},tool_use_id="v",response={"ok":True,"review":{"hold":True}})
                    self.assertFalse(g.pre_check("finalize_item",{},tool_use_id="after",dispatch=True)["allow"])
                    self.assertTrue(g.finish()["allow"])

    def test_projected_parameters_and_receipt_fields_are_lossless(self):
        self.policy("""- tool: ingest
  version: 1
  effect: evidence
  inputs: [a.b.c.d.e.doc]
  input_types: [a.b.c.d.e.doc:id]
  outputs: [verified]
  output_types: [verified:bool]
  success: ok
  success_when: out.verified == true
- id: no-private
  deny: ingest
  when: arg.a.b.c.d.e.doc == "private" """)
        def obj(value):
            return {"a":{"b":{"c":{"d":{"e":{"doc":value}}}}}}
        with self.guard(session="deep") as g:
            d=g.pre_check("ingest",obj("private"))
            self.assertFalse(d["allow"])
            self.assertIn("no-private",str(d))
            for invalid in [obj("visible")|{"unregistered":"hidden"},obj("visible")|{"options":[]},
                            obj("visible")|{"options":None},obj("visible")|{"amount":1.5},
                            {"a":{"b.c.d.e.doc":"visible"}}, {"a.b.c.d.e.doc":"visible"}]:
                self.assertFalse(g.pre_check("ingest",invalid)["allow"],invalid)
            args=obj("visible")
            g.pre_check("ingest",args,tool_use_id="v",raise_on_block=True)
            with self.assertRaisesRegex(RuntimeError,"verified"):
                g.post_commit("ingest",args,tool_use_id="v",response={
                    "structuredContent":{"ok":True},"content":[{"type":"text","text":'{"verified":true}'}]})
            self.assertFalse(g.stop_gate()["allow"])
            self.assertTrue(g.post_commit("ingest",args,tool_use_id="v",response={
                "structuredContent":{"ok":True,"verified":True}})["succeeded"])
        self.cli("verify","--session","deep","--require-sig")

    def test_metadata_does_not_grant_or_refresh_read(self):
        self.policy("presets: [coding/read-before-edit]")
        source=self.ws/"record.txt"
        source.write_text("first\n")
        sid="counts"
        with self.guard(session=sid) as g:
            self.assertFalse(g.pre_check("Read",{"path":str(self.rt/"protocol")})["allow"])
            for argv in [("wc","-l"), ("stat",), ("ls","-l"), ("tail","-n","0"), ("sed","-n","500,800p"), ("grep","-q","first")]:
                self.cli("exec","--session",sid,"--",*argv,source.name)
                self.assertFalse(g.pre_check("Edit",{"path":source.name})["allow"],argv)
            self.cli("exec","--session",sid,"--","cat",source.name)
            source.read_text()
            source.write_text("second\n")
            self.cli("exec","--session",sid,"--","wc",source.name)
            self.assertFalse(g.pre_check("Edit",{"path":source.name})["allow"])
            self.cli("exec","--session",sid,"--","cat",source.name)
            g.pre_check("Edit",{"path":source.name},tool_use_id="ok",raise_on_block=True)
            g.release_pending("ok")
        self.cli("verify","--session",sid,"--require-sig")

    def test_reset_cannot_erase_a_live_budget_pending_dispatch_or_seal(self):
        self.policy("- id: once\n  limit: mark\n  max: 1")
        with patch.dict(os.environ, {"AGENT_GUARD_L1_REFERENCE": "typed"}):
            guard = self.guard(session="retain",finish_on_exit=False)
            self.addCleanup(guard.close)
            initial = guard.pre_check("mark", {}, dispatch=True, tool_use_id="once")
            self.assertTrue(initial["issued"])
        trace=next((self.rt/"protocol").glob("*.jsonl"))
        def retained():
            before=trace.read_bytes()
            self.assertIn("Cannot reset",self.cli("reset","--session","retain",success=False))
            with patch.dict(os.environ, {"AGENT_GUARD_SIMULATION":"1"}):
                # Simulation is an entirely separate runtime path.
                self.assertFalse(json.loads(self.cli("reset","--session","retain"))["removedLog"])
            self.assertEqual(trace.read_bytes(),before)
        retained()
        guard.post_commit("mark",{},response={"ok":True},tool_use_id="once")
        self.assertFalse(guard.pre_check("mark",{},dispatch=True,tool_use_id="again")["allow"])
        retained()
        stop=guard.finish()
        retained()
        self.assertIn("L1 verification: PASS",guard.verify(require_sealed=True,expected_head=stop["chainHead"]))
        with patch.dict(os.environ, {"AGENT_GUARD_HOME":str(self.root/"unsigned")}):
            self.cli("exec","--session","unsigned","--","pwd")
            self.assertIn("Cannot reset",self.cli("reset","--session","unsigned",success=False))
            with patch.dict(os.environ, {"AGENT_GUARD_SIMULATION":"1"}):
                with self.guard(session="disposable") as temp:
                    temp.status()
                self.cli("reset","--session","disposable")

    def test_empty_and_fully_skipped_runs_never_attest_a_pass(self):
        self.policy("presets: [coding/test-before-stop]")
        (self.ws/"src").mkdir()
        (self.ws/"src/lib.rs").write_text("#[test]\nfn calculation(){ assert_eq!(2+2,4); }\n")
        (self.ws/"Cargo.toml").write_text('[package]\nname="calc"\nversion="0.1.0"\nedition="2024"\n')
        (self.ws/"test_disabled.py").write_text("import unittest\nclass Suite(unittest.TestCase):\n"
            " @unittest.skip('disabled')\n def test_partial(self): pass\n")
        (self.ws/"test_passing.py").write_text("import unittest\nclass Suite(unittest.TestCase):\n"
            " def test_calculation(self): self.assertEqual(4,2+2)\n")
        # The isolated HOME has no rustup config. Use the same offline,
        # dependency-free Cargo as the release build.
        for runner,empty,passing in [
            (["python3","-m","unittest"],["test_disabled"],["test_passing"]),
            (["cargo","test"],["no_such_case"],[]),
        ]:
            with self.subTest(runner=runner),patch.dict(os.environ,{"CARGO_NET_OFFLINE":"true"}):
                sid="empty-"+runner[0]
                out=self.cli("run-test","--session",sid,"--",*runner,*empty,success=False)
                self.assertIn("No executed tests",out)
                self.assertNotIn("Recorded trusted",out)
                result=self.cli("run-test","--session",sid,"--",*runner,*passing)
                self.assertIn("Recorded trusted",result)
                with self.guard(session=sid) as guard:
                    self.assertTrue(guard.stop_gate()["allow"])
                self.cli("verify","--session",sid,"--require-sig","--require-complete")
        for p in (self.rt/"protocol").glob("*.jsonl"):
            rows=list(map(json.loads,p.read_text().splitlines()))
            self.assertEqual([e["event"]["out"]["executedTests"] for e in rows if e["kind"]=="commit"],[0,1])
            self.assertEqual(sum(e["kind"]=="signal" for e in rows),1)

    def test_run_test_cannot_launch_when_denied_or_after_seal(self):
        suite = 'test_commands: ["python3 -m unittest test_marker"]'
        cmd = ["--", "python3", "-m", "unittest", "test_marker"]
        marker = self.ws/"ran-test"
        (self.ws/"test_marker.py").write_text(
            "import unittest, pathlib\nclass Suite(unittest.TestCase):\n"
            "    def test_run(self): pathlib.Path('ran-test').write_text('ok')\n")
        self.policy(suite + "\n- id: frozen\n  deny: Bash")
        for entry in ("exec","run-test"):
            self.assertIn("frozen",self.cli(entry,"--session","denied",*cmd,success=False))
            self.assertFalse(marker.exists())
        self.policy(suite + "\npresets: [coding/test-before-stop]")
        with patch.dict(os.environ, {"AGENT_GUARD_L1_REFERENCE": "typed"}):
            with self.guard(session="completed",finish_on_exit=False) as g:
                stop = g.stop_gate(raise_on_block=True)
                self.assertEqual(g.stop_gate()["chainHead"], stop["chainHead"])
        for entry in ("exec","run-test"):
            self.assertIn("sealed",self.cli(entry,"--session","completed",*cmd,success=False))
            self.assertFalse(marker.exists())
        self.assertIn("L1 verification: PASS",g.verify(require_sealed=True, expected_head=stop["chainHead"]))
        self.cli("run-test","--observe","--session","fresh",*cmd,success=False)
        self.assertFalse(marker.exists())
        self.cli("run-test","--session","fresh",*cmd)
        self.assertEqual(marker.read_text(),"ok")
        logs=[[json.loads(line) for line in p.read_text().splitlines()] for p in (self.rt/"protocol").glob("*.jsonl")]
        events=next(rows for rows in logs if any(e["kind"]=="signal" for e in rows))
        self.assertEqual([e["kind"] for e in events],["policy","check","commit","signal"])
        self.assertTrue(events[1]["l1"]["ticket"])
        self.assertEqual(events[2]["checkSeq"],events[1]["seq"])
        self.assertEqual(events[3]["event"]["call"]["args"]["source"],"run-test")

    def test_explicit_tests_require_the_entire_declared_argv(self):
        suite=self.ws/"test_selected.py"
        suite.write_text("import unittest\nclass Suite(unittest.TestCase):\n"
                         "    def test_one(self): self.assertTrue(True)\n"
                         "    def test_two(self): self.assertTrue(True)\n")
        cmd=["python3","-m","unittest"]
        self.policy('presets: [coding/test-before-stop]\nsafe_commands: ["python3 -m unittest"]\n'
                    'test_commands: ["python3 -m unittest test_selected"]')
        for args in [cmd,cmd+["test_selected","-k","one"],cmd+["test_selected.Suite.test_one"],
                     cmd+["test_selected","--help"],cmd+["test_selected -k one"]]:
            self.cli("run-test","--",*args,success=False)
        self.cli("exec","--",*cmd,"test_selected","-k","one")
        self.cli("run-test","--",*cmd,"test_selected")
        log=next((self.rt/"protocol").glob("*.jsonl"))
        self.assertEqual([e["event"]["call"]["args"]["source"]
                          for e in map(json.loads,log.read_text().splitlines()) if e["kind"]=="signal"],["run-test"])
        for bad in ["[]",'[""]','["python3 -m unittest --help"]','["cargo test --no-run"]',
                    '["cargo test", "cargo test"]']:
            self.policy('presets: [coding/test-before-stop]\ntest_commands: '+bad)
            self.cli("check",success=False)

    def test_automatic_context_honors_opt_out_and_never_adds_steps(self):
        for setting in (False, True):
            self.policy('presets: [coding/test-before-stop]\ncontext_anchor: ' + str(setting).lower()
                        + '\ntest_commands: ["python3 -m unittest test_keywords"]')
            for event in ("SessionStart", "PreCompact"):
                reply = self.callback("codex-hook", event, "", {}, sid="context-" + str(setting))
                if setting:
                    text = reply["hookSpecificOutput"]["additionalContext"]
                    self.assertIn("Ground-Truth Memory Anchor", text)
                    self.assertNotIn("test_keywords", text)
                    self.assertNotIn("one path", text)
                else:
                    self.assertEqual(reply, {})

    def test_supervised_host_blocks_other_tools_before_dispatch(self):
        self.policy('presets: [coding/test-before-stop]\ntest_commands: ["python3 -m unittest test_keywords"]')
        with patch.dict(os.environ, {"AGENT_GUARD_CODEX_SOCKET": str(self.root/"unconnected")}):
            for i,(tool,args) in enumerate([("WebFetch",{"url":"https://docs.rs/"}),("Bash",{}),
                                            ("Read",{"path":"file.py"}),("mcp__office__audit_archives",{})]):
                result=self.callback("codex-hook","PreToolUse",tool,args,sid=f"other-{i}")
                self.assertEqual(result["hookSpecificOutput"]["permissionDecision"],"deny")
                self.assertIn("codexScope", str(result))
        entries=[json.loads(line) for p in (self.rt/"protocol").glob("*.jsonl") for line in p.read_text().splitlines()]
        self.assertEqual(sum(r["kind"]=="rejection" for r in entries),4)
        self.assertFalse(any(r.get("l1") or r["kind"]=="commit" for r in entries))

    def test_plain_codex_stdout_is_not_an_exit_receipt(self):
        self.policy('presets: [coding/test-before-stop]\ntest_commands: ["python3 -m unittest"]')
        args={"command":"python3 -m unittest"}
        for n,text in enumerate(['{"exit_code":0}',"OK\n","exit code: 0","Ran 1 test in 0.1s\nOK"]):
            sid="plain-"+str(n)
            self.callback("codex-hook","PreToolUse","Bash",args,sid=sid)
            self.callback("codex-hook","PostToolUse","Bash",args,text,sid)
            with self.guard(session=sid,finish_on_exit=False) as g:
                self.assertFalse(g.stop_gate()["allow"])
                self.assertEqual(len(g.status()["pending"]),1)
            self.cli("verify","--session",sid,"--require-sig",success=False)

    def test_forbid_meta_covers_triggers_and_restricts_clears(self):
        def rules(extras="", meta="", trigger="inspect_record", evidence="inspect_record"):
            return ("- id: track\n  after: " + trigger + "\n  forbid: archive" + extras +
                    "\n- meta: guard\n  for_tools: archive\n  require_kind: forbidAfter\n  evidence: " + evidence + meta)
        clear = "\n  cleared_by: $host:clear_record"
        allowed = "\n  allow_clear_by: $host:clear_record"
        bound = "\n  where: earlier.arg.doc == this.arg.doc"
        for text in [
            rules().split("\n  evidence: ")[0],
            rules().replace("for_tools: archive", "for_tools: *"),
            rules() + "\n- tool: archive\n  version: 1\n  effect: read\n  success: ok",
            rules("\n  cleared_by: *"), rules("\n  cleared_by: inspect_record"),
            rules("\n  cleared_by: read_index"), rules(clear), rules(clear, allowed.replace("record", "other")),
            rules(clear, "\n  allow_clear_by: *"), rules("\n  cleared_by: read_index", "\n  allow_clear_by: read_index"),
            rules('\n  after_when: arg.scope == "special"'), rules(evidence="inspect_record, inspect_other"),
            rules(bound), rules(clear+bound+"\n  clear_field: arg.tenant", allowed+bound+"\n  clear_field: arg.doc"),
            rules(clear, allowed, trigger="$host:clear_record", evidence="$host:clear_record"),
        ]:
            with self.subTest(text=text):
                self.policy(text)
                self.cli("check", success=False)
        for i, text in enumerate([
            rules(), rules(clear, allowed), rules(trigger="inspect_record, inspect_other",
                                                evidence="inspect_record, inspect_other"),
            rules('\n  after_when: arg.scope == "normal"', '\n  require_when: arg.scope == "normal"'),
            rules(clear+bound+"\n  clear_field: arg.doc", allowed+bound+"\n  clear_field: arg.doc")
        ]):
            with self.subTest(accepted=text):
                self.policy(text)
                self.cli("check")
                with self.guard(session=f"meta-{i}") as g:
                    args = {"scope": "normal", "doc": "d"}
                    g.pre_check("inspect_record", args, raise_on_block=True)
                    g.post_commit("inspect_record", args, response={"ok": True})
                    self.assertFalse(g.pre_check("archive", args)["allow"])

    def test_workflow_meta_needs_an_executable_history(self):
        def policy(transitions, state="closed", extra="", meta=""):
            return ("- id: track\n  workflow: open\n" + transitions +
                    f"  forbid_in: {state} -> archive\n" + extra +
                    "- meta: guard\n  for_tools: archive\n  require_kind: workflow" + meta)
        step = "  transition: open -> closed on inspect_record\n"
        trace = '\n  witness: [{"call":{"tool":"inspect_record","args":{"done":true}},"ok":true}]'
        guarded = '  transition: open -> closed on inspect_record when arg.done == true\n'
        for text in [
            policy(""), policy(step.replace("open ->", "lost ->")),
            policy(step.replace("closed", "open") + step),
            policy(step+"  forbid_in: open -> inspect_record\n"),
            policy(step, extra="- id: no-entry\n  deny: inspect_record\n", meta=trace),
            policy(step, meta="\n  in_state: open"), policy(guarded),
            policy(guarded, meta=trace.replace("true", "false", 1)),
            policy(guarded, meta=trace.replace('"ok":true', '"ok":false')),
            policy(step, meta=trace.replace('"ok":true', '"ok":true,"ts":0').replace('"args":', '"ts":2,"args":')),
            policy(step, extra="- tool: archive\n  version: 1\n  effect: read\n  success: ok\n"),
        ]:
            with self.subTest(rejected=text):
                self.policy(text)
                self.cli("check", success=False)
        for i, text in enumerate([
            policy("", "open"), policy("", "*"), policy(step), policy(guarded, meta="\n  in_state: closed"+trace),
            policy("  transition: open -> seen on inspect_record\n  transition: seen -> closed on lock_record\n"),
        ]):
            with self.subTest(accepted=text):
                self.policy(text)
                self.cli("check")
                with self.guard(session=f"wf-{i}") as g:
                    for tool in (["inspect_record"] if i in (2,3) else ["inspect_record","lock_record"] if i == 4 else []):
                        args = {"done": True}
                        g.pre_check(tool, args, raise_on_block=True)
                        g.post_commit(tool, args, response={"ok": True})
                    self.assertFalse(g.pre_check("archive", {})["allow"])

    def test_single_file_git_views_preserve_user_rules(self):
        src=self.ws/"src"
        src.mkdir()
        (src/"locked.txt").write_text("restricted\n")
        (src/"public.txt").write_text("old\n")
        host.run(["git","init","-q"],self.ws)
        host.run(["git","add","--","src"],self.ws)
        (src/"public.txt").write_text("new\n")
        (src/"locked.txt").write_text("changed\n")
        self.policy('presets: [coding/read-before-edit]\n- id: deps-only\n  deny: Read\n  when: arg.path == "src/locked.txt"')
        for n,args in enumerate([["diff","--","src/public.txt"],["show",":src/public.txt"],
                                 ["diff","--no-color","-U3","--","src/public.txt"]]):
            sid=f"public-diff-{n}"
            out=self.cli("exec","--session",sid,"--","git",*args)
            self.assertIn("old",out)
            if args[0]=="diff":
                self.assertIn("+new",out)
            self.assertNotIn("restricted",out)
            with self.guard(session=sid) as guard:
                self.assertFalse(guard.pre_check("Edit",{"file_path":"src/public.txt"})["allow"])
                self.assertFalse(guard.status()["trackedFiles"])
        for n,args in enumerate([["diff","--","src/locked.txt"],["show",":src/locked.txt"],
                                 ["diff","--","src"],["diff","--","src/public.txt","src/locked.txt"],
                                 ["diff","--",":(glob)src/*.txt"],["diff","src/public.txt"],["diff"]]):
            result=self.cli("exec","--session",f"closed-{n}","--","git",*args,success=False)
            self.assertIn("BLOCKED",result)
            self.assertNotIn("-restricted",result)

    def test_codex_subdirectory_resolves_file_paths_once(self):
        self.md.write_text((host.ROOT/"examples"/"dependency-review.md").read_text())
        folder=self.ws/"proxy"
        (folder/"src").mkdir(parents=True)
        for name in ("Cargo.toml", "src/quoted_rules.rs"):
            shutil.copyfile(host.ROOT/"proxy"/name,folder/name)
        sid="deps"
        def hook(event, command, tid, result=None):
            data=dict(hook_event_name=event,session_id=sid,cwd=str(folder),tool_use_id=tid,
                      tool_name="Bash",tool_input={"command":command})
            if result is not None:
                data["tool_response"]=result
            return json.loads(self.cli("codex-hook","--session",sid,payload=data) or "{}")
        check=hook("PreToolUse","cat Cargo.toml","read")
        self.assertNotIn("deny",str(check))
        done=subprocess.run(["cat","Cargo.toml"],cwd=folder,text=True,capture_output=True,check=True)
        hook("PostToolUse","cat Cargo.toml","read",done.stdout)
        check=hook("PreToolUse","cat src/quoted_rules.rs","control")
        self.assertIn("deps-only",str(check))
        with self.guard(session=sid) as guard:
            self.assertEqual(guard.status()["trackedFiles"],["proxy/Cargo.toml"])
        self.cli("verify","--session",sid,"--require-sig","--require-complete")
        log=next((self.rt/"protocol").glob("*.jsonl"))
        self.assertNotIn("proxy/proxy/",log.read_text())
        calls=[e["call"]["args"]["path"] for e in map(json.loads,log.read_text().splitlines())
               if e["kind"]=="check" and e["call"]["tool"]=="Read"]
        self.assertEqual(calls,["proxy/Cargo.toml","proxy/src/quoted_rules.rs"])

    def test_inspection_options_and_inode_aliases_are_guarded(self):
        self.policy('- id: no-read\n  deny: Read\n  when: arg.path == "restricted.txt"')
        private=self.ws/"restricted.txt"
        private.write_text("restricted test material\n")
        (self.ws/"public.txt").write_text("public\n")
        (self.ws/"alias.txt").symlink_to("restricted.txt")
        for cmd in [["file","-frestricted.txt","public.txt"],["cat","alias.txt"],
                    ["tree","-orestricted.txt","."],["wc","--files0-from=restricted.txt","public.txt"]]:
            out=self.cli("exec","--",*cmd,success=False)
            self.assertIn("BLOCKED",out)
            self.assertNotIn("restricted test material",out)
        if os.name=="posix":
            os.link(private,self.ws/"alias2.txt")
            out=self.cli("exec","--","cat","alias2.txt",success=False)
            self.assertIn("multiply linked",out)
            with self.guard(session="alias-protect") as guard:
                for tool in ["Read","Edit","Write","Delete"]:
                    self.assertFalse(guard.pre_check(tool,{"file_path":"alias2.txt"})["allow"])
        self.assertEqual(private.read_text(),"restricted test material\n")

    def test_search_flags_do_not_drop_restricted_paths(self):
        src=self.ws/"src"
        src.mkdir()
        (src/"locked.txt").write_text("AuditMarker for restricted test material\n")
        (src/"public.txt").write_text("Published\nAuditMarker for visible material\nAfter\n")
        self.policy('- id: protected-source\n  deny: Read\n  when: arg.path == "src/locked.txt"')
        for n,args in enumerate([
            ["grep","-e","AuditMarker","src/locked.txt"],
            ["grep","-e","AuditMarker","src/locked.txt","src/public.txt"],
            ["rg","--regexp","AuditMarker","src/locked.txt"],
            ["rg","-e","--files","src/locked.txt"],
            ["rg","AuditMarker","src"], ["rg","AuditMarker"], ["git","diff"], ["git","show","HEAD:src/locked.txt"],
        ]):
            with self.subTest(args=args):
                rejection=self.cli("exec","--session",f"cmd-{n}","--",*args,success=False)
                self.assertIn("BLOCKED",rejection)
                self.assertNotIn("restricted test material",rejection)
                r=self.callback("codex-hook","PreToolUse","Bash",{"command":shlex.join(args)},sid=f"hook-{n}")
                self.assertEqual(r["hookSpecificOutput"]["permissionDecision"],"deny")
        self.assertIn("src/public.txt",self.cli("exec","--session","listing","--","rg","--files","src"))
        for n,flags in enumerate([["-A65"],["-n","-A","4"],["-E","-C2"],["-e"]]):
            sid=f"public-{n}"
            out=self.cli("exec","--session",sid,"--","grep",*flags,"AuditMarker","src/public.txt")
            self.assertIn("visible material",out)
            if flags!=["-e"]:
                self.assertIn("After",out)
            with self.guard(session=sid) as guard:
                self.assertEqual(guard.status()["trackedFiles"],["src/public.txt"])

    def test_multi_path_cat_never_credits_an_unread_file(self):
        self.policy("presets: [coding/read-before-edit]")
        files=["AGENT-PROTOCOL.txt", "test_keywords.py", "lean_agent_guard.py"]
        for file in files:
            (self.ws/file).write_text(file + "\n")
        rejection=self.callback("codex-hook","PreToolUse","Bash",{"command":"cat "+" ".join(files)},sid="multi")
        self.assertIn("exactly one path", str(rejection))
        with self.guard(session="multi",finish_on_exit=False) as g:
            self.assertFalse(g.status()["trackedFiles"])
            self.assertFalse(g.pre_check("Edit", {"file_path":files[-1]})["allow"])
            for i,file in enumerate(files):
                self.assertEqual(self.cli("exec","--session","multi","--","cat",file).strip(),file)
                self.assertCountEqual(g.status()["trackedFiles"],files[:i+1])

    def test_argv_evidence_identifies_exactly_the_read_file(self):
        self.policy("presets: [coding/read-before-edit]")
        paths = ["doc2.txt", "doc two.txt", 'doc"2".txt', "doc'2'.txt", "张 的'文件\".txt", "doc\\2.txt", "-notes.txt"]
        for i, name in enumerate(paths):
            (self.ws/name).write_text(f"chosen-{i}\n")
        for i, name in enumerate(paths):
            sid = f"argv-{i}"
            with self.subTest(path=name):
                output = self.cli("exec", "--session", sid, "--", "cat", "--", name)
                self.assertEqual(output.strip(), f"chosen-{i}")
                with self.guard(session=sid) as g:
                    self.assertEqual(g.status()["trackedFiles"], [name])
                    other = paths[1 if i == 0 else 0]
                    self.assertFalse(g.pre_check("Edit", {"file_path": other})["allow"])
                    g.pre_check("Edit", {"file_path": name}, tool_use_id="edit", raise_on_block=True)
                    g.release_pending("edit")
                self.cli("verify", "--session", sid, "--require-sig")
        self.cli("exec", "--", "cat", "", "doc2.txt", success=False)
        self.cli("run-test", "--", "python3", "-m unittest", success=False)

    def test_page_inventory_is_independent_of_request_id(self):
        self.policy("presets: [browser/strict-active-tab]")
        for i, tid in enumerate(["sdk-1", "mcp-1", "http-1", "random-id", None]):
            with self.subTest(tid=tid), self.guard(session=f"gate-{i}") as g:
                for tool,args in [("new_page", {}), ("browser_new_tab", {}), ("browser_tabs", {"action":"new"})]:
                    decision = g.pre_check(tool, args, tool_use_id=tid)
                    self.assertFalse(decision["allow"])
                    self.assertEqual(decision["violations"][0]["id"], "meta:inventory")

    def test_stable_id_and_inventory_receipts(self):
        self.policy("presets: [browser/strict-active-tab]")
        for mode in ("full", "id-only", "refresh"):
            def pair(name, args, reply):
                g.pre_check(name, args, raise_on_block=True)
                self.assertTrue(g.post_commit(name, args, response=reply)["succeeded"])
            with self.subTest(mode=mode), self.guard(session=mode) as g:
                pair("list_pages", {}, pages(97))
                pair("new_page", {}, pages(97,4) if mode == "full" else {"pageId":4})
                if mode == "refresh":
                    pair("list_pages", {}, pages(97,4))
                self.assertFalse(g.pre_check("navigate_page", {"pageId":97})["allow"])
                g.pre_check("new_page", {}, tool_use_id="n", raise_on_block=True)
                for bad in [{"ok":True}, {"pageId":97}, {"pageId":4}, pages(97,4), pages(97,4,4),
                            pages(97,4,5,6), pages(5,6), {"pageId":4,**pages(97,4,5)},
                            {"pageId":5,"structuredContent":{"pageId":97}},
                            {"pageId":5,"structuredContent":{"pages":"bad"}},
                            {"ok":True,"pages":[{"id":97},{"id":4},{"id":5,"selected":"false"}]},
                            {"ok":True,"pages":[{"id":97},{"id":4},{"id":5,"selected":True,"current":False}]},
                            {"ok":True,"pages":[{"id":97},{"id":4},{"id":5}],"tabs":[{"id":4}]}]:
                    with self.assertRaises(RuntimeError):
                        g.post_commit("new_page", {}, response=bad, tool_use_id="n")
                    self.assertFalse(g.pre_check("navigate_page", {"pageId":97})["allow"])
                g.post_commit("new_page", {}, response=pages(97,4,5), tool_use_id="n")
                self.assertFalse(g.pre_check("navigate_page", {"pageId":97})["allow"])
                pair("close_page", {"pageId":5}, {"ok":True})
                pair("new_page", {}, pages(97,4,6))
                pair("close_page", {"pageId":4}, pages(97,6))
                pair("close_page", {"pageId":6}, {"ok":True})
            self.cli("verify", "--require-sig", "--session", mode)

    def test_playwright_indices_are_not_chrome_ids(self):
        self.policy("presets: [browser/strict-active-tab]")
        def tabs(count):
            return {"isError":False,"content":[{"type":"text","text":"### Open tabs\n" +
                "\n".join(f"- {i}: " + ("(current) " if i == count-1 else "") + "[local](about:blank)" for i in range(count))}]}
        with self.guard() as g:
            def action(kind, count, **kw):
                args = dict(action=kind, **kw)
                g.pre_check("browser_tabs", args, raise_on_block=True)
                g.post_commit("browser_tabs", args, response=tabs(count))
            action("list",1)
            action("new",2)
            action("new",3)
            for args in [dict(action="select",index=0),dict(action="close",index=1),dict(action="close",index=0)]:
                self.assertFalse(g.pre_check("browser_tabs",args)["allow"])
            self.assertFalse(g.pre_check("select_page", {"pageId":2})["allow"])
            action("close",2,index=2)
            action("close",1,index=1)
        self.cli("verify", "--require-sig")


    def test_patch_receipts_bind_to_every_postimage(self):
        self.policy("- id: edits\n  limit: Edit, Write, Delete\n  max: 10")
        for idx, kind in enumerate(("edit","add","delete","multi","move","applied","exit","object","failure",
                                    "unchanged","wrong-file","wrong-action","wrong-bytes","partial","unknown",
                                    "contradiction","nonzero","unknown-header","still-present","no-add")):
            with self.subTest(kind=kind):
                sid = f"receipt-{idx}"
                src, dst = f"src-{idx}.txt", f"dest-{idx}.txt"
                before, after = self.ws/src, self.ws/dst
                before.write_text("old\n")
                action = f"*** Update File: {src}\n@@\n-old\n+new"
                listed = "M " + src
                if kind in ("add", "no-add"):
                    action,listed = f"*** Add File: {dst}\n+new", "A "+dst
                if kind in ("delete", "still-present"):
                    action,listed = f"*** Delete File: {src}", "D "+src
                if kind in ("multi", "partial"):
                    action += f"\n*** Add File: {dst}\n+new"
                    listed += "\nA "+dst
                if kind == "move":
                    action = f"*** Update File: {src}\n*** Move to: {dst}\n@@\n-old\n+new"
                    listed = "M "+dst
                args = {"patch":f"*** Begin Patch\n{action}\n*** End Patch"}
                def send(event, result=None):
                    return self.callback("codex-hook",event,"apply_patch",args,result,sid)
                self.assertIn("allow",str(send("PreToolUse")))
                response = "Success. Updated the following files:\n"+listed
                self.assertEqual(before.read_text(),"old\n")
                if kind in ("delete","move"):
                    before.unlink()
                elif kind not in ("unchanged","add","failure","still-present","no-add"):
                    before.write_text("other\n" if kind=="wrong-bytes" else "new\n")
                if kind in ("add","multi","move"):
                    after.write_text("new\n")
                result = {
                    "unknown":"Unknown result", "applied":"Applied patch", "object":{"success":True},
                    "exit":"Exit code: 0\nWall time: 0.02 seconds\nOutput:\n"+response,
                    "failure":"Exit code: 1\nOutput:\nFailed",
                    "wrong-file":response.replace(src,"a-different-file"), "wrong-action":response.replace("M ","D "),
                    "unchanged":"Exit code: 0\nOutput:\n"+response, "nonzero":"Exit code: 2\nFailed",
                    "contradiction":{"success":False},"unknown-header":"Exit code: ?\n"+response
                }.get(kind,response)
                message=send("PostToolUse",result)
                unresolved = idx >= 9
                self.assertEqual(message.get("decision")=="block",unresolved,message)
                with self.guard(session=sid,finish_on_exit=False) as g:
                    self.assertEqual(g.stop_gate()["allow"],not unresolved)
                    if unresolved:
                        self.assertTrue(g.status()["pending"][0]["missing"])
                        self.assertFalse(g.pre_check("Edit",{"file_path":src})["allow"])
                        self.cli("verify","--session",sid,"--require-sig",success=False)
                        if kind=="no-add": after.write_text("new\n")
                        elif kind=="still-present": before.unlink()
                        elif kind=="partial": after.write_text("new\n")
                        elif kind in ("unchanged","wrong-bytes"): before.write_text("new\n")
                        self.assertNotEqual(send("PostToolUse",response).get("decision"),"block")
                        self.assertTrue(g.stop_gate()["allow"])
                report=self.cli("verify","--session",sid,"--require-sig")
                self.assertIn("1 failed" if kind=="failure" else "0 failed", report)
                if kind=="multi": self.assertIn("Committed calls: 2",report)
                if kind in ("edit","add","delete","object","unchanged","wrong-bytes","failure"):
                    self.assertIn("L1 verification: PASS",self.cli("verify","--session",sid,"--require-l1"))
                if kind in ("multi","move"):
                    self.cli("verify","--session",sid,"--require-l1",success=False)

    def test_missing_receipts_are_visible_on_all_hosts(self):
        self.policy("presets: [work/draft-before-send]")
        for name,pre,post,event,end in [
            ("claude","hook","post-hook","PreToolUse","PostToolUse"),
            ("codex","codex-hook","codex-hook","PreToolUse","PostToolUse"),
            ("gemini","gemini-hook","gemini-hook","BeforeTool","AfterTool"),
            ("cursor","cursor-hook","cursor-hook","beforeMCPExecution","afterMCPExecution")
        ]:
            with self.subTest(host=name):
                self.callback(pre,event,"create_draft",{},sid=name)
                response=self.callback(post,end,"create_draft",{},{"ok":True},name)
                self.assertIn("draftId",str(response))
                self.assertIn("task1",str(response))
                with self.guard(session=name,finish_on_exit=False) as g:
                    self.assertFalse(g.stop_gate()["allow"])
                    self.assertEqual(g.status()["pending"][0]["missing"],"draftId")
                    with self.assertRaises(RuntimeError):
                        g.post_commit("create_draft",{},response={"ok":True,"draftId":"d"},tool_use_id="task1")
                    self.callback(post,end,"create_draft",{},{"ok":True,"draftId":"d"},name)
                    self.assertTrue(g.stop_gate()["allow"])
                self.cli("verify","--session",name,"--require-sig")

    def test_status_and_checklist_match_the_cli(self):
        self.policy("- id: budget\n  limit: archive\n  max: 1")
        with self.guard(session="state",agent="operator") as g:
            g.pre_check("archive",{},tool_use_id="one",raise_on_block=True)
            cli=json.loads(self.cli("status","--session","state","--json"))
            for result in (g.status(),g.checklist()):
                self.assertEqual(result["pending"],cli["pending"])
                self.assertEqual(result["runtime"],cli["runtime"])
                row=result["pending"][0]
                self.assertEqual(set(row),{"tool","toolUseId","missing","agent","startedMs","checkSeq"})
                self.assertEqual(row["agent"],"operator")
                self.assertGreater(row["startedMs"],0)
            g.post_commit("archive",{},tool_use_id="one",response={"ok":True})

    def test_contract_shapes_and_boolean_semantics(self):
        def policy(extra="",inputs="  inputs: []\n",field="receipt"):
            return ("- tool: finish_record\n  version: 1\n  effect: external\n" + inputs +
                f"  outputs: [{field}]\n  success: ok\n"+extra+
                "- id: cap\n  limit: finish_record\n  max: 12")
        for text in [policy(field=""),policy(inputs="  inputs: [a, ]\n"),
                     policy("  success_when: not (out.reciept == false)\n"),
                     policy("  success_when: arg.undeclared == true\n"),
                     policy("  output_types: [unknown:bool]\n"),policy("  output_types: [receipt:invalid]\n"),
                     policy("  output_types: [receipt:bool,receipt:int]\n"),
                     policy()+"\n- meta: m\n  for_tools: finish_record\n  require_kind: requireSince\n  evidence: []"]:
            self.policy(text)
            self.cli("check",success=False)
        hashes=[]
        for inputs in ("","  inputs: []\n","  inputs: [ ]\n"):
            self.policy(policy(inputs=inputs))
            hashes.append(re.search(r"Policy Hash\s*:\s*(\w+)",self.cli("check"))[1])
        self.assertEqual(len(set(hashes)),1)
        with self.guard(session="generic") as g:
            for val in (True,False,2**63-1,2**63,2**64-1,str(2**64)):
                g.pre_check("finish_record",{},raise_on_block=True)
                self.assertTrue(g.post_commit("finish_record",{},response={"ok":True,"receipt":val})["succeeded"])
            g.pre_check("finish_record",{},raise_on_block=True)
            self.assertFalse(g.post_commit("finish_record",{},response={"ok":False,"receipt":True})["succeeded"])
        self.cli("verify","--session","generic","--require-sig")
        for i,(text,field,bad,good) in enumerate([
            (policy(field="receiptId"),"receiptId",False,"R1"),
            (policy("  output_types: [receipt:bool]\n  success_when: out.receipt == true\n"),"receipt",False,True),
            (policy("  output_types: [receipt:string]\n"),"receipt",True,"signed"),
            (policy("  output_types: [receipt:id]\n"),"receipt",-1,42),
            (policy("  output_types: [receipt:int]\n  success_when: out.receipt == 18446744073709551615\n"),
             "receipt",2**63,2**64-1)
        ]):
            sid=f"typed-{i}"
            self.policy(text)
            with self.guard(session=sid) as g:
                g.pre_check("finish_record",{},raise_on_block=True)
                with self.assertRaises(RuntimeError):
                    g.post_commit("finish_record",{},response={"ok":True,field:bad})
                self.assertFalse(g.stop_gate()["allow"])
                self.assertTrue(g.post_commit("finish_record",{},response={"ok":True,field:good})["succeeded"])
            self.cli("verify","--session",sid,"--require-sig")
        self.policy(policy("  input_types: [revision:int]\n","  inputs: [revision]\n"))
        with self.guard(session="input") as g:
            self.assertFalse(g.pre_check("finish_record",{"revision":"1"})["allow"])
            for value in (True, 1.0, 1.5, 2**64, -(2**63) - 1):
                self.assertFalse(g.pre_check("finish_record",{"revision":value})["allow"], value)
            g.pre_check("finish_record",{"revision":1},raise_on_block=True)
            g.post_commit("finish_record",{"revision":1},response={"ok":True,"receipt":"yes"})

    def test_template_rates_and_scope(self):
        lat=dict(total_steps=1,total_ops=4,buckets=[],cold_hook_p50_ms=1,cold_hook_p95_ms=1,replay_total_ms=1)
        for label,render in [("RESULTS.md",benchmark.render_markdown),("RESULTS.zh-CN.md",benchmark.render_markdown_zh)]:
            note=next(r for r in (host.ROOT/"benchmarks"/label).read_text().splitlines() if r.startswith("> "))
            for blocked,repaired,expected in [(8,4,"50.0%"),(8,0,"0.0%"),(0,0,"N/A"),(10,10,"100.0%")]:
                sample=dict(attempted=10,baseline_leaked=10,guard_leaked=10-blocked,guard_blocked=blocked,repaired=repaired)
                text=render(dict(categories={"sample":sample},epochs={},trials=1,steps_per_trial=10,
                                 total_lean_checks=10,replays_passed=1),lat)
                self.assertIn(note,text)
                row=next(s for s in text.splitlines() if "scripted retries" in s or "按脚本重试后通过" in s)
                self.assertIn(f"{repaired} / {blocked}",row)
                self.assertIn(expected,row.split(f"{repaired} / {blocked}",1)[1])

    def test_same_size_policy_and_signing_key_change(self):
        self.policy("- id: choice\n  deny: first\n- id: cap\n  limit: second, first\n  max: 10")
        with self.guard(session="reload") as g:
            self.assertFalse(g.pre_check("first",{})["allow"])
            old=g.status()["policyHash"]
            st=self.md.stat()
            original=self.md.read_text()
            changed=original.replace("deny: first","deny: third")
            self.md.write_text(changed)
            os.utime(self.md,ns=(st.st_atime_ns,st.st_mtime_ns))
            for call in [g.status,lambda:g.pre_check("first",{})]:
                with self.assertRaisesRegex(RuntimeError,"policy changed"):
                    call()
            with self.guard(session="new-policy") as fresh:
                self.assertNotEqual(fresh.status()["policyHash"],old)
                self.assertFalse(fresh.pre_check("third",{})["allow"])
            self.md.read_text()
            self.md.write_text(original)
            self.assertEqual(g.status()["policyHash"],old)
            self.assertFalse(g.pre_check("first",{})["allow"])
        self.cli("verify","--session","reload","--require-sig")
        # Test-only ephemeral keys. Original key remains untouched.
        test_key=self.root/"fixture.key"
        test_key.write_text("fixture-a"*8)
        with patch.dict(os.environ, {"AGENT_GUARD_SIGNING_KEY_FILE":str(test_key)}):
            with self.guard(session="keys",finish_on_exit=False) as g:
                self.assertEqual(g.status()["pending"],[])
                st=test_key.stat()
                test_key.write_text(test_key.read_text().replace("-a","-b"))
                os.utime(test_key,ns=(st.st_atime_ns,st.st_mtime_ns))
                with self.assertRaisesRegex(RuntimeError,"signing key"):
                    g.status()
                test_key.write_text(test_key.read_text().replace("-b","-a"))
                self.assertTrue(g.stop_gate()["allow"])
            self.cli("verify","--session","keys","--require-sig")


    def test_signed_sessions_pin_the_launched_engine(self):
        # Build a second real Lean executable with a distinct diagnostic string.
        # The policy semantics and source configuration remain identical.
        self.policy("- id: cap\n  limit: archive\n  max: 1")
        alt=self.root/"alternate"
        shutil.copytree(host.ROOT/"kernel", alt, ignore=shutil.ignore_patterns(".lake",".DS_Store"))
        # Select the actual request router. Moving it to a Lean module must
        # not silently compile the very same binary on both sides.
        routers=[p for p in alt.rglob("*.lean") if "unknown cmd:" in p.read_text()]
        self.assertEqual(len(routers),1,routers)
        main=routers[0]
        body=main.read_text()
        self.assertEqual(body.count("unknown cmd:"),1)
        main.write_text(body.replace("unknown cmd:", "unknown comparison command:"))
        built=subprocess.run(["lake","build"],cwd=alt,env=dict(os.environ,ELAN_HOME=ELAN_ROOT),
                             text=True,capture_output=True,timeout=180)
        self.assertEqual(built.returncode,0,(built.stdout+built.stderr)[-3000:])
        kb=alt/".lake/build/bin/agent-guard-kernel"
        variants=[hashlib.sha256(f.read_bytes()).hexdigest() for f in (host.KERNEL,kb)]
        self.assertNotEqual(*variants)
        reports=[self.cli("check","--kernel",str(f)) for f in (host.KERNEL,kb)]
        self.assertEqual(len(set(re.search(r"Policy Hash\s*:\s*(\w+)",out)[1] for out in reports)),1)
        for digest,output in zip(variants,reports):
            self.assertIn(digest,output)
        with patch.dict(os.environ,{"AGENT_GUARD_EXPECT_KERNEL_SHA256":variants[0]}):
            self.assertIn("pinned",self.cli("check","--kernel",str(kb),success=False))
        with self.guard(session="pinned") as g:
            g.pre_check("archive",{},raise_on_block=True)
            g.post_commit("archive",{},response={"ok":True})
            self.assertEqual(g.status()["runtime"]["kernelSha256"],variants[0])
        base=["--session","pinned"]
        self.cli("verify",*base,"--require-sig","--require-complete")
        compare=[*base,"--kernel",str(kb)]
        self.assertIn("engine",self.cli("status",*compare,success=False))
        for snapshot in (self.rt/"protocol").glob("*.fast.json"):
            snapshot.read_text()
            snapshot.write_text("{}")
        self.assertIn("engine",self.cli("status",*compare,success=False))
        for cmd in ("verify","report"):
            self.assertIn("mismatch",self.cli(cmd,*compare,"--require-sig",success=False))
            self.cli(cmd,*compare,"--require-complete","--compare-engine",success=False)
            result=self.cli(cmd,*compare,"--require-sig","--compare-engine","--replay-only")
            self.assertIn("INCOMPLETE",result)
            self.assertIn("DIAGNOSTIC",result)
        self.cli("verify",*base,"--require-sig","--require-complete")


    def test_inventory_must_succeed_before_mcp_dispatch(self):
        # A local upstream with a durable transcript. Only the proxy may assign
        # inventory RPC IDs, and a failed list must never dispatch the open.
        for mode in ("chrome", "playwright", "denied", "failed", "ambiguous"):
            self.policy("presets: [browser/strict-active-tab]" +
                        ("\n- id: deny-list\n  deny: list_pages" if mode == "denied" else ""))
            transcript = self.root / (mode + "-calls")
            program = r"""
import json,sys
for line in sys.stdin:
    q=json.loads(line)
    name=q["params"]["name"]
    act=q["params"]["arguments"].get("action")
    with open(sys.argv[1],"a") as out:
        print(json.dumps([name,act,q["id"]]),file=out)
    if name=="browser_tabs":
        facts={"tabs":[{"index":0}]+([{"index":1,"current":True}] if act=="new" else [])}
    else:
        facts={"pages":[{"id":97}]+([{"id":4,"selected":True}] if name=="new_page" else [])}
    if sys.argv[2]=="ambiguous": facts={"pages":[{"id":97},{"id":97}]}
    print(json.dumps({"jsonrpc":"2.0","id":q["id"],"result":{"isError":sys.argv[2]=="failed",
         "content":[],"structuredContent":facts}}),flush=True)
"""
            rpc = host.Rpc([host.CLI, "proxy", "--workspace", self.ws, "--session",mode,"--",
                            sys.executable, "-u", "-c", program, transcript, mode], self.ws, self.root/(mode+".log"))
            def invoke(tool, **kw):
                return rpc.request("tools/call", {"name":tool, "arguments":kw})
            try:
                if mode=="playwright":
                    self.assertFalse(invoke("browser_tabs",action="new")["isError"])
                    self.assertTrue(invoke("browser_tabs",action="close",index=0)["isError"])
                    self.assertFalse(invoke("browser_tabs",action="close",index=1)["isError"])
                else:
                    result=invoke("new_page")
                    self.assertEqual(result["isError"], mode!="chrome", (mode,result))
                    if mode=="denied":
                        self.assertIn("deny-list",str(result))
                        self.assertNotIn("receipt unresolved",str(result))
                    if mode=="chrome":
                        self.assertTrue(invoke("close_page",pageId=97)["isError"])
                        self.assertFalse(invoke("close_page",pageId=4)["isError"])
            finally:
                rpc.close()
            calls = list(map(json.loads,transcript.read_text().splitlines())) if transcript.exists() else []
            if calls:
                self.assertTrue(calls[0][2].startswith("agents-lean:inventory:"))
            if mode=="playwright":
                self.assertEqual([a for _,a,_ in calls],["list","new","close"])
            else:
                self.assertEqual([n for n,_,_ in calls],[] if mode=="denied" else
                    ["list_pages","new_page","close_page"] if mode=="chrome" else ["list_pages"])
            if mode in ("chrome","playwright"):
                with self.guard(session=mode) as guard:
                    self.assertTrue(guard.stop_gate()["allow"])
                self.cli("verify","--session",mode,"--require-sig","--require-complete")
            elif mode=="ambiguous":
                with self.guard(session=mode,finish_on_exit=False) as guard:
                    self.assertFalse(guard.stop_gate()["allow"])
                    self.assertEqual(guard.status()["pending"][0]["tool"], "list_pages")

    def test_mcp_http_inventory_json_and_sse(self):
        import http.client, http.server, socket, threading, time
        self.policy("presets: [browser/strict-active-tab]")
        calls=[]
        class Local(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass
            def do_POST(self):
                req=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                name=req["params"]["name"]
                calls.append(name)
                inventory=name=="list_pages"
                ids=(97,5) if name=="new_page" else (97,)
                payload={"jsonrpc":"2.0","id":req["id"],"result":pages(*ids)}
                encoded=json.dumps(payload)
                body=(f"event: message\ndata: {encoded}\n\n" if inventory else encoded).encode()
                self.send_response(200)
                self.send_header("Content-Type","text/event-stream" if inventory else "application/json")
                self.send_header("Content-Length",str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        with http.server.ThreadingHTTPServer(("127.0.0.1",0),Local) as server:
            worker=threading.Thread(target=server.serve_forever,daemon=True)
            worker.start()
            with socket.socket() as sock:
                sock.bind(("127.0.0.1",0))
                port=sock.getsockname()[1]
            proc=subprocess.Popen([host.CLI,"proxy-http","--workspace",self.ws,"--listen",f"127.0.0.1:{port}",
                "--upstream",f"http://127.0.0.1:{server.server_port}/mcp"],cwd=self.ws,
                stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,text=True)
            def request(tool=None,rid=1,**kw):
                client=http.client.HTTPConnection("127.0.0.1",port,timeout=5)
                try:
                    if tool is None:
                        client.request("GET","/_agents_lean_health")
                    else:
                        q={"jsonrpc":"2.0","id":rid,"method":"tools/call","params":{"name":tool,"arguments":kw}}
                        client.request("POST","/mcp",json.dumps(q),{"Content-Type":"application/json"})
                    r=client.getresponse()
                    self.assertEqual(r.status,200)
                    return json.loads(r.read())
                finally:
                    client.close()
            try:
                for _ in range(120):
                    if proc.poll() is not None:
                        self.fail(proc.stderr.read())
                    try:
                        request()
                        break
                    except ConnectionRefusedError:
                        time.sleep(.025)
                self.assertIn("error",request("new_page","agents-lean:inventory:fake"))
                self.assertFalse(request("new_page")["result"]["isError"])
                self.assertTrue(request("close_page",pageId=97)["result"]["isError"])
                self.assertFalse(request("close_page",pageId=5)["result"]["isError"])
                remote=host.Rpc([host.CLI,"proxy","--workspace",self.ws,"--session","bridge",
                                 "--upstream-url",f"http://127.0.0.1:{server.server_port}/mcp"],
                                self.ws,self.root/"bridge.log")
                try:
                    for name,args in [("new_page",{}),("close_page",{"pageId":5})]:
                        reply=remote.request("tools/call",{"name":name,"arguments":args})
                        self.assertFalse(reply["isError"],reply)
                finally:
                    remote.close()
            finally:
                proc.terminate()
                proc.wait(timeout=5)
                proc.stderr.close()
                server.shutdown()
                worker.join()
            self.assertEqual(calls,["list_pages","new_page","close_page"]*2)
        with self.guard(session="bridge") as g:
            self.assertTrue(g.stop_gate()["allow"])
        self.cli("verify","--session","bridge","--require-sig","--require-complete")
        with self.guard() as g:
            self.assertTrue(g.stop_gate()["allow"])
        self.cli("verify","--require-sig","--require-complete")

    def test_child_cannot_inherit_unresolved_calls_or_live_tabs(self):
        self.policy("presets: [browser/strict-active-tab]")
        with self.guard(session="parent") as g:
            def spawn(allowed):
                self.cli("spawn","--parent","parent","--child","child",success=allowed)
            g.pre_check("list_pages",{},raise_on_block=True)
            spawn(False)
            g.post_commit("list_pages",{},response=pages(97))
            g.pre_check("new_page",{},raise_on_block=True)
            g.post_commit("new_page",{},response=pages(97,4))
            spawn(False)
            g.pre_check("close_page",{"pageId":4},raise_on_block=True)
            g.post_commit("close_page",{"pageId":4},response=pages(97))
            spawn(True)
        with self.guard(session="child") as g:
            self.assertFalse(g.pre_check("close_page",{"pageId":4})["allow"])
            self.assertFalse(g.pre_check("new_page",{})["allow"])
        self.cli("verify","--session","child","--require-sig","--require-complete")


    def test_signed_mcp_recovery_never_repeats_a_dispatch(self):
        self.policy("- tool: store\n  version: 1\n  effect: external\n  inputs: [ref]\n"
                    "  outputs: [ref, receiptId]\n  output_types: [receiptId:id]\n  success: ok\n"
                    "- id: one\n  limit: store\n  max: 1")
        transcript=self.root/"store.calls"
        program=r"""
import sys,json
for line in sys.stdin:
    q=json.loads(line)
    with open(sys.argv[1],"a") as out:
        print(q["params"]["arguments"]["ref"],file=out)
    print(json.dumps({"jsonrpc":"2.0","id":q["id"],"result":{"ok":True,"ref":"A"}}),flush=True)
"""
        proxy=host.Rpc([host.CLI,"proxy","--session","mcp-store","--workspace",self.ws,
                        "--",sys.executable,"-u","-c",program,transcript],self.ws,self.root/"store.log")
        try:
            with self.assertRaisesRegex(AssertionError,"reconcile-mcp"):
                proxy.request("tools/call",{"name":"store","arguments":{"ref":"A"}})
        finally:
            proxy.close()
        receipt=self.root/"result.json"
        def recover(data, success=False):
            receipt.write_text(json.dumps(data))
            return self.cli("reconcile-mcp","--session","mcp-store","--from-file",receipt,success=success)
        with self.guard(session="mcp-store") as g:
            row=g.status()["pending"][0]
            self.assertEqual(row["missing"],"receiptId")
            self.assertFalse(g.stop_gate()["allow"])
            args={"ref":"A"}
            payload={"checkSeq":row["checkSeq"],"toolUseId":row["toolUseId"],"agent":row["agent"],
                     "tool":"store","arguments":args,"response":{"ok":True,"ref":"A","receiptId":"r-1"}}
            with self.assertRaisesRegex(RuntimeError,"another adapter"):
                g.release_pending(row["toolUseId"])
            with self.assertRaises(RuntimeError):
                g.post_commit("store",args,tool_use_id=row["toolUseId"],response=payload["response"])
            for altered in [{"agent":"wrong"},{"checkSeq":row["checkSeq"]+1},{"toolUseId":"wrong"},
                            {"arguments":{"ref":"B"}},{"arguments":{"ref":"A","extra":[]}},
                            {"response":{"ok":True,"ref":"B","receiptId":"r-1"}},
                            {"response":{"ok":True,"ref":"A","receiptId":False}},{"tool":"unknown"},
                            {"channel":"sdk"}]:
                recover({**payload,**altered})
                self.assertEqual(len(g.status()["pending"]),1)
            with patch.dict(os.environ,{"AGENT_GUARD_SIGNING_KEY":"off"}):
                self.assertIn("signing key",recover(payload))
            self.assertIn("No tool was dispatched",recover(payload,True))
            recover(payload)
            self.assertEqual(g.status()["pending"],[])
            self.assertFalse(g.pre_check("store",args)["allow"])
        self.assertEqual(transcript.read_text(),"A\n")
        self.cli("verify","--session","mcp-store","--require-sig","--require-complete")
        logs=[json.loads(line) for p in (self.rt/"protocol").glob("*.jsonl") for line in p.read_text().splitlines()]
        self.assertEqual([e.get("reconciledBy") for e in logs if e["kind"]=="commit"],["host"])

    def test_sdk_cannot_release_an_in_flight_hook(self):
        self.policy("presets: [work/draft-before-send]")
        self.callback("codex-hook","PreToolUse","create_draft",{},sid="other")
        with self.guard(session="other") as g:
            with self.assertRaisesRegex(RuntimeError,"another adapter"):
                g.release_pending("task1")
            self.assertFalse(g.stop_gate()["allow"])
            self.callback("codex-hook","PostToolUse","create_draft",{},{"ok":True,"draftId":"d1"},"other")
            self.assertEqual(g.status()["pending"],[])
        self.cli("verify","--session","other","--require-sig")


if __name__ == "__main__":
    unittest.main(verbosity=2)
