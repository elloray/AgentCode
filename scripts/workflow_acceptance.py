#!/usr/bin/env python3
"""Local acceptance with real files, SQLite, isolated host hooks and optional Chrome.
Run after scripts/build.sh. No global installation, external email or payment.
"""
import http.client
import http.server
import socket
import threading
import json
import os
import pathlib
import re
from rpc_client import Rpc
import shlex
import shutil
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time
import unittest
from email.message import EmailMessage
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
CLI = ROOT / "proxy/target/release/agent-guard-proxy"
KERNEL = ROOT / "kernel/.lake/build/bin/agent-guard-kernel"
sys.path.insert(0, str(ROOT / "sdk/python"))
from lean_agent_guard import AgentsLean, ProtocolBlockedError

CHROME = os.environ.get("CHROME_MCP_JS")
CODEX = os.environ.get("CODEX_BIN")
METRICS = {}


def run(args, cwd, payload=None, success=True, **kwargs):
    res = subprocess.run(args, cwd=cwd, text=True, capture_output=True, timeout=60,
                         input=None if payload is None else json.dumps(payload) + "\n", **kwargs)
    if (res.returncode == 0) != success:
        raise AssertionError(f"{args} returned {res.returncode}\n{res.stdout[-2400:]}\n{res.stderr[-1500:]}")
    return res.stdout + res.stderr if not success else res.stdout


def timed(name, start, **extra):
    METRICS[name] = dict(elapsed_ms=round((time.perf_counter() - start) * 1000, 2), **extra)


class Workflow(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="al-")
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name).resolve()
        self.ws = self.root / "Ada's Project 文件"
        self.ws.mkdir()
        self.md = self.ws / "AGENTS.md"
        self.rt = self.root / "runtime"
        home = self.root / "home"
        home.mkdir()
        env = patch.dict(os.environ, {
            "AGENT_GUARD_HOME": str(self.rt), "AGENT_GUARD_USER_HOME": str(home),
            "AGENT_GUARD_KERNEL": str(KERNEL), "AGENT_GUARD_PROXY": str(CLI),
            "AGENT_GUARD_NO_USER_MCP": "1", "AGENT_GUARD_SIMULATION": "0",
            "HOME": str(home), "CODEX_HOME": str(home / ".codex"), "CI": "1",
            "CHROME_DEVTOOLS_MCP_NO_USAGE_STATISTICS": "1",
            "CHROME_DEVTOOLS_MCP_NO_UPDATE_CHECKS": "1",
        })
        env.start()
        self.addCleanup(env.stop)
        for k in list(os.environ):
            if k.startswith(("CODEX_", "OPENAI_", "ANTHROPIC_")) and k not in ("CODEX_HOME", "CODEX_BIN"):
                os.environ.pop(k)
        for k in ("AGENT_GUARD_SESSION", "AGENT_GUARD_SIGNING_KEY_FILE", "AGENT_GUARD_SIGNING_KEY",
                  "CODEX_THREAD_ID", "OPENAI_API_KEY", "CODEX_API_KEY"):
            os.environ.pop(k, None)
        self.cli("keygen")

    def cli(self, op, *args, **kw):
        return run([CLI, op, "--workspace", self.ws, *args], self.ws, **kw)

    def guard(self, **kw):
        return AgentsLean(workspace=self.ws, **kw)

    def policy(self, body):
        self.md.write_text("```agent-protocol\n" + body + "\n```\n")

    def hook(self, event, tool="", args=None, tid=None, result=None, session="thread-one"):
        command = json.loads((self.ws / ".codex/hooks.json").read_text())["hooks"][event][0]["hooks"][0]["command"]
        payload = dict(hook_event_name=event, session_id=session, cwd=str(self.ws),
                       tool_name=tool, tool_input=args or {}, tool_use_id=tid)
        if result is not None:
            payload["tool_response"] = result
        data = run(["/bin/sh", "-c", command], self.ws, payload=payload)
        return json.loads(data.strip() or "{}")

    def pre(self, tool, args, tid, allow):
        event = self.hook("PreToolUse", tool, args, tid)
        decision = event.get("hookSpecificOutput", {}).get("permissionDecision")
        self.assertIn(decision, ["allow", None] if allow else ["deny"], event)

    def post(self, tool, args, tid, result):
        output = self.hook("PostToolUse", tool, args, tid, result)
        self.assertNotEqual(output.get("decision"), "block", output)

    def test_config(self):
        for text in ("", "prompt only", "```agent-guard\nmax_steps: 1\n```\n",
                     "```agent-protocol\ncontext_anchor: true\n```",
                     "```agent-protocol\n- id: x\n  deny: a\n  deny: b\n```",
                     "```agent-protocol\npresets: [undefined]\n```",
                     "```agent-protocol\n- id: x\n  deny: a\n```\n```agent-guard\n```"):
            if text:
                self.md.write_text(text)
                self.cli("setup", "--write", success=False)
                self.assertEqual(self.md.read_text(), text)
                self.assertFalse((self.ws / ".codex/hooks.json").exists())
            self.cli("check", success=False)
            self.cli("doctor", success=False)
            self.cli("exec", "--", "node", "--version", success=False)
            self.cli("proxy", "--", "false", success=False)
            for hook in ("hook", "codex-hook"):
                output = self.cli(hook, payload={"hook_event_name":"PreToolUse", "tool_name":"Edit",
                                                  "tool_input":{"path":"doc.txt"}})
                self.assertIn("deny", output)
            reply = self.cli("protocol-serve", payload={"cmd":"preCheck", "tool":"Edit","args":{"path":"x"}})
            self.assertFalse(json.loads(reply)["ok"])
        self.assertIn("line 4", self._bad("- id: collision\n  deny: archive\n  deny: finalize"))
        for bad in ["mode: enforce\nmode: observe", "alias: a -> b\nalias: a -> c",
                    "- id: check\n  before: A\n  require: B\n  consume_once: yes",
                    "- id: x\n  deny: []", "- id: x\n  deny: *\n  unknown: true",
                    "- extract: tool\n  out: id\n  json_path: id\n  key_value: id"]:
            self._bad(bad + "\n- id: valid\n  deny: Z")
        for readme in ["README.md","README.zh-CN.md","docs/manual.md","docs/manual.zh-CN.md",
                       "AGENT-PROTOCOL.md","examples/AGENTS.protocol.md","examples/AGENTS.protocol.zh-CN.md"]:
            md = (ROOT / readme).read_text()
            blocks = re.findall(r"^```agent-protocol\n(.*?)^```$", md, flags=re.M|re.S)
            self.assertTrue(blocks)
            for body in blocks:
                self.policy(body)
                self.cli("check")
        self.policy('- id: x\n  deny: publish\n  when: arg.topic == "文档 #1" # ignored')
        self.cli("check")

    def _bad(self, text):
        self.policy(text)
        return self.cli("check", success=False)

    def test_coding(self):
        (self.ws / ".codex").mkdir()
        path = self.ws / "doc.txt"
        path.write_text("draft\n")
        (self.ws / "test_doc.py").write_text(
            "import unittest, pathlib\nclass Doc(unittest.TestCase):\n"
            "    def test_body(self): self.assertEqual(pathlib.Path('doc.txt').read_text(), 'final\\n')\n")
        start = time.perf_counter()
        self.cli("setup", "--write")
        self.cli("setup", "--write")
        self.assertIn("UNCONFIRMED", self.cli("doctor"))
        timed("setup", start)
        run(["git", "init", "-q"], self.ws)
        self.hook("SessionStart")
        args = {"patch": "*** Begin Patch\n*** Update File: doc.txt\n@@\n-draft\n+final\n*** End Patch"}
        self.pre("apply_patch",args,"blind",False)
        self.pre("exec_command",{"cmd":"python3 -c 'print(1)'"},"outer",False)
        # strict-pack includes per-file secret taint. Only summary views
        # can skip an individual file check. Keep the negative case explicit.
        self.pre("exec_command",{"cmd":"git diff"},"implicit-files",False)
        start = time.perf_counter()
        latencies = []
        for i, cmd in enumerate(["pwd", "ls", "cat doc.txt", "head doc.txt", "tail doc.txt",
                                 "wc doc.txt", "stat doc.txt", "git status --short", "git diff --stat", "rg draft doc.txt",
                                 "node --version", "python3 -m unittest test_doc"]):
            t = time.perf_counter()
            self.pre("exec_command", {"cmd":cmd}, str(i), True)
            result = subprocess.run(shlex.split(cmd), cwd=self.ws, text=True, capture_output=True)
            self.assertEqual(result.returncode == 0, not cmd.startswith("python3"))
            self.post("exec_command", {"cmd":cmd}, str(i), {"exit_code":result.returncode, "stdout":result.stdout})
            latencies.append((time.perf_counter()-t)*1000)
        self.pre("apply_patch", args, "write", True)
        self.assertEqual(self.hook("Stop").get("decision"),"block")
        path.write_text("final\n")
        self.post("apply_patch", args, "write", {"success":True})
        self.assertIn("PENDING_OBLIGATION", json.dumps(self.hook("PreCompact")))
        self.assertEqual(self.hook("Stop").get("decision"),"block")
        self.cli("run-test","--","true",success=False)
        self.cli("signal","test_pass",success=False)
        self.cli("run-test","--","python3","-m","unittest","--help",success=False)
        self.assertIn("INCOMPLETE", self.cli("verify","--require-sig",success=False))
        with self.guard(finish_on_exit=False) as g:
            self.assertFalse(g.stop_gate()["allow"])
        self.cli("run-test","--","python3","-m","unittest","test_doc")
        self.assertNotEqual(self.hook("Stop").get("decision"),"block")
        verified=self.cli("verify","--require-sig")
        self.assertIn("outer_rejections=1",verified)
        self.assertIn("COMPLETE (pending=0",verified)
        self.assertEqual(len(list((self.rt/"protocol").glob("*.jsonl"))),1)
        timed("coding",start,commands=len(latencies), median_command_ms=round(statistics.median(latencies),2),
              user_session_flags=0,unexpected_blocks=0)
        self.hook("SessionStart",session="thread-two")
        self.hook("SessionStart",session="thread-three")
        self.assertIn("Multiple IDE",self.cli("run-test","--","python3","-m","unittest","test_doc",success=False))

    def test_verified_test_provenance(self):
        (self.ws / ".codex").mkdir()
        self.cli("setup","--write")
        self.hook("SessionStart")
        args={"cmd":"python3 -m unittest test_doc"}
        self.assertIn("block",str(self.hook("PostToolUse","exec_command",args,"fabricated",{"exit_code":0})))
        self.pre("exec_command",args,"ambiguous",True)
        self.post("exec_command",args,"ambiguous",{"success":True})
        log=next((self.rt/"protocol").glob("*.jsonl"))
        self.assertNotIn("$host:test_pass",json.dumps([e["event"] for e in map(json.loads,log.read_text().splitlines()) if e["kind"]=="signal"]))
        self.pre("exec_command",args,"actual",True)
        self.post("exec_command",args,"actual",{"exit_code":0})
        self.assertEqual(sum(e["kind"]=="signal" and e["event"]["call"]["tool"]=="$host:test_pass"
                             for e in map(json.loads,log.read_text().splitlines())),1)
        # Another task event arriving during a real test must invalidate the result.
        (self.ws / "test_doc.py").write_text(
            "import pathlib,time,unittest\nclass Doc(unittest.TestCase):\n"
            "    def test_case(self):\n"
            "        pathlib.Path('started').touch()\n"
            "        for _ in range(100):\n"
            "            if pathlib.Path('done').exists():return\n"
            "            time.sleep(.025)\n"
            "        self.fail('synchronization timeout')\n")
        runner=subprocess.Popen([CLI,"run-test","--","python3","-m","unittest","test_doc"],cwd=self.ws,
                                stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        for _ in range(150):
            if (self.ws/"started").exists() or runner.poll() is not None:break
            time.sleep(.01)
        # A running suite now owns a dispatch. An unrelated host signal is
        # rejected and even an intervening refused Stop invalidates its credit.
        self.assertTrue((self.ws/"started").is_file())
        self.assertIn("unresolved", self.cli("signal","changed",success=False))
        self.assertEqual(self.hook("Stop").get("decision"),"block")
        (self.ws/"done").touch()
        stdout, stderr=runner.communicate(timeout=6)
        self.assertNotEqual(runner.returncode,0,stdout)
        self.assertIn("Session changed during tests",stderr)
        self.assertNotEqual(self.hook("Stop").get("decision"),"block")
        self.cli("verify","--require-sig")

    def test_draft_and_diff(self):
        for prompt in ("合同归档前必须由两位不同的负责人分别复核同一版本，且双方不得为起草人。",
                       "调用 archive_contract 前必须先调用 review_contract；两次复核必须来自不同的负责人，核对同一份版本，起草人不得复核。",
                       "禁止调用 archive 并且需要分级授权", "未知规定"):
            self.assertIn("UNMAPPED", self.cli("draft",prompt,"--out","AGENTS.md",success=False))
            self.assertFalse(self.md.exists())
        self.cli("draft","调用 deploy_k8s 前必须先调用 helm_diff，禁止调用 slack_*，浏览器必须新开页面并在结束前关闭",
                 "--out","AGENTS.md")
        self.assertEqual(self.cli("check").count("examples checked"),4)
        pairs = [
            ("deny: archive, finalize","deny: archive"),
            ("deny: archive","deny: archive\n  when: arg.admin == false"),
            ("limit: spend\n  max: 10","limit: spend\n  max: 10\n  mode: total per person"),
            ("before: zip\n  require: review","before: zip\n  require: different"),
            ("obligate: open\n  fulfill: close","obligate: open\n  fulfill: exit"),
            ("workflow: new\n  forbid_in: new -> send","workflow: new\n  forbid_in: new -> other"),
            ("deny: archive\nalias: a -> archive","deny: archive\nalias: a -> other"),
            ("deny: archive\n- extract: review\n  out: doc\n  json_path: a",
             "deny: archive\n- extract: review\n  out: doc\n  json_path: b")]
        for base, head in pairs:
            self.policy("- id: r\n  "+base)
            shutil.copyfile(self.md,self.ws/"base.md")
            self.policy("- id: r\n  "+head)
            self.assertRegex(self.cli("policy-diff","--base","base.md","--head","AGENTS.md",success=False),
                             "REVIEW|REGRESSION")
        self.policy("- id: r\n  deny: archive, finalize")
        self.cli("policy-diff","--base","AGENTS.md","--head","AGENTS.md")

    def test_meta(self):
        valid=(ROOT/"examples/review-policy.md").read_text()
        self.md.write_text(valid)
        self.cli("check")
        for before, after in (("facts: [contractId", "facts: [nonexistent, contractId"),
                              ("consume_once: true","consume_once: false"),
                              ("valid_for_secs: 300","valid_for_secs: 301"),
                              ("require: $host:reviewed","require: $host:reviewed, fake"),
                              ("before: archive_contract","before: archive_contract\n  when: arg.preview == false"),
                              (" and earlier.arg.version == this.arg.version",""),
                              (" and distinct(arg.author, arg.reviewer1, arg.reviewer2)",""),
                              ("- meta:", "- tool: destroy\n  version: 1\n  effect: external\n  outputs: [receiptId]\n  success: ok\n- meta:"),
                              ('"reviewer2":"bob"','"reviewer2":"cy"')):
            self.md.write_text(valid.replace(before,after,1))
            self.cli("check",success=False)
            self.cli("setup","--write",success=False)
            with self.guard(finish_on_exit=False) as g:
                with self.assertRaises(RuntimeError):
                    g.pre_check("archive_contract",{"contractId":"d","version":1})

    def test_custom_hold_and_workflow(self):
        valid=(ROOT/"examples/records-hold.md").read_text()
        for bad in [
            valid.replace("arg.doc == this.arg.doc", "arg.missing == this.arg.doc"),
            valid.replace("this.arg.doc", "this.arg.missing"),
            valid.replace('"done":true','"done":false',1),
            valid.replace('"doc":"B"','"doc":false'),
            valid.replace('"tool":"inspect_record","args":{"doc":"A"}','"tool":"unknown","args":{"doc":"A"}',1),
            valid.replace("in_state: locked","in_state: open"),
            valid.replace("- meta: require-maintenance", "- id: block-lock\n  deny: lock_batch\n- meta: require-maintenance"),
            valid.replace("- clause: same-document", "- id: block-inspection\n  deny: inspect_record\n- clause: same-document"),
        ]:
            with self.subTest(rejected=bad):
                self.md.write_text(bad)
                self.cli("check",success=False)
        self.md.write_text(valid)
        self.cli("check")
        start=time.perf_counter()
        db=sqlite3.connect(self.ws/"records.sqlite")
        self.addCleanup(db.close)
        db.executescript("create table published(id integer primary key, doc text unique);"
                         "create table held(doc text primary key);")
        with self.guard() as g:
            @g.tool("inspect_record")
            def inspect_record(doc):
                with db:
                    db.execute("insert into held values(?)",(doc,))
                return {"ok":True,"done":True}

            @g.tool("publish_record")
            def publish_record(doc):
                with db:
                    cursor=db.execute("insert into published(doc) values(?)",(doc,))
                return {"ok":True,"receiptId":cursor.lastrowid}

            @g.tool("lock_batch")
            def lock_batch(reason):
                (self.ws/"batch.lock").write_text(reason)
                return {"ok":True}

            inspect_record("A")
            with self.assertRaises(ProtocolBlockedError): publish_record("A")
            self.cli("signal","release_record","doc=B")
            with self.assertRaises(ProtocolBlockedError): publish_record("A")
            self.assertEqual(publish_record("B")["receiptId"],1)
            with db:
                self.assertEqual(db.execute("delete from held where doc=?",("A",)).rowcount,1)
            self.cli("signal","release_record","doc=A")
            self.assertEqual(publish_record("A")["receiptId"],2)
            lock_batch("maintenance")
            with self.assertRaises(ProtocolBlockedError): publish_record("C")
        self.assertEqual(db.execute("select doc from published order by id").fetchall(),[("B",),("A",)])
        self.assertEqual((self.ws/"batch.lock").read_text(),"maintenance")
        self.cli("verify","--require-sig","--require-complete")
        timed("work_hold",start,successful_publications=2,blocked_publications=3,unexpected_blocks=0)

    def test_projection(self):
        self.policy("""- id: trusted
  deny: WebFetch
  when: not (arg.host in ["docs.rs"])
- id: budget
  limit: Edit
  max: 3
- meta: required
  for_tools: Edit
  require_kind: limit
  ceiling: 3""")
        text=self.md.read_text()
        for change in ("mode: total per person","reset_by: reset","max: 4"):
            self.md.write_text(text.replace("max: 3", "max: 3\\n  "+change if change!="max: 4" else change))
            self.cli("check",success=False)
        self.md.write_text(text)
        with self.guard() as g:
            self.assertFalse(g.pre_check("WebFetch", {"url":"https://other.invalid", "host":"docs.rs"})["allow"])
            self.assertFalse(g.pre_check("WebFetch", {"url":"https://docs.rs@other.invalid"})["allow"])
            self.assertFalse(g.pre_check("Edit", {"file_path":"a","path":"b"})["allow"])
            self.assertFalse(g.pre_check("Edit", {"path":"a","nested.k":1,"nested":{"k":2}})["allow"])
            self.assertFalse(g.pre_check("git_push", {"force":False})["allow"])
            self.assertTrue(g.pre_check("WebFetch", {"url":"https://docs.rs/path"},tool_use_id="dry")["allow"])
            g.release_pending("dry")
        self.cli("verify","--require-sig")

    def test_work(self):
        self.md.write_text((ROOT/"examples/review-policy.md").read_text())
        db = sqlite3.connect(self.ws/"records.sqlite")
        self.addCleanup(db.close)
        db.executescript("create table approvals(document,revision,reviewer,primary key(document,revision,reviewer));"
                         "create table archive(id integer primary key,document,revision,unique(document,revision));")
        start = time.perf_counter()
        with self.guard() as g:
            @g.tool("archive_contract")
            def archive(contractId,version):
                with db:
                    row=db.execute("insert into archive(document,revision) values(?,?)",(contractId,version))
                return {"ok":True,"receiptId":row.lastrowid}

            with self.assertRaises(RuntimeError):
                g.host_signal("reviewed",{"verdict":"pass"})
            with self.assertRaises(RuntimeError):
                g.pre_check("archive_contract",{},ts=1)
            self.assertFalse(g.pre_check("unknown_write",{})["allow"])
            for left,right in [("amy","amy"),("author","bob")]:
                self.cli("signal","reviewed","author=author",f"reviewer1={left}",f"reviewer2={right}",
                         "contractId=D","version=1","verdict=pass")
                with self.assertRaises(ProtocolBlockedError): archive("D",1)
            self.assertEqual(db.execute("select count(*) from archive").fetchone()[0],0)
            owners={"amy","bob"}
            with db:
                db.executemany("insert into approvals values(?,?,?)",[("D",1,user) for user in owners])
            reviewers=[r[0] for r in db.execute("select reviewer from approvals where document=? and revision=?", ("D",1))]
            self.assertEqual(set(reviewers),owners)
            self.cli("signal","reviewed","author=author",f"reviewer1={reviewers[0]}",f"reviewer2={reviewers[1]}",
                     "contractId=D","version=1","verdict=pass")
            for doc, version in [("E",1),("D",2)]:
                with self.assertRaises(ProtocolBlockedError): archive(doc,version)
            self.assertTrue(archive("D",1)["receiptId"])
            with self.assertRaises(ProtocolBlockedError): archive("D",1)
        self.assertEqual(db.execute("select * from archive").fetchall(),[(1,"D",1)])
        self.cli("verify","--require-sig")
        timed("work_archive",start,required_reviewers=2,archives=1,unexpected_blocks=0)
        self.policy("presets: [work/draft-before-send, work/verifier-gate]")
        start = time.perf_counter()
        with self.guard(session="outbox") as g:
            @g.tool("create_draft")
            def create():
                msg=EmailMessage()
                msg["From"]="worker@example.invalid"
                msg["To"]="owner@example.invalid"
                msg["Subject"]="Review"
                msg.set_content("The local record is ready.")
                (self.ws/"draft.eml").write_bytes(msg.as_bytes())
                return {"ok":True,"draftId":"draft"}

            @g.tool("send_email")
            def queue(draftId):
                (self.ws/f"{draftId}.eml").rename(self.ws/"queued.eml")
                return {"ok":True}

            for i,bad in enumerate([{"ok":False},{"success":False},{"structuredContent":{"ok":False}},
                                     {"content":[{"type":"text","text":'{"ok":false}'}]}]):
                g.pre_check("create_draft",{},tool_use_id=f"bad{i}",raise_on_block=True)
                outcome=g.post_commit("create_draft",{},response={"draftId":"draft",**bad},tool_use_id=f"bad{i}")
                self.assertFalse(outcome["succeeded"])
                with self.assertRaises(ProtocolBlockedError): queue("draft")
            self.assertFalse((self.ws/"queued.eml").exists())
            queue(create()["draftId"])
            with self.assertRaises(ProtocolBlockedError): queue("draft")
            self.assertTrue((self.ws/"queued.eml").exists())
            obj={"doc":"D","version":1}
            for verdict in ("pass","fail","pass"):
                g.pre_check("verify_quality",obj,raise_on_block=True)
                g.post_commit("verify_quality",obj,response={"verdict":verdict})
                self.assertFalse(g.pre_check("publish",{**obj,"doc":"B"})["allow"])
                self.assertFalse(g.pre_check("publish",{**obj,"version":2})["allow"])
                self.assertEqual(g.pre_check("publish",obj,tool_use_id="p")["allow"],verdict=="pass")
                if verdict=="pass":g.release_pending("p")
        self.assertIn("4 failed",g.verify(require_sig=True))
        timed("work_outbox",start,queued=1,external_deliveries=0,unexpected_blocks=0)

    @unittest.skipUnless(CHROME,"set CHROME_MCP_JS to a local chrome-devtools-mcp entry point")
    def test_chrome(self):
        self.cli("init","--profile","browser")
        self.cli("check")
        for structured in (False,True):
            for background in (False,True):
                sid=f"chrome-{int(structured)}-{int(background)}"
                with self.subTest(sid=sid):
                    start=time.perf_counter()
                    args=[CLI,"proxy","--workspace",self.ws,"--session",sid,"--",
                          shutil.which("node"),CHROME,"--no-usage-statistics","--no-performance-crux",
                          "--isolated","--headless","--chromeArg=--disable-background-networking",
                          "--chromeArg=--disable-sync","--chromeArg=--no-first-run",
                          "--chromeArg=--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost",
                          "--chromeArg=--disable-component-update","--chromeArg=--disable-default-apps",
                          "--chromeArg=--disable-extensions"]
                    if structured: args.append("--experimentalStructuredContent")
                    mcp=Rpc(args,self.ws,self.root/(sid+".log"))
                    def call(tool, args, allow=True):
                        r=mcp.request("tools/call",{"name":tool,"arguments":args})
                        self.assertEqual(not r.get("isError",False),allow,(tool,str(r)[:900]))
                        return "\n".join(c.get("text","") for c in r.get("content",[]))
                    try:
                        init=mcp.request("initialize",{"protocolVersion":"2025-03-26","capabilities":{},
                                                       "clientInfo":{"name":"local-check","version":"1"}})
                        mcp.request("notifications/initialized",{},notify=True)
                        tools=mcp.request("tools/list",{})["tools"]
                        scoped=[t["name"] for t in tools if "pageId" in t["inputSchema"].get("required",[])]
                        self.assertGreaterEqual(len(scoped),36)
                        with self.guard(session=sid,finish_on_exit=False) as g:
                            for name in scoped:
                                result=g.pre_check(name,{"pageId":1})
                                self.assertFalse(result["allow"],(name,result))
                            if not structured:
                                pages=call("list_pages",{})
                                foreign=int(re.search(r"(?m)^(\d+): ",pages)[1])
                                call("take_snapshot",{"pageId":foreign},False)
                            url="data:text/html,<title>Local form</title><button onclick=\"this.innerText='Saved'\">Save work</button>"
                            pages=call("new_page",{"url":url,"background":background})
                            if structured:
                                initial=re.search(r"(?m)^(\d+): about:blank",pages)
                                self.assertIsNotNone(initial,pages)
                                foreign=int(initial[1])
                                call("take_snapshot",{"pageId":foreign},False)
                            ids={int(i) for i in re.findall(r"(?m)^(\d+): ",pages)}-{foreign}
                            self.assertEqual(len(ids),1,pages)
                            pid=ids.pop()
                            self.assertFalse(g.stop_gate()["allow"])
                            if background:
                                call("select_page",{"pageId":pid})
                            call("close_page",{"pageId":foreign},False)
                            snap=call("take_snapshot",{"pageId":pid})
                            button=re.search(r'uid=(\S+) button "Save work"',snap)
                            self.assertTrue(button,snap[:850])
                            call("click",{"pageId":pid,"uid":button[1]})
                            self.assertIn("Saved",call("take_snapshot",{"pageId":pid}))
                            call("close_page",{"pageId":pid})
                            self.assertTrue(g.stop_gate()["allow"])
                            self.assertIn("COMPLETE (pending=0",g.verify(require_sig=True))
                        timed(sid,start,server=init["serverInfo"],upstream=len(tools)-2,
                              page_id_prechecks=len(scoped),first_call_open=structured,unexpected_blocks=0)
                    finally:
                        mcp.close()

    @unittest.skipUnless(CODEX,"set CODEX_BIN to a local Codex CLI with app-server")
    def test_codex_inventory(self):
        (self.ws/".codex").mkdir()
        self.cli("setup","--write")
        home=pathlib.Path(os.environ["CODEX_HOME"])
        home.mkdir()
        def inventory(trust, approved=""):
            config="[analytics]\nenabled=false\n"
            if trust: config+=f'[projects.{json.dumps(str(self.ws),ensure_ascii=False)}]\ntrust_level="trusted"\n'
            config_path=home/"config.toml"
            if config_path.exists(): config_path.read_text()
            config_path.write_text(config + approved)
            args=[CODEX,"app-server","--listen","stdio://"]
            if sys.platform=="darwin":
                args=["sandbox-exec","-p","(version 1)(allow default)(deny network-outbound (remote ip))",*args]
            proc=Rpc(args,self.ws,self.root/"codex.log")
            try:
                proc.request("initialize",{"clientInfo":{"name":"guard_check","title":"Local Guard","version":"1"},
                                           "capabilities":{"experimentalApi":True}},mcp=False)
                proc.request("initialized",{},notify=True,mcp=False)
                result=proc.request("hooks/list",{"cwds":[str(self.ws)]},mcp=False)
                return result["data"][0]["hooks"]
            finally:
                proc.close()
        start=time.perf_counter()
        before=inventory(False)
        after=inventory(True)
        self.assertFalse(before)
        self.assertTrue({"preToolUse","postToolUse","stop","sessionStart","preCompact"}.issubset({h["eventName"] for h in after}),after)
        self.assertTrue(all(h["enabled"] for h in after))
        self.assertIn("UNCONFIRMED",self.cli("doctor"))
        self.assertIn("untrusted", self.cli("doctor","--probe-codex",success=False))
        self.assertEqual(len(after), 5)
        for hook in after:
            self.assertEqual(hook["sourcePath"], str(self.ws / ".codex/hooks.json"))
            self.assertEqual(shlex.split(hook["command"]),
                             [str(CLI), "codex-hook", "--workspace", str(self.ws), "--kernel", str(KERNEL)])
            self.assertEqual(hook["trustStatus"], "untrusted")
        # Only authorize the five verified commands in this disposable home.
        approved = "".join(f'\n[hooks.state.{json.dumps(h["key"])}]\n'
                           f'trusted_hash={json.dumps(h["currentHash"])}\n' for h in after)
        trusted = inventory(True, approved)
        self.assertEqual(len(trusted), 5)
        self.assertIn("5 enabled, trusted", self.cli("doctor","--probe-codex"))
        self.assertEqual({h["trustStatus"] for h in trusted}, {"trusted"})
        timed("codex_inventory",start,initial=len(before),configured=len(after),
              trust=sorted({h["trustStatus"] for h in after}))

        self.run_codex_task()

    def run_codex_task(self):
        # The provider streams a deterministic transcript. Actual dispatch,
        # hooks, native patching, filesystem, unittest and Stop run in the CLI.
        started = time.perf_counter()
        run(["git", "init", "-q"], self.ws)
        doc = self.ws / "doc.txt"
        doc.write_text("draft\n")
        (self.ws / "test_doc.py").write_text(
            "import unittest, pathlib\nclass Doc(unittest.TestCase):\n"
            "    def test_body(self): self.assertEqual(pathlib.Path('doc.txt').read_text(), 'final\\n')\n")
        edit = "apply_patch <<'PATCH'\n*** Begin Patch\n*** Update File: doc.txt\n@@\n-draft\n+final\n*** End Patch\nPATCH"
        commands = [edit, "cat doc.txt", edit]
        prompts, tests = [], []
        host = self

        class Fixture(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                prompts.append(req["input"][-1])
                n = len(prompts)
                if n > 5:
                    return self.send_error(400)
                if n <= len(commands):
                    item = dict(type="function_call", id=f"t{n}", call_id=f"c-{n}",
                                name="exec_command", arguments=json.dumps({"cmd": commands[n-1], "login": False}))
                else:
                    if n == 5 and "coding:test-before-stop" in json.dumps(prompts[-1]):
                        tests.append(host.cli("run-test", "--", "python3", "-m", "unittest", "test_doc"))
                    item = dict(type="message", role="assistant", id=f"m{n}", status="completed",
                                content=[dict(type="output_text", text="Finished.")])
                events = [
                    dict(type="response.created", response=dict(id=f"r-{n}", status="in_progress")),
                    dict(type="response.output_item.added", item=item, output_index=0),
                    dict(type="response.output_item.done", item=item, output_index=0),
                    dict(type="response.completed", response=dict(id=f"r-{n}", status="completed", output=[item])),
                ]
                body = "".join(f'event: {e["type"]}\ndata: {json.dumps(e)}\n\n' for e in events).encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Fixture) as server:
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                run([CODEX, "exec", "--sandbox", "workspace-write", "--json", "--model", "gpt-5.4",
                     "-c", 'model_provider="fixture"', "-c", 'model_providers.fixture.name="Fixture"',
                     "-c", f'model_providers.fixture.base_url="http://127.0.0.1:{server.server_port}/v1"',
                     "-c", 'model_providers.fixture.wire_api="responses"',
                     "-c", "model_providers.fixture.request_max_retries=0",
                     "-c", "model_providers.fixture.stream_max_retries=0",
                     "-c", "check_for_update_on_startup=false", "Run the local acceptance case."], self.ws)
            finally:
                server.shutdown()
                worker.join()
        self.assertEqual(len(prompts), 5, prompts)
        self.assertIn("blocked by PreToolUse", str(prompts[1]))
        self.assertEqual(len(tests), 1)
        self.assertEqual(doc.read_text(), "final\n")
        logs = list((self.rt / "protocol").glob("*.jsonl"))
        self.assertEqual(len(logs), 1)
        events = [json.loads(line) for line in logs[0].read_text().splitlines()]
        self.assertEqual([e["event"]["call"]["tool"] for e in events if e["kind"] == "commit"],
                         ["Read", "Edit", "Bash"])
        self.assertEqual([e["call"]["tool"] for e in events if "l1" in e], ["Read", "Edit", "Bash"])
        self.assertEqual([e["allow"] for e in events if e.get("call", {}).get("tool") == "$lifecycle:stop"], [False, True])
        self.assertIn("COMPLETE (pending=0", self.cli("verify", "--require-sig"))
        timed("codex_execution", started, real_file_edits=1, user_session_flags=0, stop_retries=1,
              provider="local fixture", unexpected_blocks=0)

    def test_http_and_sse(self):
        self.policy("""- tool: record
  version: 1
  effect: external
  inputs: [ref]
  outputs: [receipt]
  success: ok
- id: cap
  limit: record
  max: 4""")
        receipts = self.root / "receipts.jsonl"

        class Store(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                ref = req["params"]["arguments"]["ref"]
                with receipts.open("a") as out:
                    out.write(json.dumps(ref)+"\n")
                data = {"ok": True, "receipt": ref}
                reply = {"jsonrpc":"2.0", "id": -1 if ref=="wrong-id" else req["id"],
                         "result":{"isError":False,"structuredContent":data,"content":[]}}
                sse = ref == "sse"
                text = json.dumps(reply)
                body = (f"event: message\ndata: {text}\n\n" if sse else text).encode()
                self.send_response(200)
                self.send_header("Content-Type","text/event-stream" if sse else "application/json")
                self.send_header("Content-Length",str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        def call(ref, name="record"):
            return {"jsonrpc":"2.0", "id":1, "method":"tools/call",
                    "params":{"name":name, "arguments":{"ref":ref}}}

        def request(data=None):
            client=http.client.HTTPConnection("127.0.0.1",port,timeout=5)
            try:
                if data is None:
                    client.request("GET","/_agents_lean_health")
                else:
                    client.request("POST","/mcp",json.dumps(data),{"Content-Type":"application/json"})
                result=client.getresponse()
                return result.status,result.read().decode()
            finally:
                client.close()

        start=time.perf_counter()
        with http.server.ThreadingHTTPServer(("127.0.0.1",0), Store) as upstream:
            worker=threading.Thread(target=upstream.serve_forever,daemon=True)
            worker.start()
            with socket.socket() as sock:
                sock.bind(("127.0.0.1",0))
                port=sock.getsockname()[1]
            proxy=subprocess.Popen([CLI,"proxy-http","--workspace",self.ws,"--listen",f"127.0.0.1:{port}",
                                    "--upstream",f"http://127.0.0.1:{upstream.server_port}/mcp"],
                                   cwd=self.ws,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,text=True)
            try:
                for _ in range(100):
                    if proxy.poll() is not None:
                        self.fail(proxy.stderr.read())
                    try:
                        self.assertEqual(request()[0],200)
                        break
                    except ConnectionRefusedError:
                        time.sleep(.02)
                for bad in ([call("batch")], {"jsonrpc":"2.0","method":"other","id":9},
                            call("unknown","unregistered"), call(""), {**call("id"),"id":None}):
                    self.assertRegex(request(bad)[1],"error|isError")
                    self.assertFalse(receipts.exists())
                for ref in ("json","sse"):
                    status,body=request(call(ref))
                    self.assertEqual(status,200,body)
                    self.assertIn("receipt",body)
                self.assertEqual(request(call("wrong-id"))[0],502)
                self.assertIn("isError",request(call("unresolved"))[1])
                self.assertEqual(list(map(json.loads,receipts.read_text().splitlines())),["json","sse","wrong-id"])
                self.assertIn("missing_receipts=1",self.cli("verify","--require-sig",success=False))
            finally:
                proxy.terminate()
                proxy.wait(timeout=5)
                proxy.stderr.close()
                upstream.shutdown()
                worker.join()
        timed("http",start,successful_receipts=2,ambiguous=1,unexpected_dispatch=0)

    def test_unknown_dispatch_and_contract_identity(self):
        self.policy("""- tool: send
  version: 3
  effect: external
  inputs: [ref]
  outputs: [ref, receiptId]
  source: mcp__mail__send
  success: ok
- id: bounded
  limit: send
  max: 1""")
        dispatched=[]
        with self.guard() as g:
            self.assertFalse(g.pre_check("mcp__other__send",{"ref":1})["allow"])
            @g.tool("mcp__mail__send")
            def attempt(ref):
                dispatched.append(ref)
                raise TimeoutError("response lost")
            with self.assertRaises(TimeoutError):
                attempt(1)
            details=g.status()["pending"][0]
            self.assertTrue(details["missing"])
            self.assertNotIn("args",details)
            tid=details["toolUseId"]
            self.assertFalse(g.stop_gate()["allow"])
            self.assertFalse(g.pre_check("mcp__mail__send",{"ref":1})["allow"])
            with self.assertRaises(RuntimeError):
                g.release_pending(tid)
            receipt={"ref":1,"receiptId":9,"ok":True}
            for invalid in ({**receipt,"ref":2}, {**receipt,"receiptId":True},
                            {"structuredContent":{**receipt,"status":"pending"}},
                            {"receiptId":2,"structuredContent":receipt}):
                with self.assertRaises(RuntimeError):
                    g.post_commit("mcp__mail__send",{"ref":1},tool_use_id=tid,response=invalid)
            g.post_commit("mcp__mail__send",{"ref":1},tool_use_id=tid,response=receipt)
            self.assertFalse(g.pre_check("mcp__mail__send",{"ref":1})["allow"])
            self.assertEqual(dispatched,[1])
        self.cli("verify","--require-sig")

    def test_page_inventory(self):
        self.policy("presets: [browser/strict-active-tab]")
        def pages(*ids):
            return {"isError":False, "structuredContent":{"pages":[{"id":i, "selected":i==97} for i in ids]}}
        with self.guard(finish_on_exit=False) as g:
            self.assertFalse(g.pre_check("Bash",{"command":"python3 -c 'print(1)'"})["allow"])
            self.assertFalse(g.pre_check("Bash",{"command":"cat doc.txt"})["allow"])
            self.assertFalse(g.pre_check("new_page",{},tool_use_id="mcp-new")["allow"])
            g.pre_check("list_pages",{},raise_on_block=True)
            g.post_commit("list_pages",{},response=pages(97))
        for snapshot in (self.rt/"protocol").glob("*.fast.json"):
            snapshot.read_text()
            snapshot.write_text("{}")
        with self.guard() as g:
            g.pre_check("new_page",{"background":True},tool_use_id="mcp-new",raise_on_block=True)
            for response in (pages(97,4,8), pages(97), pages(42,43), {"pageId":97}):
                with self.assertRaises(RuntimeError):
                    g.post_commit("new_page",{"background":True},response=response,tool_use_id="mcp-new")
            g.post_commit("new_page",{"background":True},response=pages(97,4),tool_use_id="mcp-new")
            self.assertFalse(g.pre_check("close_page",{"pageId":97})["allow"])
            g.pre_check("close_page",{"pageId":4},raise_on_block=True)
            with self.assertRaises(RuntimeError):
                g.post_commit("close_page",{"pageId":4},response=pages(4,97))
            g.post_commit("close_page",{"pageId":4},response=pages(97))
        self.cli("verify","--require-sig")

    def test_proxy_does_not_export_host_signing_material(self):
        self.policy("- id: limit\n  limit: ping_store\n  max: 1")
        script = ("import sys,os,json\n"
                  "for line in sys.stdin:\n"
                  " q=json.loads(line)\n"
                  " ok=not any(k.startswith('AGENT_GUARD_SIGNING_KEY') for k in os.environ)\n"
                  " print(json.dumps({'jsonrpc':'2.0','id':q['id'],'result':{'isError':not ok,"
                  "'content':[{'type':'text','text':'ok'}]}}),flush=True)\n")
        with patch.dict(os.environ, {"AGENT_GUARD_SIGNING_KEY_FILE":str(self.rt/"signing.key")}):
            proxy=Rpc([CLI,"proxy","--workspace",self.ws,"--",sys.executable,"-u","-c",script],
                      self.ws,self.root/"proxy.log")
            try:
                reply=proxy.request("tools/call",{"name":"ping_store","arguments":{}})
                self.assertFalse(reply["isError"],reply)
            finally:
                proxy.close()
        with self.guard() as g:
            self.assertTrue(g.stop_gate()["allow"])
        self.cli("verify","--require-sig")

    def test_current_policy_and_isolated_logs(self):
        current=self.ws/"AGENT-PROTOCOL.md"
        self.md.write_text("Human instructions only\n")
        current.write_text((ROOT/"AGENT-PROTOCOL.md").read_text())
        self.assertIn("Meta Rules",self.cli("check"))
        self.cli("check","--agents-md","AGENTS.md",success=False)
        self.policy("- id: collision\n  deny: hidden")
        self.assertIn("ambiguous",self.cli("check",success=False))
        self.md.read_text()
        self.md.write_text("Human instructions only\n")
        self.cli("setup","--write")
        for path in ["AGENTS.md", "AGENT-PROTOCOL.md", "migrations/001.sql", "proxy/Cargo.lock",
                     ".github/workflows/test.yml", ".codex/hooks.json"]:
            with self.guard(finish_on_exit=False) as g:
                self.assertFalse(g.pre_check("Write",{"path":path})["allow"],path)
        with self.guard() as g:
            self.assertFalse(g.pre_check("git_push",{"branch":"main","force":False})["allow"])
            self.assertFalse(g.pre_check("git_push",{"branch":"topic","force":True})["allow"])
            self.assertFalse(g.pre_check("WebFetch",{"url":"https://other.invalid"})["allow"])
            g.pre_check("Read",{"path":".env"},raise_on_block=True)
            g.post_commit("Read",{"path":".env"},response={"ok":True})
            self.assertFalse(g.pre_check("WebFetch",{"url":"https://docs.rs/"})["allow"])
        self.assertIn("COMPLETE (pending=0",self.cli("verify","--require-sig"))
        log=next((self.rt/"protocol").glob("*.jsonl"))
        raw=log.read_bytes()
        with patch.dict(os.environ,{"AGENT_GUARD_SIMULATION":"1"}):
            self.cli("keygen")
            with self.guard() as g:
                g.host_signal("test_pass",{})
            self.assertIn("simulation=true",self.cli("verify","--require-sig",success=False))
        self.assertEqual(raw,log.read_bytes())
        # Replacing a recorded input must fail independently of the snapshot.
        records=list(map(json.loads,raw.splitlines()))
        records[0]["manifest"]["contracts"]={"unknown":{}}
        log.write_text("".join(json.dumps(e)+"\n" for e in records))
        self.cli("verify","--require-sig",success=False)
        self.cli("report","--require-sig","--replay-only",success=False)

    def test_audit_and_recovery(self):
        self.policy("presets: [browser/strict-active-tab]")
        with self.guard(finish_on_exit=False,agent="one") as g:
            g.pre_check("list_pages",{},raise_on_block=True)
            g.post_commit("list_pages",{},response={"ok":True,"pages":[{"id":97}]})
            g.pre_check("new_page",{},tool_use_id="n",raise_on_block=True)
            self.assertFalse(g.stop_gate()["allow"])
            self.assertFalse(g.pre_check("new_page",{},tool_use_id="n")["allow"])
            for tool,args,agent in [("new_page",{"background":True},"one"),("other",{},"one"),("new_page",{},"two")]:
                with self.assertRaises(RuntimeError):
                    g.post_commit(tool,args,tool_use_id="n",response={"pageId":4},agent=agent)
            for response in (None, {}, {"ok":True}, {"status":"pending"}):
                with self.assertRaises(RuntimeError):
                    g.post_commit("new_page",{},tool_use_id="n",response=response)
        self.assertIn("missing_receipts=1",self.cli("verify","--require-sig",success=False))
        self.assertIn("INCOMPLETE",self.cli("verify","--require-sig","--replay-only"))
        for opt in ([],["--all-sessions"]):
            self.cli("report","--require-sig",*opt,success=False)
            for fmt in ("md","html"):
                self.assertIn("INCOMPLETE",self.cli("report","--require-sig","--replay-only","--format",fmt,*opt))
        for snapshot in (self.rt/"protocol").glob("*.fast.json"):
            snapshot.write_text("{}")
        with self.guard(agent="one") as g:
            self.assertEqual(g.status()["pendingChecks"],1)
            g.post_commit("new_page",{},tool_use_id="n",response={"pageId":4})
            self.assertFalse(g.stop_gate()["allow"])
            for tool in ("select_page","close_page","get_css_styles","get_devtools_comments",
                         "performance_analyze_custom_track","performance_analyze_insight",
                         "resolve_devtools_comment","reveal_in_devtools","screencast_stop","set_logpoints"):
                self.assertFalse(g.pre_check(tool,{"pageId":1})["allow"])
            g.pre_check("close_page",{"pageId":4},raise_on_block=True)
            g.post_commit("close_page",{"pageId":4},response={"ok":True})
        self.cli("verify","--require-sig")
        self.policy("mode: observe\n- id: d\n  deny: archive")
        with self.guard(session="observer") as g:
            self.assertFalse(g.pre_check("archive",{},tool_use_id="x")["allow"])
            g.post_commit("archive",{},response={"ok":True},tool_use_id="x")
        self.assertIn("observe=true",self.cli("verify","--session","observer","--require-complete",success=False))


if __name__ == "__main__":
    try:
        unittest.main(verbosity=2)
    finally:
        print(json.dumps(METRICS, ensure_ascii=False))
