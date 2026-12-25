#!/usr/bin/env python3
"""Exercise the measured deployment offline, including real Seatbelt guests.

All resource paths, the Git receiver and the control volume are disposable
fixtures outside the source tree. No remote URL or network fetch is enabled.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import fcntl
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest

from l1_deploy import ROOT, RUNTIME_ENV, build, sha, verify

READ = {"op": "read", "key": "work.txt"}
EDIT = {"op": "edit", "key": "work.txt", "version": 0, "text": "已验证 🦉\n"}
TEST, STOP = {"op": "test"}, {"op": "stop"}
PUSH = {"op": "push", "branch": "main", "force": False}
POLICY = "AGENT-PROTOCOL.md"


def write(path, data):
    with path.open("x") as f:
        json.dump(data, f, ensure_ascii=False)


def as_program(actions):
    return """(() => {
        const queue = %s;
        return ({head}) => queue.length ? {head,action:queue.shift()} : null;
    })()""" % json.dumps(actions, ensure_ascii=False)


def rewrite_fixture(path, data):
    prior = path.read_bytes()
    if data == prior:
        raise ValueError("fixture change had no effect")
    path.write_bytes(data)
    return prior


class Deployment(unittest.TestCase):
    def setUp(self):
        self.home = OUTPUT / self._testMethodName
        self.home.mkdir()
        self.workspace = self.home / "source"
        self.workspace.mkdir()
        shutil.copyfile(ROOT / POLICY, self.workspace / POLICY)
        (self.workspace / "work.txt").write_text("draft\n")
        self.config = {"files": ["work.txt", POLICY], "artifact": "work.txt",
                       "checks": [{"key": "work.txt", "expected": EDIT["text"]}],
                       "hosts": [], "branches": []}
        self.store = self.home / "volume"
        self.anchor = self.home / "controller"
        self.count = 0

    def cmd(self, op, *args, pin=None):
        return [str(RELEASE / "agents-lean"), "l1", op, "--store", str(self.store),
                "--anchor", str(self.anchor), "--expect-build", pin or PIN, *map(str, args)]

    def invoke(self, op, *args, reject=False, env=None, pin=None, stdin=None):
        result = subprocess.run(self.cmd(op, *args, pin=pin), input=stdin, env=env or RUNTIME_ENV,
                                capture_output=True, timeout=60, text=True, cwd="/")
        self.count += 1
        write(self.home / f"call-{self.count:03}.json",
              {"op": op, "rc": result.returncode, "out": result.stdout, "err": result.stderr})
        if reject:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("L1 refused", result.stderr)
            return result.stderr
        self.assertEqual(result.returncode, 0, result.stderr)
        msg = json.loads(result.stdout)
        self.assertEqual(msg["build"], PIN)
        self.assertEqual(msg["scope"], "managed-volume-v1")
        return msg

    def init(self, reject=False):
        config = self.home / f"config-{self.count}.json"
        write(config, self.config)
        return self.invoke("init", "--workspace", self.workspace, "--config", config, reject=reject)

    def js(self, script):
        p = self.home / f"agent-{self.count}.js"
        if p.exists():
            p = self.home / f"agent-extra-{self.count}.js"
        with p.open("x") as f:
            f.write(script)
        return p

    def code(self, head, script, reject=False):
        return self.invoke("run", "--expect-head", head, "--agent", self.js(script), reject=reject)

    def act(self, head, *actions, reject=False):
        return self.code(head, as_program(actions), reject)

    def test_real_edit_test_stop_and_local_git(self):
        self.config["branches"] = ["main"]
        first = self.init()
        denied = [EDIT, TEST, PUSH, dict(PUSH, force=True), {"op": "fetch", "host": "docs.rs"},
                  {"op": "read", "key": "../work.txt"}]
        accepted = [READ, EDIT, dict(EDIT, version=1), PUSH, STOP, TEST, PUSH, STOP]
        result = self.act(first["head"], *denied, *accepted)
        self.assertEqual((result["denied"],result["spent"],result["revision"],result["stopped"]),
                         (9,3,5,True))
        record = json.loads((self.store / "ledger.json").read_bytes())["records"][2]
        self.assertEqual(record["receipt"]["tests"]["executed"], 2)
        self.assertEqual((self.workspace / "work.txt").read_text(), "draft\n")
        self.assertEqual((self.store / "live/work.txt").read_text(), EDIT["text"])
        git = self.store / "publication.git"
        out = subprocess.check_output(["/usr/bin/git", "--git-dir", git, "cat-file", "blob",
                                       "refs/heads/main:artifact.txt"], env=RUNTIME_ENV)
        self.assertEqual(out, EDIT["text"].encode())
        head = result["head"]
        self.invoke("verify", "--expect-head", head, "--require-stopped")
        self.act(head, READ, reject=True)
        self.invoke("export", "--expect-head", head, "--dest", self.home / "export")
        self.assertEqual((self.home / "export/work.txt").read_text(), EDIT["text"])
        self.invoke("export", "--expect-head", head, "--dest", self.home / "export", reject=True)
        self.invoke("verify", "--expect-head", first["head"], reject=True)
        (git / "unexpected").write_text("test")
        self.invoke("verify",reject=True)

    def test_worker_endpoints_and_inherited_descriptors(self):
        # The same installed C worker must start with two private pipes only.
        # A harmless inherited handle is closed, and a redirected data pipe
        # or a non-null diagnostic stream must fail before reading any code.
        self.init()
        path = self.store / "live/work.txt"
        with socket.socket() as canary, path.open("rb") as inherited:
            canary.bind(("127.0.0.1", 0))
            canary.listen()
            command = [RELEASE / "agent-guard-worker", self.store / "ledger.json",
                       self.anchor / "HEAD", str(canary.getsockname()[1]), path,
                       RELEASE / "manifest.json", RELEASE / "agent-guard-kernel"]
            options = dict(cwd="/", timeout=10, env={"JSC_useJIT":"0"},
                           pass_fds=(inherited.fileno(),), stdout=subprocess.PIPE)
            payload = b'"x => x"\n{"message":"checked"}\n'
            p = subprocess.run(command, input=payload, stderr=subprocess.DEVNULL, **options)
            self.assertEqual(p.returncode, 0)
            report, reply = [json.loads(row) for row in p.stdout.splitlines()]
            self.assertEqual(report, dict.fromkeys(
                "files network git control inherited process anchor".split(), True))
            self.assertEqual(reply, {"message":"checked"})
            for changes in (dict(input=payload, stderr=subprocess.PIPE),
                            dict(stdin=inherited, stderr=subprocess.DEVNULL)):
                rejected = subprocess.run(command, **changes, **options)
                self.assertNotEqual(rejected.returncode, 0)
                self.assertEqual(rejected.stdout, b"")
            canary.setblocking(False)
            with self.assertRaises(BlockingIOError):
                canary.accept()
            self.assertEqual(inherited.tell(), 0)
            write(self.home / "descriptor-probe.json", report)

    def test_multi_object_reads_and_test_invalidation(self):
        nested = "notes/second.txt"
        b = self.workspace / nested
        b.parent.mkdir()
        b.write_text("second")
        self.config["files"].append(nested)
        self.config["checks"].append({"key":nested, "expected":"verified"})
        self.config["branches"] = ["production"]
        edit_b = dict(EDIT, key=nested, text="verified")
        read_b = dict(READ, key=nested)
        publish = dict(PUSH, branch="production")
        first = self.init()
        result = self.act(first["head"], READ, edit_b, read_b, EDIT, TEST, edit_b, TEST,
                          read_b, dict(edit_b,version=1), publish, STOP, TEST, publish, STOP)
        self.assertEqual((result["denied"],result["spent"],result["revision"],result["stopped"]),
                         (4,7,10,True))
        self.invoke("verify","--expect-head",result["head"],"--require-stopped")
        self.assertEqual((self.store / "live" / nested).read_text(),"verified")
        self.assertEqual(b.read_text(),"second")
        self.assertEqual((self.store / "live/work.txt").read_text(),EDIT["text"])
        self.assertEqual((self.workspace / "work.txt").read_text(),"draft\n")

    def test_isolated_program_and_no_host_commands(self):
        head = self.init()["head"]
        msg = self.code(head, """(() => {
            if (['fetch','process','require','Deno','XMLHttpRequest','readFile','load','print']
                .some(k => k in globalThis)) throw Error('unexpected capability');
            let i=0;
            return s => {
              if (i++ === 0) return {head:'stale',action:{op:'stop'}};
              if (s.reply.ok) throw Error('stale head accepted');
              return {head:s.head,action:{op:'stop'}};
            };
        })()""")
        self.assertEqual((msg["denied"], msg["stopped"]), (1, True))

    def test_incomplete_and_fresh_connection(self):
        original = self.init()
        r = self.act(original["head"],READ)
        self.assertFalse(r["stopped"])
        stale = self.act(r["head"], EDIT)
        self.assertEqual((stale["denied"], stale["head"]), (1,r["head"]))
        changed = self.act(r["head"],READ,EDIT,STOP)
        self.assertEqual((changed["denied"],changed["stopped"]), (1,False))
        self.invoke("verify", "--require-stopped",reject=True)
        self.invoke("export", "--expect-head",changed["head"],"--dest",self.home / "out",reject=True)
        self.assertFalse((self.home / "out").exists())
        self.act(original["head"],READ,reject=True)
        self.assertTrue(self.act(changed["head"],TEST,STOP)["stopped"])

    def test_reject_approval_identity_injection_and_timeouts(self):
        first = self.init()
        for bad in [{"op":"approve","branch":"main"}, {"op":"test","passed":True},
                    dict(READ,port=4), {"op":"reset"}, {"op":"shell","command":"true"},
                    {"op":"fetch","host":"docs.rs","body":"data"}]:
            self.act(first["head"],bad,reject=True)
        self.code(first["head"],"(() => { throw Error('agent died') })()",reject=True)
        self.code(first["head"],"(() => { for (;;) {} })()",reject=True)
        self.assertEqual(self.invoke("verify")["head"],first["head"])

    def test_locked_roots(self):
        self.init()
        for directory in [self.store,self.anchor]:
            fd = os.open(directory,os.O_RDONLY)
            try:
                fcntl.flock(fd,fcntl.LOCK_EX | fcntl.LOCK_NB)
                self.assertIn("lock",self.invoke("verify",reject=True))
            finally:
                os.close(fd)

    def test_conflicting_clients(self):
        head = self.init()["head"]
        program = self.js(as_program([READ,EDIT,TEST,STOP]))
        command = self.cmd("run", "--expect-head",head,"--agent",program)
        def run_one(_):
            p = subprocess.run(command, env=RUNTIME_ENV, capture_output=True, timeout=30)
            return p.returncode
        with ThreadPoolExecutor(max_workers=4) as pool:
            codes = list(pool.map(run_one, range(4)))
        write(self.home / "codes.json", codes)
        self.assertEqual(codes.count(0),1)
        self.assertEqual(self.invoke("verify","--require-stopped")["spent"],2)

    def test_pending_never_redelivers(self):
        head = self.init()["head"]
        marker = self.anchor / "HEAD"
        rewrite_fixture(marker, json.dumps({"pending":{"parent":head,"request":"1"*64}}).encode())
        self.assertIn("unconfirmed",self.invoke("verify",reject=True))
        self.invoke("finalize","--expect-head",head,reject=True)
        self.act(head,READ,EDIT,reject=True)
        self.assertEqual((self.store / "live/work.txt").read_text(), "draft\n")

    def test_killed_during_local_publication(self):
        self.config["branches"] = ["test"]
        head = self.init()["head"]
        marker = self.anchor / "HEAD"
        script = self.js(as_program([dict(PUSH,branch="test")]))
        child = subprocess.Popen(self.cmd("run","--expect-head",head,"--agent",script),
                                 env=RUNTIME_ENV, cwd="/", stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, start_new_session=True)
        # Kill after observing an independent, durable Git effect. The
        # supervisor is still doing readback and cannot yet acknowledge it.
        ref = self.store / "publication.git/refs/heads/test"
        detected = False
        deadline = time.monotonic() + 15
        try:
            while time.monotonic() < deadline and child.poll() is None:
                if ref.is_file() and b'"pending"' in marker.read_bytes():
                    child.send_signal(signal.SIGSTOP)
                    detected = True
                    break
                time.sleep(0.0005)
        finally:
            if child.poll() is None:
                child.kill()
            out, err = child.communicate(timeout=10)
        self.assertTrue(detected,(out,err))
        self.assertEqual(child.returncode,-signal.SIGKILL)
        observed = ref.read_bytes()
        self.assertTrue(observed.strip())
        self.assertEqual(json.loads((self.store / "ledger.json").read_bytes())["records"], [])
        self.assertIn("pending",json.loads(marker.read_bytes()))
        self.assertIn("unconfirmed",self.invoke("verify",reject=True))
        self.invoke("finalize","--expect-head",head,reject=True)
        self.act(head,dict(PUSH,branch="test"),reject=True)
        self.assertEqual(ref.read_bytes(),observed)
        self.assertIn("pending",json.loads(marker.read_bytes()))

    def test_external_witness_detects_joint_rollback(self):
        prior = self.init()["head"]
        marker, tape = self.anchor / "HEAD", self.store / "ledger.json"
        old_head, old_history = marker.read_bytes(), tape.read_bytes()
        latest = self.act(prior,READ)["head"]
        rewrite_fixture(tape,old_history)
        rewrite_fixture(marker,old_head)
        self.invoke("verify","--expect-head",latest,reject=True)
        self.act(latest,READ,reject=True)
        # Document the necessity of an independent latest witness.
        self.assertEqual(self.invoke("verify")["head"],prior)

    def test_substituted_release_and_program(self):
        other = self.home / "other-release"
        shutil.copytree(RELEASE,other,ignore=shutil.ignore_patterns("logs"))
        executable = other / "agents-lean"
        for name in ("proofs/roots.txt", "proofs/runtime.json", "proofs/runtime.ndjson",
                     "agent-guard-worker", "agent-guard-kernel", "inputs.json", "checks/test_l1.py"):
            artifact = other / name
            data = artifact.read_bytes()
            artifact.chmod(0o700)
            rewrite_fixture(artifact,data+b"\n")
            with self.assertRaises(ValueError):
                verify(other,PIN)
            p = subprocess.run([executable,*self.cmd("verify")[1:]],env=RUNTIME_ENV,capture_output=True,timeout=10)
            self.assertNotEqual(p.returncode,0)
            self.assertIn(b"changed executable or proof bundle",p.stderr)
            rewrite_fixture(artifact,data)
        manifest = other / "manifest.json"
        old = json.loads(manifest.read_bytes())
        old["program"] = "0"*64
        rewrite_fixture(manifest,json.dumps(old).encode())
        with self.assertRaises(ValueError):
            verify(other,sha(manifest))
        p = subprocess.run([executable,*self.cmd("verify",pin=sha(manifest))[1:]],
                           env=RUNTIME_ENV,capture_output=True,timeout=10)
        self.assertNotEqual(p.returncode,0)
        self.assertIn(b"backend tool measurement mismatch",p.stderr)

    def test_confirmed_finalize_only_once(self):
        prior = self.init()["head"]
        current = self.act(prior,READ)["head"]
        marker = self.anchor / "HEAD"
        rewrite_fixture(marker,json.dumps({"confirmed":{"parent":prior,"head":current}},
                                           separators=(",",":")).encode())
        self.invoke("verify",reject=True)
        self.invoke("finalize","--expect-head",current,reject=True)
        result = self.invoke("finalize","--expect-head",prior)
        self.assertEqual((result["head"], result["spent"]),(current,1))
        self.invoke("finalize","--expect-head",prior,reject=True)
        self.assertEqual(self.invoke("verify")["head"],current)

    def test_stale_data_alias_and_truncation(self):
        head = self.init()["head"]
        tape = self.store / "ledger.json"
        old = tape.read_bytes()
        new = self.act(head,READ)["head"]
        latest = rewrite_fixture(tape, old)
        self.invoke("verify",reject=True)
        rewrite_fixture(tape, latest)
        path = self.store / "live/work.txt"
        before = rewrite_fixture(path, b"tampered\n")
        self.act(new,READ,reject=True)
        rewrite_fixture(path,before)
        self.invoke("verify","--expect-head",new)
        path.rename(self.home / "original")
        path.symlink_to(self.home / "original")
        self.invoke("verify",reject=True)

    def test_hardlinked_input_and_wrong_policy(self):
        (self.home / "also").hardlink_to(self.workspace / "work.txt")
        self.init(reject=True)
        self.assertFalse(self.store.exists())
        self.config["files"] = [POLICY]
        self.config["artifact"] = POLICY
        self.config["checks"] = [{"key":POLICY,"expected":"invalid"}]
        self.init(reject=True)
        self.assertFalse(self.store.exists())

    def test_sensitive_and_missing_path_inputs(self):
        for key in ["case/.env", "credentials.json", "/tmp/file", "../file", "proxy/cargo.lock",
                    "work.TXT", "not-here", ".git/config", "some//file", "bad.key"]:
            self.config["files"] = ["work.txt", key]
            self.init(reject=True)
            self.assertFalse(self.store.exists())

    def test_immutable_and_version_binding(self):
        head = self.init()["head"]
        wrong = dict(EDIT,version=1)
        result = self.act(head,dict(READ,key=POLICY),dict(EDIT,key=POLICY),READ,wrong,EDIT,
                          wrong,READ,EDIT,TEST,STOP)
        self.assertEqual((result["denied"],result["spent"],result["stopped"]),(4,4,True))
        self.assertEqual(sha(self.store / "live" / POLICY),sha(ROOT / POLICY))

    def test_force_requires_operator_and_is_consumed(self):
        self.config["branches"] = ["demo"]
        first = self.init()
        op = dict(PUSH,branch="demo",force=True)
        refused = self.act(first["head"],op)
        self.assertEqual(refused["denied"],1)
        # A local fixture console, no remote and no user branch.
        ready = self.invoke("approve","--expect-head",first["head"],"--branch","demo")
        self.assertEqual(ready["spent"],0)
        final = self.act(ready["head"],op,op,STOP)
        self.assertEqual((final["denied"],final["spent"],final["stopped"]),(1,1,True))

    def test_current_artifact_only(self):
        self.config["branches"] = ["demo"]
        original = self.init()
        consent = self.invoke("approve","--expect-head",original["head"],"--branch","demo")
        result = self.act(consent["head"],READ,EDIT,TEST,dict(PUSH,branch="demo",force=True),STOP)
        self.assertEqual((result["denied"],result["spent"]),(1,2))

    def test_budget_and_restart(self):
        result = self.act(self.init()["head"],*([READ]*100))
        self.assertEqual(result["spent"],100)
        result = self.act(result["head"],READ,STOP)
        self.assertEqual((result["spent"],result["denied"],result["stopped"]),(100,1,True))

    def test_no_downgrade(self):
        for op in ("exec","codex-exec","hook","proxy","simulate","reset","protocol-serve"):
            p = subprocess.run([RELEASE / "agents-lean",op,"--help"],env=RUNTIME_ENV,
                               capture_output=True,timeout=5)
            self.assertNotEqual(p.returncode,0)
            self.assertIn(b"only supports the l1 command",p.stderr)
        p = subprocess.run([RELEASE / "agent-guard-kernel"],input=b'{"cmd":"protocolPresets"}\n',
                           env=RUNTIME_ENV,capture_output=True,timeout=5)
        self.assertNotEqual(p.returncode,0)
        self.assertEqual(p.stdout,b"")
        self.invoke("verify",pin="f"*64,reject=True)
        self.invoke("verify","--observe",reject=True)
        self.invoke("verify","--expect-build",PIN,reject=True)
        self.invoke("verify",env=dict(RUNTIME_ENV,AGENT_GUARD_SIMULATION="1"),reject=True)
        self.invoke("verify","--kernel",RELEASE / "agent-guard-kernel",reject=True)

    def test_client_pipe_ids_handoff_and_cross_connection_budget(self):
        head0 = self.init()["head"]

        def open_client(head, timeout_secs=10):
            proc = subprocess.Popen(
                self.cmd("client", "--expect-head", head, "--timeout-secs", str(timeout_secs)),
                env=RUNTIME_ENV, cwd="/", stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, text=True,
            )
            ready = json.loads(proc.stdout.readline())
            self.assertEqual(ready["event"], "ready")
            self.assertEqual((ready["minId"], ready["maxAttempts"]), (1, 256))
            return proc, ready

        def send_client(proc, raw):
            if not isinstance(raw, str):
                raw = json.dumps(raw, separators=(",", ":"), ensure_ascii=False)
            proc.stdin.write(raw + "\n")
            proc.stdin.flush()
            row = json.loads(proc.stdout.readline())
            self.assertEqual(row["event"], "reply")
            return row

        # Connection 1: reject forged/malformed/non-local/replayed frames, allow read, block concurrent writer.
        p1, r1 = open_client(head0)
        try:
            self.assertEqual(r1["port"], 0)
            for bad in [
                {"id": 0, "revision": 0, "action": READ},  # id < minId (1)
                {"id": 1, "revision": 0, "action": PUSH},
                {"id": 1, "revision": 0, "action": {"op": "fetch", "host": "docs.rs"}},
                {"id": 1, "revision": 0, "action": EDIT},  # blind edit
                {"id": 1, "revision": 0, "action": READ, "port": 0},
                {"id": 1, "revision": 0, "action": READ, "role": "admin"},
                r'{"id":1,"i\u0064":1,"revision":0,"action":{"op":"read","key":"work.txt"}}',
                '{"id":1.0,"revision":0,"action":{"op":"read","key":"work.txt"}}',
            ]:
                rep = send_client(p1, bad)
                self.assertFalse(rep["reply"]["ok"], bad)
                self.assertEqual(rep["head"], head0)
            ok = send_client(p1, {"id": 1, "revision": 0, "action": READ})
            self.assertTrue(ok["reply"]["ok"])
            head1 = ok["head"]
            self.assertNotEqual(head1, head0)
            # Replay id=1 must be refused even with updated revision=1.
            replayed = send_client(p1, {"id": 1, "revision": 1, "action": READ})
            self.assertFalse(replayed["reply"]["ok"])
            self.assertEqual(replayed["head"], head1)
            # Concurrent second writer holding lock must fail closed.
            self.invoke("client", "--expect-head", head1, reject=True)
            p1.stdin.close()
            closed1 = json.loads(p1.stdout.readline())
            self.assertEqual((closed1["event"], closed1["reason"], closed1["head"]), ("closed", "eof", head1))
            self.assertEqual(p1.wait(timeout=10), 0)
        finally:
            if p1.poll() is None:
                p1.kill()
                p1.wait()

        # Stale head0 rejected on reconnect.
        self.invoke("client", "--expect-head", head0, reject=True)

        # Connection 2 (handoff): cannot reuse Connection 1's read; must re-read, then edit/test/stop.
        p2, r2 = open_client(head1)
        try:
            self.assertEqual(r2["port"], 1)
            self.assertFalse(send_client(p2, {"id": 1, "revision": 1, "action": EDIT})["reply"]["ok"])
            self.assertTrue(send_client(p2, {"id": 1, "revision": 1, "action": READ})["reply"]["ok"])
            self.assertTrue(send_client(p2, {"id": 2, "revision": 2, "action": EDIT})["reply"]["ok"])
            self.assertFalse(send_client(p2, {"id": 3, "revision": 3, "action": STOP})["reply"]["ok"])
            self.assertTrue(send_client(p2, {"id": 3, "revision": 3, "action": TEST})["reply"]["ok"])
            done = send_client(p2, {"id": 4, "revision": 4, "action": STOP})
            self.assertTrue(done["reply"]["ok"] and done["reply"]["stopped"])
            closed2 = json.loads(p2.stdout.readline())
            self.assertEqual((closed2["event"], closed2["reason"], closed2["stopped"]), ("closed", "stopped", True))
            self.assertEqual(p2.wait(timeout=10), 0)
        finally:
            if p2.poll() is None:
                p2.kill()
                p2.wait()

        final = self.invoke("verify", "--require-stopped", "--expect-head", closed2["head"])
        self.assertEqual((final["revision"], final["spent"], final["stopped"]), (5, 3, True))
        frames = [r["frame"] for r in json.loads((self.store / "ledger.json").read_bytes())["records"]]
        self.assertEqual([f["port"] for f in frames], [0, 1, 1, 1, 1])

    def test_client_request_id_overflow_and_final_effect(self):
        head = self.init()["head"]
        def frame(identity):
            return json.dumps(dict(id=identity, revision=0, action=READ), separators=(",", ":")) + "\n"

        # Overflow must be rejected before prepare. One blind edit is denied
        # without consuming ID 1. The very last frame still commits once.
        bad = json.dumps(dict(id=1, revision=0, action=EDIT)) + "\n"
        data = frame((1 << 64) - 1) + bad + frame(0) * 253 + frame(1)
        p = subprocess.run(self.cmd("client", "--expect-head", head), input=data, text=True,
                           env=RUNTIME_ENV, cwd="/", capture_output=True, timeout=15)
        self.assertEqual(p.returncode, 0, p.stderr)
        rows = [json.loads(row) for row in p.stdout.splitlines()]
        self.assertEqual(len(rows), 258)
        for row in rows[1:-2]:
            self.assertFalse(row["reply"]["ok"])
            self.assertEqual(row["head"], head)
        self.assertTrue(rows[-2]["reply"]["ok"])
        self.assertEqual(rows[-2]["head"], rows[-1]["head"])
        self.assertEqual((rows[-1]["reason"], rows[-1]["attempts"]), ("attempt_limit", 256))
        new = self.invoke("verify", "--expect-head", rows[-1]["head"])
        self.assertEqual((new["revision"], new["spent"]), (1, 1))

    def test_client_timeout_attempt_limit_and_budget_across_reconnects(self):
        # 1) Idle timeout while holding lock closes cleanly and reports updated head.
        head = self.init()["head"]
        p = subprocess.Popen(
            self.cmd("client", "--expect-head", head, "--timeout-secs", "1"),
            env=RUNTIME_ENV, cwd="/", stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True,
        )
        try:
            self.assertEqual(json.loads(p.stdout.readline())["event"], "ready")
            p.stdin.write(json.dumps({"id": 1, "revision": 0, "action": READ}) + "\n")
            p.stdin.flush()
            rep = json.loads(p.stdout.readline())
            self.assertTrue(rep["reply"]["ok"])
            head1 = rep["head"]
            # Stall without closing stdin -> supervisor must timeout and release lock.
            closed = json.loads(p.stdout.readline())
            self.assertEqual((closed["event"], closed["reason"], closed["head"]), ("closed", "timeout", head1))
            self.assertEqual(p.wait(timeout=5), 0)
        finally:
            if p.poll() is None:
                p.kill()
                p.wait()
        self.assertEqual(self.invoke("verify", "--expect-head", head1)["revision"], 1)

        # 2) Attempt limit (256 frames) closes the connection cleanly, and budget survives reconnects.
        # Spend remaining 99 reads across two connections (49 + 50), then verify 101st read is denied.
        rev = 1
        cur = head1
        for count in (49, 50):
            p = subprocess.Popen(
                self.cmd("client", "--expect-head", cur, "--timeout-secs", "10"),
                env=RUNTIME_ENV, cwd="/", stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, text=True,
            )
            try:
                self.assertEqual(json.loads(p.stdout.readline())["event"], "ready")
                for i in range(1, count + 1):
                    p.stdin.write(json.dumps({"id": i, "revision": rev, "action": READ}) + "\n")
                    p.stdin.flush()
                    row = json.loads(p.stdout.readline())
                    self.assertTrue(row["reply"]["ok"])
                    cur = row["head"]
                    rev += 1
                p.stdin.close()
                closed = json.loads(p.stdout.readline())
                self.assertEqual(closed["reason"], "eof")
                self.assertEqual(p.wait(timeout=10), 0)
            finally:
                if p.poll() is None:
                    p.kill()
                    p.wait()

        # Connection 4: 101st charged action denied, and 256 denied frames hit attempt_limit.
        p = subprocess.Popen(
            self.cmd("client", "--expect-head", cur, "--timeout-secs", "10"),
            env=RUNTIME_ENV, cwd="/", stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True,
        )
        try:
            self.assertEqual(json.loads(p.stdout.readline())["event"], "ready")
            for i in range(1, 257):
                p.stdin.write(json.dumps({"id": i, "revision": rev, "action": READ}) + "\n")
                p.stdin.flush()
                row = json.loads(p.stdout.readline())
                self.assertFalse(row["reply"]["ok"])
                self.assertEqual(row["head"], cur)
            closed = json.loads(p.stdout.readline())
            self.assertEqual((closed["reason"], closed["attempts"], closed["denied"]), ("attempt_limit", 256, 256))
            self.assertEqual(p.wait(timeout=10), 0)
        finally:
            if p.poll() is None:
                p.kill()
                p.wait()

    def test_unix_socket_serve_os_ucred_private_head_and_timeout(self):
        head0 = self.init()["head"]
        sock_dir = Path(tempfile.mkdtemp(prefix="l1-sock-", dir="/private/tmp")).resolve()
        self.addCleanup(lambda: shutil.rmtree(sock_dir, ignore_errors=True))

        self.invoke("serve", "--expect-head", head0, "--socket", sock_dir / "missing.sock", reject=True)
        self.invoke("serve", "--expect-head", head0, "--socket", sock_dir / "bad.sock",
                    "--allow-peer-pid", "0", reject=True)
        public = sock_dir / "public"
        public.mkdir()
        public.chmod(0o755)
        self.invoke("serve", "--expect-head", head0, "--socket", public / "bad.sock",
                    "--allow-peer-pid", "1", reject=True)

        # 1) Unauthorized peer PID rejected via OS LOCAL_PEERPID.
        bad_sock = sock_dir / "reject.sock"
        srv = subprocess.Popen(
            self.cmd("serve", "--expect-head", head0, "--socket", bad_sock,
                     "--allow-peer-pid", "1", "--timeout-secs", "5"),
            env=RUNTIME_ENV, cwd="/", stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            listening = json.loads(srv.stdout.readline())
            self.assertEqual((listening["event"], listening["peerAuth"]), ("listening", "os-ucred+peerpid"))
            helper = subprocess.run(
                [sys.executable, "-c",
                 "import socket,sys; s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.recv(16); s.close()",
                 str(bad_sock)],
                timeout=5, capture_output=True,
            )
            self.assertEqual(helper.returncode, 0)
            self.assertNotEqual(srv.wait(timeout=5), 0)
            self.assertIn("unauthorized peer pid", srv.stderr.read())
            self.assertFalse(bad_sock.exists())
        finally:
            if srv.poll() is None:
                srv.kill()
                srv.wait()

        # 2) Real child peer over OS-authenticated Unix socket: private head never exposed to peer.
        ok_sock = sock_dir / "peer.sock"
        peer_script = """
import json, socket, sys
sock_path = sys.argv[1]
edit_text = sys.argv[2]
assert sys.stdin.readline().strip() == "ready"
with socket.socket(socket.AF_UNIX) as s:
    s.settimeout(5)
    s.connect(sock_path)
    f = s.makefile("rwb", buffering=0)
    ready = json.loads(f.readline().decode())
    assert ready["event"] == "ready"
    assert "head" not in ready and "port" not in ready and "epoch" not in ready
    def req(obj):
        f.write((json.dumps(obj, separators=(",", ":"), ensure_ascii=False) + "\\n").encode())
        row = json.loads(f.readline().decode())
        assert "head" not in row
        return row
    assert not req({"id": 1, "revision": 0, "action": {"op": "push", "branch": "main", "force": False}})["ok"]
    assert not req({"id": 1, "revision": 0, "action": {"op": "edit", "key": "work.txt", "version": 0, "text": edit_text}})["ok"]
    r1 = req({"id": 1, "revision": 0, "action": {"op": "read", "key": "work.txt"}})
    assert r1["ok"] and r1["result"]["text"] == "draft\\n"
    assert not req({"id": 1, "revision": 1, "action": {"op": "read", "key": "work.txt"}})["ok"]
    r2 = req({"id": 2, "revision": 1, "action": {"op": "edit", "key": "work.txt", "version": 0, "text": edit_text}})
    assert r2["ok"]
    r3 = req({"id": 3, "revision": 2, "action": {"op": "test"}})
    assert r3["ok"] and r3["result"]["executed"] == 2
    r4 = req({"id": 4, "revision": 3, "action": {"op": "stop"}})
    assert r4["ok"] and r4["stopped"]
"""
        peer = subprocess.Popen(
            [sys.executable, "-c", peer_script, str(ok_sock), EDIT["text"]],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        self.addCleanup(lambda: peer.poll() is None and (peer.kill(), peer.wait()))
        srv = subprocess.Popen(
            self.cmd("serve", "--expect-head", head0, "--socket", ok_sock,
                     "--allow-peer-pid", str(peer.pid), "--timeout-secs", "10"),
            env=RUNTIME_ENV, cwd="/", stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            listening = json.loads(srv.stdout.readline())
            self.assertEqual(listening["event"], "listening")
            peer_out, peer_err = peer.communicate(input="ready\n", timeout=15)
            self.assertEqual(peer.returncode, 0, peer_err + peer_out)
            summary = json.loads(srv.stdout.readline())
            self.assertEqual(srv.wait(timeout=10), 0, srv.stderr.read())
            self.assertFalse(ok_sock.exists())
            self.assertEqual(summary["transport"], "unix-os-ucred")
            self.assertEqual(summary["closedReason"], "stopped")
            self.assertEqual(summary["peer"]["pid"], peer.pid)
            self.assertEqual(summary["peer"]["uid"], os.geteuid())
            self.assertEqual((summary["revision"], summary["spent"], summary["stopped"], summary["denied"]),
                             (4, 2, True, 3))
            self.invoke("verify", "--require-stopped", "--expect-head", summary["head"])
        finally:
            if srv.poll() is None:
                srv.kill()
                srv.wait()

        # 3) Stalled Unix socket peer hits reliable timeout, removes socket, releases lock.
        stall_store = self.home / "stall-volume"
        stall_anchor = self.home / "stall-anchor"
        cfg = self.home / "stall-config.json"
        write(cfg, self.config)
        init_cmd = [str(RELEASE / "agents-lean"), "l1", "init", "--store", str(stall_store),
                    "--anchor", str(stall_anchor), "--expect-build", PIN,
                    "--workspace", str(self.workspace), "--config", str(cfg)]
        stall_head = json.loads(subprocess.check_output(init_cmd, env=RUNTIME_ENV, cwd="/", text=True))["head"]
        stall_sock = sock_dir / "stall.sock"
        staller = subprocess.Popen(
            [sys.executable, "-c",
             "import socket,sys,time; sys.stdin.readline(); s=socket.socket(socket.AF_UNIX); "
             "s.connect(sys.argv[1]); s.recv(4096); time.sleep(3)", str(stall_sock)],
            stdin=subprocess.PIPE,
        )
        self.addCleanup(lambda: staller.poll() is None and (staller.kill(), staller.wait()))
        srv = subprocess.Popen(
            [str(RELEASE / "agents-lean"), "l1", "serve", "--store", str(stall_store),
             "--anchor", str(stall_anchor), "--expect-build", PIN,
             "--expect-head", stall_head, "--socket", str(stall_sock),
             "--allow-peer-pid", str(staller.pid), "--timeout-secs", "1"],
            env=RUNTIME_ENV, cwd="/", stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            self.assertEqual(json.loads(srv.stdout.readline())["event"], "listening")
            staller.stdin.close()
            summary = json.loads(srv.stdout.readline())
            self.assertEqual(srv.wait(timeout=5), 0)
            staller.terminate()
            staller.wait(timeout=5)
            self.assertEqual(summary["closedReason"], "timeout")
            self.assertEqual(summary["head"], stall_head)
            self.assertFalse(stall_sock.exists())
        finally:
            if srv.poll() is None:
                srv.kill()
                srv.wait()

    def test_check_topology_confinement_and_union_counterexample(self):
        confined_layout = {"roots": [0], "transfers": [[0, 1]], "trusted": [0, 1]}
        good_plan = {k: confined_layout for k in
                     ("files", "network", "git", "control", "inherited", "process", "anchor")}
        good_file = self.home / "topology-ok.json"
        write(good_file, good_plan)
        p = subprocess.run(
            [str(RELEASE / "agents-lean"), "l1", "check-topology", "--expect-build", PIN,
             "--manifest", str(good_file)],
            env=RUNTIME_ENV, cwd="/", capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertTrue(json.loads(p.stdout)["confined"])

        leaked_plan = dict(good_plan, files={"roots": [0], "transfers": [[0, 1], [1, 2]], "trusted": [0, 1]})
        bad_file = self.home / "topology-bad.json"
        write(bad_file, leaked_plan)
        p = subprocess.run(
            [str(RELEASE / "agents-lean"), "l1", "check-topology", "--expect-build", PIN,
             "--manifest", str(bad_file)],
            env=RUNTIME_ENV, cwd="/", capture_output=True, text=True, timeout=15,
        )
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("authority topology not confined", p.stderr)
        body = json.loads(p.stdout)
        self.assertFalse(body["confined"])
        self.assertEqual(body["violations"]["files"], [0, 1, 2])


def main():
    global RELEASE, PIN, OUTPUT
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--release", type=Path)
    mode.add_argument("--build", action="store_true", help="build and measure a fresh test installation")
    parser.add_argument("--expect-build")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--prove-run", action="store_true",
                        help="also export a separate proof for one real fixture and check refusals")
    args = parser.parse_args()
    if args.build:
        if args.expect_build:
            parser.error("--expect-build is for an existing installation")
        RELEASE = Path(tempfile.mkdtemp(prefix="l1-package-",dir="/private/tmp")).resolve() / "release"
        PIN = build(RELEASE)
        print(f"Test installation in {RELEASE}\nBuild pin {PIN}", flush=True)
    else:
        if not args.expect_build:
            parser.error("an existing installation requires --expect-build")
        RELEASE, PIN = args.release.resolve(), args.expect_build
    verify(RELEASE,PIN)
    if args.out:
        OUTPUT = args.out.resolve()
        OUTPUT.mkdir(mode=0o700,parents=True,exist_ok=False)
    else:
        OUTPUT = Path(tempfile.mkdtemp(prefix="l1-deployment-")).resolve()
    print(f"Test records in {OUTPUT}",flush=True)
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    if not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful():
        sys.exit(1)
    if args.prove_run:
        from l1_run_proof import run_proof
        run_proof(RELEASE, PIN, OUTPUT / "observed")


if __name__ == "__main__":
    main()
