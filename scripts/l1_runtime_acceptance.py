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
