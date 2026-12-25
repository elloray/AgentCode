#!/usr/bin/env python3
"""Check the real JSON boundary, including capture and recovery faults."""
import argparse
import json
from pathlib import Path
import random
import subprocess
import sys
import unittest

ISOLATION = dict.fromkeys("files network git control inherited process anchor".split(), True)
SECRET_LABEL = "synthetic/value.env"
START = [{"key": "work.txt", "text": "old", "version": 0},
         {"key": SECRET_LABEL, "text": "nonsecret fixture", "version": 0}]
SETUP = {"files": START, "epoch": "unit-test", "artifact": "work.txt",
         "checks": [{"key":"work.txt","expected":"new"}],
         "branches": ["main"], "hosts": ["docs.rs", "api.github.com"]}
PINS = dict.fromkeys("build kernel supervisor worker program proofs git curl python suite".split(), "1"*64)
PINS.update(policy="7fe8de6c58238bef5c704278147a9850d9453a836168ea563f8d3d6339531b7a",platform="fixture")
BOOT = {"setup": SETUP, "observed": START, "isolation": ISOLATION, "approved": PINS, "measured": PINS}
READ = {"op":"read","key":"work.txt"}
EDIT = {"op":"edit","key":"work.txt","text":"new","version":0}
AFTER = [dict(START[0],text="new",version=1), START[1]]


def req(base, action, before=START, port=0, **changes):
    frame = {"base":base, "port":port, "epoch":"unit-test", "source":{"agent":action}}
    frame.update(changes)
    return {"cmd":"prepare","frame":frame,"observed":before}


def ack(request, observed=None):
    value = dict(request,cmd="confirm")
    if observed is not None:
        value["observed"] = observed
    return value


class Reference:
    """Independent state oracle for the measured protocol. No host I/O."""

    def __init__(self, boot):
        self.files = boot["observed"]
        self.setup = boot["setup"]
        self.port = self.rev = self.spent = 0
        self.tainted = self.dirty = self.tested = self.stopped = False
        self.consent = None
        self.seen = {}
        self.messages = []
        self.expected = []

    def object(self, key):
        return next((x for x in self.files if x["key"] == key), None)

    def report(self, status, frame=None):
        return dict(status=status, serial=self.rev, files=self.files, spent=self.spent,
                    stopped=self.stopped, frame=frame)

    def attempt(self, action, *, port=None, stale=False, old_epoch=False):
        port = self.port if port is None else port
        message = req(self.rev + int(stale), action, self.files, port=port)
        frame = message["frame"]
        if old_epoch:
            frame["epoch"] = "previous-session"
        op = action["op"]
        if op == "approve":
            frame["source"] = {"approval": action["branch"]}
        self.messages.append(message)
        key = action.get("key")
        item = self.object(key)
        branch = action.get("branch")
        metered = op in {"read", "edit", "fetch", "push"}
        valid = not (stale or old_epoch or self.stopped or (metered and self.spent == 100))
        valid &= port in {self.port, self.rev}
        if op in {"read", "edit"}:
            valid &= item is not None
        if op == "edit":
            valid &= key.lower() not in {"agents.md", "agent-protocol.md", "proxy/cargo.lock"}
            valid &= not key.lower().startswith(("migrations", ".github/workflows"))
            valid &= item is not None and self.seen.get((port, key)) == item["version"] == action["version"]
        if op in {"approve", "push"}:
            valid &= branch in self.setup["branches"]
        if op == "push":
            valid &= (branch not in {"main", "master", "production"} or self.tested)
            valid &= not action["force"] or branch == self.consent
        if op in {"fetch", "push"}:
            valid &= not self.tainted
        if op == "fetch":
            valid &= action["host"] in self.setup["hosts"]
        if op == "test":
            valid &= all(self.object(c["key"])["text"] == c["expected"] for c in self.setup["checks"])
        if op == "stop":
            valid &= not self.dirty
        if not valid:
            self.expected.append({"status": "denied"})
            return
        self.port = port
        self.rev += 1
        self.spent += int(metered)
        if op == "read":
            self.seen[port, key] = item["version"]
            self.tainted |= key == SECRET_LABEL
        elif op == "edit":
            self.files = [dict(x, version=x["version"]+1, text=action["text"]) if x == item else x
                          for x in self.files]
            self.dirty, self.tested = True, False
            self.consent = None
        elif op == "test":
            self.tested, self.dirty = True, False
        elif op == "approve":
            self.consent = branch
        elif op == "push":
            self.consent = None
        elif op == "stop":
            self.stopped = True
        self.expected.append(self.report("issued", frame))
        receipt = ack(message, self.files)
        if op == "test":
            receipt["tests"] = dict(exit=0, executed=2, tested=self.files)
        self.messages.append(receipt)
        self.expected.append(self.report("confirmed"))

    def inspect(self):
        self.messages.append(dict(cmd="inspect", observed=self.files))
        self.expected.append(self.report("checked"))


class Kernel(unittest.TestCase):
    def feed(self,*messages,boot=BOOT,invalid=False):
        data = "\n".join(x if isinstance(x,str) else json.dumps(x) for x in [boot,*messages])+"\n"
        run = subprocess.run([KERNEL,"--l1-runtime"],input=data,text=True,capture_output=True,timeout=8)
        if invalid:
            self.assertNotEqual(run.returncode,0)
            self.assertEqual(run.stdout,"")
            return
        self.assertEqual(run.returncode,0,run.stderr)
        self.assertTrue(run.stdout.endswith("\n"))
        rows = [json.loads(s) for s in run.stdout[:-1].split("\n")]
        self.assertEqual(len(rows), len(messages)+1)
        self.assertEqual(rows[0]["status"],"checked")
        return rows[1:]

    def test_pipe_requires_complete_lines(self):
        boot = json.dumps(BOOT)
        for text, count in [(boot, 0), (boot+"\n"+json.dumps(req(0,READ)), 1)]:
            p = subprocess.run([KERNEL,"--l1-runtime"],input=text,text=True,capture_output=True,timeout=8)
            self.assertNotEqual(p.returncode,0)
            self.assertEqual(len(p.stdout.splitlines()), count)
            self.assertNotIn('"issued"',p.stdout)

    def test_strict_channel_malformed_nested_and_numeric(self):
        message = json.dumps(req(0,READ), separators=(",",":"))
        for bad in [
            message.replace('"op":',r'"op":"read","\u006fp":'),
            message.replace('"port":',r'"port":0,"p\u006frt":'),
            message.replace('"work.txt"',r'"\ud800"'),
            message.replace('"work.txt"',r'"\ud800\u0061"'),
            message.replace('"work.txt"',r'"\udc00"'),
            message.replace('"work.txt"',r'"\u00xx"'),
            message.replace('"work.txt"',r'"\z"'),
            message.replace('"work.txt"','"work\x01"'),
            message + " []", message[:-1], message.replace('"port":0','"port":-0'),
            message.replace('"port":0','"port":01'), message.replace('"port":0','"port":0.0'),
            message.replace('"port":0','"port":0e0'), req(0,READ,port=2**64),
            req(0,READ,port=-1), "["*40 + "0" + "]"*40,
        ]:
            self.assertEqual(self.feed(bad,req(0,READ)),[{"status":"fault"}]*2)
        self.assertEqual(self.feed(req(0,READ,port=2**64-1)),[{"status":"denied"}])
        too_many = [dict(START[0],key=f"item-{n}.txt") for n in range(129)]
        files = [START[0], *too_many]
        self.feed(boot=dict(BOOT,setup=dict(SETUP,files=files),observed=files),invalid=True)

    def test_wire_round_trip_escapes_and_max_text(self):
        read = req(0,READ)
        # Raw transport accepts the full string domain. The production
        # managed-file adapter independently excludes NUL and oversize text.
        for value in ["".join(chr(i) for i in range(32)), "\b\f\r\n\t\"\\/",
                      "🌏\u0301汉字\u2028\u2029", "a" * 32768, "😃" * 8192]:
            edit = req(1,dict(EDIT,text=value))
            after = [dict(AFTER[0],text=value), AFTER[1]]
            for ascii_only in (True,False):
                raw = json.dumps(edit,ensure_ascii=ascii_only,separators=(",",":"))
                result = self.feed(read,ack(read),raw,ack(edit,after))
                self.assertEqual(result[-2]["frame"],edit["frame"])
                self.assertEqual(result[-1]["status"],"confirmed")
                self.assertEqual(result[-1]["files"],after)

    def test_long_string_rejects_bad_suffix(self):
        # The proof-friendly scanner must still inspect the *end* of a
        # multi-kilobyte string, including escaped surrogate pairs.
        read = req(0, READ)
        text = ('{"a":"👋"}\n\\' * 340) + "marker"
        edit = req(1, dict(EDIT, text=text))
        raw = json.dumps(edit, ensure_ascii=True, separators=(",", ":"))
        self.assertEqual(raw.count("marker"), 1)
        for suffix in (r"\udfff", r"\ud800\u1234", r"\ud800\ud800", r"\u00xz", r"\#"):
            bad = raw.replace("marker", suffix)
            result = self.feed(read, ack(read), bad, raw)
            self.assertEqual(result[-2:], [{"status": "fault"}] * 2)
        valid = self.feed(read, ack(read), raw)
        self.assertEqual(valid[-1]["frame"], edit["frame"])

    def test_differential_sessions(self):
        """Check each response, including file bytes and outstanding grant."""
        files = [*START, dict(START[0], key="nested/b.txt"), dict(START[0], key="AGENTS.md")]
        setup = dict(SETUP, files=files, branches=["main", "master", "production", "topic"])
        boot = dict(BOOT, setup=setup, observed=files)
        total = granted = denials = exhausted = 0
        for seed in range(32):
            rng = random.Random(1600 + seed)
            model = Reference(boot)
            send = model.attempt
            force = dict(op="push", branch="main", force=True)
            approve = dict(op="approve", branch="main")
            test = dict(op="test")
            # Force needs operator consent, a passing test, and no intervening edit.
            for action in (approve, READ, EDIT, test, force, approve, force, force):
                send(action)
            for i in range(180):
                if seed % 8 == 0:
                    send(READ)
                    continue
                key = rng.choice(["work.txt", "nested/b.txt", "AGENTS.md", "missing"])
                if i == 90 and seed % 2:
                    send(dict(READ, key=SECRET_LABEL))
                branch = rng.choice([*setup["branches"], "outside"])
                action = rng.choice([
                    READ, dict(READ, key=key), dict(READ, key="nested/b.txt"),
                    dict(EDIT, key=key, version=(model.object(key) or START[0])["version"],
                         text=rng.choice(["new", "old", "雪\n\"\t\\", ""])),
                    dict(EDIT, version=model.object("work.txt")["version"] + rng.randrange(2)),
                    dict(force, branch=branch, force=bool(rng.randrange(2))),
                    dict(approve, branch=branch),
                    dict(op="fetch", host=rng.choice([*setup["hosts"], "outside"])),
                    test, test,
                ])
                send(action, port=rng.choice([model.port]*8 + [model.rev, model.rev+1]),
                     stale=rng.randrange(25) == 0, old_epoch=rng.randrange(40) == 0)
                if i % 45 == 0:
                    model.inspect()
            for action in (dict(op="stop"), READ, dict(EDIT, version=model.object("work.txt")["version"]),
                           test, dict(op="stop"), approve, READ):
                send(action)
            model.inspect()
            actual = self.feed(*model.messages, boot=boot)
            for index, (got, want) in enumerate(zip(actual, model.expected, strict=True)):
                self.assertEqual(got, want, f"seed={seed} index={index} request={model.messages[index]}")
            total += len(actual)
            exhausted += int(model.spent == 100)
            granted += model.rev
            denials += sum(row["status"] == "denied" for row in actual)
        self.assertGreaterEqual(exhausted, 4)
        self.assertGreater(granted, 1000)
        self.assertGreater(denials, 1000)
        print(f"32 sessions, {total} replies, {granted} confirmed, {denials} denied, {exhausted} at budget")

    def test_incomplete_isolation_and_bootstrap(self):
        for name in ISOLATION:
            self.feed(boot=dict(BOOT,isolation={**ISOLATION,name:False}),invalid=True)
        for setting in ({"checks":[]},{"files":START*2},{"artifact":"absent"},{"hosts":["invalid"]}):
            self.feed(boot=dict(BOOT,setup={**SETUP,**setting}),invalid=True)
        self.feed(boot=dict(BOOT,observed=AFTER),invalid=True)

    def test_canonical_identity_and_reserved_names(self):
        for key in ["WORK.TXT", "../file", "dir/../b", "/p", "a//b", "q/", "./a", ".git/config",
                    "a/b.", "a\\b", "a:b", "a\x00b", "work.文", "a/"*12+"b", "x"*97]:
            files = [*START, dict(START[0],key=key)]
            self.feed(boot=dict(BOOT,setup=dict(SETUP,files=files),observed=files),invalid=True)
        for name in ["Main", "main/feature", "-v", "a"*65]:
            self.feed(boot=dict(BOOT,setup=dict(SETUP,branches=[name])),invalid=True)
        for key in ["AgEnTs.Md", "AGENT-protocol.md", "PROXY/CARGO.LOCK",
                    "Migrations/001.sql", ".github/WORKFLOWS/job.yml"]:
            files = [*START, dict(START[0],key=key)]
            boot = dict(BOOT,setup=dict(SETUP,files=files),observed=files)
            read = req(0,dict(READ,key=key),files)
            rows = self.feed(read, ack(read), req(1,dict(EDIT,key=key),files),boot=boot)
            self.assertEqual([x["status"] for x in rows], ["issued","confirmed","denied"])

    def test_artifact_measurements(self):
        for name in PINS:
            self.feed(boot=dict(BOOT,measured={**PINS,name:"0"*64}),invalid=True)
        for invalid in ("a"*63, "G"*64, "F"*64, "a"*63+"\u00e0", " "*64):
            both = dict(PINS, worker=invalid)
            self.feed(boot=dict(BOOT,approved=both,measured=both),invalid=True)
        altered = dict(PINS,policy="0"*64)
        self.feed(boot=dict(BOOT,approved=altered,measured=altered),invalid=True)

    def test_bound_receipt_fields(self):
        read,edit = req(0,READ),req(1,EDIT)
        good = ack(edit, AFTER)
        for changed in [dict(edit["frame"],epoch="stale"),dict(edit["frame"],port=2),
                        dict(edit["frame"],base=0),dict(edit["frame"],source={"agent":dict(EDIT,text="other")})]:
            rows = self.feed(read,ack(read),edit,dict(good,frame=changed),good,req(2,READ,AFTER))
            self.assertEqual(rows[2]["files"],AFTER)
            self.assertEqual(rows[2]["frame"],edit["frame"])
            self.assertEqual([x["status"] for x in rows],
                             ["issued","confirmed","issued","fault","fault","fault"])

    def test_mismatched_physical_readback(self):
        read,edit = req(0,READ),req(1,EDIT)
        for observed in [START,AFTER[:1],[dict(AFTER[0],text="other"),AFTER[1]],AFTER[::-1],
                         [dict(AFTER[0],version=0),AFTER[1]]]:
            rows = self.feed(read,ack(read),edit,ack(edit,observed),req(2,READ,AFTER))
            self.assertEqual(rows[-2:],[{"status":"fault"}]*2)

    def test_native_results_bound_to_readback(self):
        read,edit = req(0,READ),req(1,EDIT)
        test = req(2,{"op":"test"},AFTER)
        prefix = [read,ack(read),edit,ack(edit,AFTER),test]
        evidence = {"exit":0,"executed":2,"tested":AFTER}
        good = dict(ack(test),tests=evidence)
        self.assertEqual(self.feed(*prefix,good)[-1]["status"],"confirmed")
        for bad in [ack(test),dict(good,tests=dict(evidence,executed=0)),
                    dict(good,tests=dict(evidence,exit=1)),dict(good,tests=dict(evidence,tested=START))]:
            self.assertEqual(self.feed(*prefix,bad)[-1]["status"],"fault")

    def test_malformed_and_duplicate_input(self):
        for line in ['{"cmd":"inspect","cmd":"inspect","observed":[]}',"[]","{",
                     {"cmd":"restart"},dict(req(0,READ),extra=True),req(0,{"op":"approve"}),
                     req(0,dict(READ,issuer="host")),req(0,{"op":"test","ok":True})]:
            self.assertEqual(self.feed(line,req(0,READ)),[{"status":"fault"}]*2)

    def test_replay_bad_snapshot_and_missing_receipt(self):
        r = req(0,READ)
        self.assertEqual(self.feed(r,r,ack(r))[1:],[{"status":"fault"}]*2)
        self.assertEqual(self.feed(req(0,READ,AFTER),r),[{"status":"fault"}]*2)
        self.assertEqual(self.feed(r,ack(r),r,req(1,EDIT,port=1),req(1,EDIT,epoch="other"))[2:],
                         [{"status":"denied"}]*3)

    def test_taint_and_allowed_hosts_without_using_network(self):
        secret = req(1,dict(READ,key=SECRET_LABEL))
        fetch = {"op":"fetch","host":"docs.rs"}
        allowed = req(0,fetch)
        rows = self.feed(req(0,dict(fetch,host="invalid")),allowed,ack(allowed),
                         secret,ack(secret),req(2,fetch),req(2,dict(fetch,host="api.github.com")))
        self.assertEqual([r["status"] for r in rows],
                         ["denied","issued","confirmed","issued","confirmed","denied","denied"])

    def test_wrong_version_and_unknown_identity(self):
        r = req(0,READ)
        rows = self.feed(r,ack(r),req(1,dict(EDIT,version=2)),req(1,EDIT,port=88),
                         req(1,dict(READ,key="missing")),req(1,EDIT))
        self.assertEqual(rows[2:5],[{"status":"denied"}]*3)
        self.assertEqual(rows[-1]["status"],"issued")

    def test_managed_response_guard(self):
        def check(op, args):
            run = subprocess.run([KERNEL, "--l1-managed"], input=json.dumps([op, args]) + "\n",
                                 capture_output=True, text=True, timeout=8, check=True)
            self.assertEqual(run.stderr, "")
            return json.loads(run.stdout)

        config = dict(SETUP, hosts=[], branches=[])
        packet = json.dumps(dict(id=9, revision=0, action=READ))
        context = [config, [], 0, 1, packet, START, None]
        pin = "f"*64
        acked = [context, pin, pin, [req(0, READ)["frame"]], START]
        yes = dict(id=9, ok=True, revision=1, stopped=False, result=START[0])
        no = dict(yes, ok=False, revision=0, result=None)
        self.assertIs(check("reply", [acked, json.dumps(yes)]), True)
        self.assertIs(check("refuse", [9, 0, json.dumps(no)]), True)
        for override in [dict(id=8), dict(revision=2), dict(stopped=True), dict(ok=False),
                         dict(result=START[1]), dict(result=dict(START[0], text=None)),
                         dict(result=dict(START[0], version=1)), dict(result=dict(START[0], private=True)),
                         dict(result={"executed": 1}), dict(head=pin), dict(result=None)]:
            self.assertIsNone(check("reply", [acked, json.dumps(dict(yes, **override))]))
        for bad in [no | {"result": START[0]}, no | {"ok": True}, no | {"head": pin}, yes]:
            self.assertIsNone(check("refuse", [9, 0, json.dumps(bad)]))
        for changed in [[context, pin, "e"*64, acked[3], START],
                        [context, pin, pin, [], START], [context, pin, pin, acked[3], AFTER]]:
            self.assertIsNone(check("reply", [changed, json.dumps(yes)]))
        self.assertIsNone(check("reply", [acked, json.dumps(yes)[:-1] + ',"id":9}']))

    def test_client_envelope_protocol(self):
        def client_line(port, min_id, attempts, raw, wire):
            if not isinstance(raw, str):
                raw = json.dumps(raw, separators=(",", ":"))
            if not isinstance(wire, str):
                wire = json.dumps(wire, separators=(",", ":"))
            return "client " + json.dumps([port, min_id, attempts, raw, wire], separators=(",", ":"))

        read_raw = {"id": 1, "revision": 0, "action": READ}
        read_wire = req(0, READ)
        edit_raw = {"id": 2, "revision": 1, "action": EDIT}
        edit_wire = req(1, EDIT)
        rows = self.feed(
            client_line(0, 1, 0, read_raw, read_wire),
            ack(read_wire),
            client_line(0, 2, 1, edit_raw, edit_wire),
            ack(edit_wire, AFTER),
        )
        self.assertEqual([r["status"] for r in rows], ["issued", "confirmed", "issued", "confirmed"])
        self.assertEqual(rows[3]["files"], AFTER)

        # Every malformed, replayed, over-limit, mismatched, or non-local envelope must fail closed.
        push_action = {"op": "push", "branch": "main", "force": False}
        fetch_action = {"op": "fetch", "host": "docs.rs"}
        bad_lines = [
            client_line(0, 2, 0, read_raw, read_wire),  # replayed id < minId
            client_line(0, 1, 256, read_raw, read_wire),  # over attempt cap
            client_line(0, 1, 0, {"id": 1, "revision": 0, "action": push_action}, req(0, push_action)),
            client_line(0, 1, 0, {"id": 1, "revision": 0, "action": fetch_action}, req(0, fetch_action)),
            client_line(1, 1, 0, read_raw, read_wire),  # port mismatch
            client_line(0, 1, 0, {"id": (1 << 64) - 1, "revision": 0, "action": READ}, read_wire),
            client_line(0, 1, 0, {"id": 1, "revision": 1, "action": READ}, read_wire),  # revision mismatch
            client_line(0, 1, 0, r'{"id":1,"i\u0064":1,"revision":0,"action":{"op":"read","key":"work.txt"}}', read_wire),
            client_line(0, 1, 0, {"id": 1, "revision": 0, "action": READ, "port": 0}, read_wire),
            client_line(0, 1, 0, {"id": 1, "revision": 0, "action": READ}, req(0, EDIT)),  # action mismatch
            "client [0,1,0]",
        ]
        boot = json.dumps(BOOT, separators=(",", ":"))
        for bad in bad_lines:
            p = subprocess.run([KERNEL, "--l1-runtime"], input=boot + "\n" + bad + "\n",
                               text=True, capture_output=True, timeout=8)
            self.assertNotEqual(p.returncode, 0, bad)
            self.assertNotIn('"issued"', p.stdout, bad)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel",type=Path,required=True)
    KERNEL = parser.parse_args().kernel.resolve(strict=True)
    unittest.main(argv=[sys.argv[0]],verbosity=2)
