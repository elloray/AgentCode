"""Independent policy, boundary, exact-value and adaptive request tests."""
import copy
import random
import sys
from unittest.mock import patch

from l1_external import journal
from l1_external.bundle import CONTRACT, LIMITS
from l1_external.channel import ask, invoke
from l1_external.journal import enroll
from l1_external.proposal import readback
from l1_external.selector import IMAGE, U64
from l1_managed.common import compact, encode, parse, sha
from l1_managed.storage import POLICY_NAME, VACANT, bounded
from .support import CHECK, EDIT, READ, SPEC, STOP, Case, packet


def replace(value, index, change):
    result = copy.deepcopy(value)
    result[index] = change
    return result


class Policy(Case):
    def test_graph(self):
        edges = parse(bounded(self.release.checked(CONTRACT)))["edges"]

        def accepted(g, tag="authority-local"):
            return ask(self.release, "A", "preflight", encode(["control-1", tag, g])) == b"ok"
        self.assertTrue(accepted(edges))
        for i in range(len(edges)):
            self.assertFalse(accepted(edges[:i] + edges[i + 1:]))
        self.assertFalse(accepted(edges + [edges[0]]))
        self.assertFalse(accepted(edges + [["unregistered", "registry"]]))
        self.assertFalse(accepted(edges + [["operator", "guest", "extra"]]))
        self.assertFalse(accepted(edges * 3))
        bad = [["ci", "restore"], ["localAdmin", "platform"], ["helpdesk", "policy"],
               ["backup", "registry"], ["guest", "operator"], ["voteA", "voteB"],
               ["buildB", "voteA"], ["network", "receiverAdmin"], ["desktop", "disclosure"],
               ["sync", "actuator"], ["replica", "observer"], ["automation", "publication"]]
        for edge in bad:
            self.assertFalse(accepted(edges + [edge]))
        for tag in ("", "local", "split-volume", "host-compromised", "authority-local ", "device"):
            self.assertFalse(accepted(edges, tag))
        self.record(omissions=len(edges), forbidden=bad)

    def test_grade(self):
        f = self.fixture()
        self.assertEqual(f.cli("preflight")["guarantees"], LIMITS)
        baseline = f.inspect()
        for op, extra in (("preflight", []), ("serve", ["--expect-epoch", "0"]),
                          ("rotate", ["--expect-epoch", "0", "--state", "revoked"]),
                          ("publish", ["--expect-approval", "a" * 64])):
            f.cli(op, *extra, grade="host-compromised", status=2)
        f.cli("preflight", "--evidence", "untrusted", status=2)
        self.assertEqual(f.inspect()["floor"], baseline["floor"])

    def test_inventory(self):
        f = self.fixture(init=False)
        cases = []
        for forbidden in ("dir/../x", "../x", "/x", ".env", "dir/id_ed25519", "dir/credentials.json",
                          "x/.git", "x", "X", "DIR/k", "foo.pem", "cfg/key.p12", "dir", "migrations/new"):
            s = copy.deepcopy(SPEC)
            s["vacant"].append(forbidden)
            cases.append(s)
        cases.extend([dict(SPEC, tests=[]), dict(SPEC, tests=[dict(kind="python", key="x", expected="c")]),
                      dict(SPEC, tests=[dict(kind="text", key="x", expected=VACANT)]),
                      dict(SPEC, hosts=["arbitrary"]), dict(SPEC, files=["x"])])
        for spec in cases:
            with self.assertRaises((ValueError, OSError)):
                enroll(self.release, f.home, f.src, spec, [None] * 3)
            self.assertFalse(f.home.exists())
        alias = f.src / "alias"
        alias.symlink_to(f.src / "x")
        with self.assertRaises(ValueError):
            enroll(self.release, f.home, f.src, dict(SPEC, files=SPEC["files"] + ["alias"]), [None] * 3)
        self.assertFalse(f.home.exists())
        self.record(excluded=len(cases) + 1)

    def test_requests(self):
        f = self.fixture().start()
        changes = [EDIT, STOP, CHECK, dict(READ, key="../x"), dict(READ, key="X"),
                   dict(READ, key="id_ed25519"), dict(EDIT, key="slot"),
                   dict(op="push", ref="refs/heads/main"), dict(op="open", role="operator"),
                   dict(op="claim"), dict(op="approve"), dict(op="publish"), dict(op="exec"),
                   dict(op="http", host="docs.rs"), dict(CHECK, status=0), dict(READ, epoch=0)]
        for action in changes:
            previous = f.log.state
            denied = f.request(action, ok=False)
            self.assertIsNone(denied["result"])
            self.assertEqual(f.log.state, previous)
        f.request(READ, revision=2, ok=False)
        self.assertEqual(f.request(READ)["result"]["text"], "b")
        f.request(EDIT, ident=1, ok=False)
        f.request(dict(EDIT, version=1), ok=False)
        f.request(dict(EDIT, text=VACANT), ok=False)
        f.request(EDIT)
        f.request(EDIT, ok=False)
        for key in ("AGENTS.md", POLICY_NAME, "migrations/existing"):
            f.request(dict(READ, key=key))
            f.request(dict(EDIT, key=key), ok=False)
        f.request(CHECK)
        f.request(CHECK, ok=False)
        f.request(READ)
        f.request(dict(EDIT, text="b", version=1))
        f.request(STOP, ok=False)
        f.request(CHECK, ok=False)
        f.request(READ)
        f.request(dict(EDIT, text="c", version=2))
        f.request(CHECK)
        f.request(STOP)
        self.assertTrue(f.log.state.history[6])
        self.assertEqual(f.log.state.history[5], 9)
        self.assertEqual((f.src / "x").read_bytes(), b"b")
        self.record(denials=len(changes) + 10, selected=f.log.state.position)

    def test_batch(self):
        f = self.fixture().start()
        f.request(READ)
        f.request(dict(READ, key="slot"))
        move = dict(op="rename", key="x", version=0, to="slot", targetVersion=0)
        f.request(dict(op="batch", changes=[move, EDIT]), ok=False)
        self.assertEqual(f.request(move)["revision"], 4)
        self.assertIsNone(f.request(READ)["result"]["text"])
        self.assertEqual(f.request(dict(READ, key="slot"))["result"]["text"], "b")
        create = dict(op="create", key="x", version=1, text="c")
        delete = dict(op="delete", key="slot", version=1)
        self.assertEqual(f.request(dict(op="batch", changes=[create, delete]))["revision"], 8)
        f.request(CHECK)
        f.request(STOP)
        self.assertEqual(f.log.state.position, 8)
        self.assertEqual(f.log.state.history[5], 8)
        self.assertEqual(f.inspect()["revision"], 10)

    def test_framing(self):
        f = self.fixture()
        raws = [b"", b"\xff", b'{"a":1,"a":2}', b'{"id":true,"revision":0,"action":{}}',
                b'{"id":1,"revision":0,"action":{"op":"read","op":"stop"}}',
                b'{"id":1,"revision":0,"action":{"op":"read","key":"\\ud800"}}',
                b'{"id":1,"revision":0,"action":{},"role":"operator"}', b'{"id":NaN}',
                b'{"id":0,"revision":0,"action":{}}\r', b"x" * 262144]
        for raw in raws:
            with f.pipe() as (process, wire):
                self.assertEqual(wire.receive()["revision"], 0)
                process.stdin.write(raw + b"\n") if len(raw) < 1024 else wire.write(raw)
                process.stdin.close()
                self.assertNotEqual(process.wait(timeout=10), 0)
                self.assertFalse(wire.buffer or process.stdout.read())
        self.assertEqual(f.inspect()["position"], 0)
        self.record(malformed=len(raws))

    def test_untrusted_child(self):
        for cmd in ("import sys; sys.stderr.write('unexpected')",
                    "import sys; sys.stdout.buffer.write(b'x'*8193)",
                    "raise SystemExit(4)", "import time; time.sleep(2)"):
            with self.assertRaises((ValueError, TimeoutError)):
                invoke([sys.executable, "-I", "-S", "-B", "-c", cmd], b"", cap=8192, timeout=0.25)

    def test_votes(self):
        f = self.fixture().start()
        c, body = f.prepare()
        v = parse(body)
        for lane in ("A", "B"):
            self.assertEqual(ask(self.release, lane, "vote", body), lane.encode() + b" " + body)
        wrong = [replace(v, k, alt) for k, alt in ((0, "other"), (1, "b" * 64), (2, -1), (2, U64 + 1),
                 (3, 1), (4, 0), (5, "a" * 64), (6, "null"), (7, "e" * 64),
                 (8, "null"), (9, "c" * 64), (10, 1), (11, packet(1, 0, EDIT)), (12, []), (13, "null"))]
        cmd = parse(v[13])
        for idx, bad in [(0, "publish"), (1, v[7]), (2, 0), (3, v[5]), (4, v[6]),
                         (5, compact(dict(parse(cmd[5]), ok=False)))]:
            wrong.append(replace(v, 13, compact(replace(cmd, idx, bad))))
        page = parse(v[8])
        for change in ("budget", "reply", "policy", "tape", "status", "target", "duplicate"):
            p = copy.deepcopy(page)
            if change == "budget":
                p[2][5] = 0
            elif change == "reply":
                p[2][4] = ["b" * 64, [0], 0]
            elif change == "policy":
                p[2][0][0]["files"][0]["text"] = "unreviewed"
            elif change == "tape":
                p[2][2][0][0]["base"] = 1
            elif change == "status":
                p[2][6] = True
            elif change == "target":
                p[2][3][1]["text"] = "z"
            else:
                p[2][1][0].append(p[2][1][0][0])
            page_bytes = compact(p)
            fake = sha(page_bytes.encode())
            proposal = replace(replace(v, 7, fake), 8, page_bytes)
            proposal[13] = compact(replace(replace(cmd, 3, fake), 4, page_bytes))
            wrong.append(proposal)
        for record in wrong:
            for lane in ("A", "B"):
                self.assertEqual(ask(self.release, lane, "vote", encode(record)), b"deny")
        for idx, bad in ((2, 1), (4, c.handle + 1), (9, "8" * 64)):
            with self.assertRaises(ValueError):
                readback(c, encode(replace(v, idx, bad)))
        self.record(rejectedByBoth=len(wrong), exactBytes=len(body))

    def test_single_fault(self):
        f = self.fixture().start()
        c, body = f.prepare()
        state = f.log.state
        for role in ("A", "B"):
            for bad in (b"", b"ok", b"deny", body, b"A " + body + b" ", b"B " + body + b" "):
                def lane(_, name, op, raw):
                    return bad if name == role else name.encode() + b" " + raw
                with f.log.transaction(), patch.object(journal, "ask", lane):
                    self.assertFalse(f.log.select(c, body))
                self.assertEqual(f.log.state, state)
            # A syntactically valid but illegal page, with every affected byte
            # and locator recomputed. The honest peer still has to refuse.
            v = parse(body)
            page = parse(v[8])
            page[2][5] = 0
            v[8] = compact(page)
            v[7] = sha(v[8].encode())
            cmd = parse(v[13])
            cmd[3:5] = v[7:9]
            v[13] = compact(cmd)
            invalid = encode(v)
            readback(c, invalid)

            def lying(release, name, op, raw):
                return name.encode() + b" " + raw if name == role else ask(release, name, op, raw)

            with f.log.transaction(), patch.object(journal, "ask", lying):
                self.assertFalse(f.log.select(c, invalid))
            self.assertEqual(f.log.state, state)
        with f.log.transaction():
            self.assertTrue(f.log.select(c, body))
            f.log.append("drain", f.peer)
            with self.assertRaises(ValueError):
                f.log.select(c, body)
        self.record(omissionsAndMismatches=12, lyingLanes=2)

    def test_machine(self):
        gate = self.release.selector
        rng = random.Random(23126)
        count = 0
        for mask in range(8):
            for bit in range(65):
                for i in range(3):
                    trusted = (U64, 1023, 1)
                    other = list(trusted)
                    if bit < 64:
                        other[i] ^= 1 << bit
                    actual = gate.decide(trusted, other, bool(mask & 1), bool(mask & 2), bool(mask & 4))
                    self.assertIs(actual, mask == 7 and bit == 64)
                    count += 1
        for _ in range(100000):
            a, b, c, noise = [rng.getrandbits(64) for _ in range(4)]
            mask = rng.choice((7, 0, 3, 4, 5, 6, 8, U64, rng.getrandbits(64)))
            other = rng.choice((a, a ^ 1, a))
            self.assertEqual(gate.entry(a, other, b, b, c, c, noise, mask), c if a == other and mask == 7 else 0)
            count += 1
        gate.check_code()
        self.assertFalse(gate.decide((0, 0, 0), (0, 0, 0), True, True, True))
        for n in (False, U64 + 1, -1, 2.5):
            with self.assertRaises(ValueError):
                gate.decide((n, 0, 1), (n, 0, 1), True, True, True)
        self.record(native=count + 1, bytes=len(IMAGE), image=sha(IMAGE))
