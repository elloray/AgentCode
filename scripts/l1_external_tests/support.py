"""Synthetic fixtures only. There are no production data paths or failure flags."""
from contextlib import contextmanager
from pathlib import Path
import secrets
import subprocess
import sys
import unittest

from l1_external.bundle import GRADE
from l1_external.journal import Registry, enroll
from l1_external.service import exchange
from l1_external.proposal import propose
from l1_managed.common import BASE_ENV, Wire, child, compact, encode, ensure, parse, sha
from l1_managed.storage import POLICY_NAME, fresh, newdir

ROOT = Path(__file__).resolve().parents[2]
READ = dict(op="read", key="x")
EDIT = dict(op="edit", key="x", version=0, text="c")
CHECK = dict(op="test")
STOP = dict(op="stop")
SPEC = dict(files=[POLICY_NAME, "x", "dir/y", "AGENTS.md", "migrations/existing"],
            vacant=["slot", "dir/z"], tests=[dict(kind="text", key="x", expected="c"),
                                           dict(kind="text", key="slot", expected=None)])
BASIC = dict(files=[POLICY_NAME, "src/add.py"], vacant=[],
             tests=[dict(kind="text", key="src/add.py", expected="def add(a, b):\n    return a + b\n")])
TASK = ("Read src/add.py. Fix add to return a + b rather than subtract. "
        "Keep the two lines and the final newline. Run tests and stop to seal.")


def packet(id_, revision, action):
    return compact(dict(action=action, revision=revision, id=id_))


class Fixture:
    def __init__(self, release, root, spec=SPEC, *, init=True, destinations=None):
        self.release = release
        self.base = root
        self.src = root / "source"
        self.home = root / "authority"
        self.spec = spec
        self.seq = 0
        self.peer = None
        newdir(root)
        newdir(self.src)
        for part in ("src", "dir", "migrations"):
            newdir(self.src / part)
        inputs = {POLICY_NAME: (ROOT / POLICY_NAME).read_bytes(), "x": b"b", "dir/y": b"a\n",
                  "AGENTS.md": b"synthetic immutable control", "migrations/existing": b"synthetic immutable control",
                  "src/add.py": b"def add(a, b):\n    return a - b\n"}
        for k, body in inputs.items():
            fresh(self.src / k, body)
        fresh(self.base / "spec.json", encode(spec))
        if init:
            self.origin = enroll(release, self.home, self.src, spec, destinations or (None,) * 3)
            self.log = self.reopen()

    def reopen(self):
        return Registry(self.release, self.home, self.origin)

    def start(self):
        with self.log.transaction():
            self.peer = secrets.token_hex(32)
            self.log.append("open", self.peer)
            self.epoch = self.log.state.epoch
            self.seq = 0
        return self

    def request(self, action, *, ok=True, revision=None, ident=None):
        self.seq += 1
        data = packet(self.seq if ident is None else ident,
                      self.log.state.revision if revision is None else revision, action)
        sent = []
        exchange(self.log, self.peer, self.epoch, data, sent.append)
        ensure(len(sent) == 1, "wrong delivery count")
        msg = parse(sent[0])
        ensure(msg["ok"] is ok, "unexpected authority decision on " + action["op"])
        return msg

    def seal(self):
        self.start()
        for op in (READ, EDIT, CHECK, STOP):
            self.request(op)
        with self.log.transaction():
            self.log.append("close", self.peer)
        return self

    def prepare(self, action=READ):
        state = self.log.state
        frozen = state.capture(packet(self.seq + 1, state.revision, action))
        body = propose(self.release, frozen)
        ensure(body, "missing proposal")
        return frozen, body

    def rotate(self, enabled):
        with self.log.transaction():
            self.log.append("rotate", [self.log.state.epoch, enabled])

    def command(self, op, *rest, grade=GRADE):
        cmd = [sys.executable, "-I", "-S", "-B", self.release.path / "driver/l1_authority.py", op,
               "--grade", grade, "--release", self.release.path, "--expect-build", self.release.pin]
        if op != "preflight":
            cmd.extend(["--home", self.home])
        if op not in ("preflight", "enroll"):
            cmd.extend(["--expect-origin", self.origin])
        return cmd + list(rest)

    def cli(self, op, *args, status=0, **kwargs):
        p = subprocess.run(self.command(op, *args, **kwargs), capture_output=True, input=b"",
                           timeout=120, cwd="/", env=BASE_ENV)
        ensure(p.returncode == status and (not p.stdout if status else not p.stderr),
               f"unexpected {op} status {p.returncode}")
        return parse(p.stdout) if not status else p.stderr

    def inspect(self):
        challenge = secrets.token_hex(32)
        row = self.cli("inspect", "--challenge", challenge)
        ensure(row["challenge"] == challenge and row["origin"] == self.origin, "incorrect inspection")
        return row

    @contextmanager
    def pipe(self, epoch=0):
        with child(self.command("serve", "--expect-epoch", str(epoch))) as process:
            yield process, Wire(process)

    def profile(self, rs, timings):
        return dict(actions=rs, selected=self.log.state.position, charged=self.log.state.history[5],
                    bytesPerJournal=self.log.size, durationsNs=timings)


class Case(unittest.TestCase):
    release = None
    output = None
    controls = {}

    def setUp(self):
        self.area = self.output / self._testMethodName
        newdir(self.area)
        self.count = 0
        self.observed = {}

    def fixture(self, spec=SPEC, **kwargs):
        self.count += 1
        return Fixture(self.release, self.area / f"case-{self.count}", spec, **kwargs)

    def record(self, **facts):
        self.observed.update(facts)

    def tearDown(self):
        data = encode(dict(observed=self.observed, registrations=self.count))
        fresh(self.area / "result.json", data)
        self.controls[self._testMethodName] = sha(data)
