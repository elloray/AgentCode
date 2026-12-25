"""The measured command has two distinct entry points.

Preview is a pure Lean calculation over the original packet, history and
measurements. Issuance remains exclusively in the locked Rust supervisor.
"""
from contextlib import contextmanager
import subprocess

from .common import BASE_ENV, Wire, child, encode, ensure, natural, parse, shape
from .storage import MAX_WIRE, fingerprint, reconstruct

TIMEOUT = 240


def decision(settings, operation, context):
    data = encode([operation, context]) + b"\n"
    ensure(len(data) <= MAX_WIRE, "preflight too large")
    result = subprocess.run([settings.release / "agent-guard-kernel", "--l1-managed"], input=data,
                            env=BASE_ENV, cwd="/", capture_output=True, timeout=30)
    ensure(result.returncode == 0 and not result.stderr and result.stdout.endswith(b"\n")
           and len(result.stdout) <= MAX_WIRE and result.stdout.count(b"\n") == 1, "invalid preflight reply")
    return parse(result.stdout)


def blocks(tape):
    return [tape[i:i + 64] for i in range(0, len(tape), 64)]


def context(setup, tape, port, minimum, raw, objects, tests):
    return [setup, blocks(tape), port, minimum, raw, objects, tests]


def plan(settings, setup, tape, port, minimum, raw, objects, tests):
    args = context(setup, tape, port, minimum, raw, objects, tests)
    result = decision(settings, "plan", args)
    if result is None:
        return None
    request = parse(raw)
    identity, frames, after = result
    ensure(natural(identity) and identity == request["id"] and 1 <= len(frames) <= 64
           and len(tape) + len(frames) <= 1024, "plan mismatch or capacity exceeded")
    for pos, frame in enumerate(frames):
        shape(frame, "epoch", "base", "port", "source")
        ensure(frame["port"] == port and frame["base"] == len(tape) + pos, "unexpected grant binding")
    ensure(encode(reconstruct(setup, tape + frames)) == encode(after), "independent plan mismatch")
    # Standard requests must use their exact action unchanged.
    if request["action"]["op"] in ("read", "edit", "test", "stop"):
        ensure(len(frames) == 1 and encode(frames[0]["source"]["agent"]) == encode(request["action"]),
               "unbound operation")
    return frames, after


class Engine:
    def __init__(self, settings, volume, control):
        self.settings = settings
        self.store = volume / "kernel"
        self.anchor = control / "kernel"
        self.ledger = self.store / "ledger.json"
        self.live = self.store / "live"

    def cmd(self, op, *args):
        return [self.settings.release / "agents-lean", "l1", op, "--expect-build", self.settings.build,
                "--store", self.store, "--anchor", self.anchor, *args]

    def call(self, op, *args):
        result = subprocess.run(self.cmd(op, *args), cwd="/", env=BASE_ENV, stdin=subprocess.DEVNULL,
                                timeout=120, capture_output=True)
        ensure(result.returncode == 0 and not result.stderr, "supervisor refused " + op)
        answer = parse(result.stdout)
        ensure(answer.get("build") == self.settings.build and answer.get("scope") == "managed-volume-v1",
               "unmeasured supervisor")
        fingerprint(answer["head"])
        return answer

    @contextmanager
    def connect(self, state):
        ensure(not state["stopped"], "session already sealed")
        args = self.cmd("client", "--expect-head", state["kernel"], "--timeout-secs", str(TIMEOUT))
        with child(args) as process:
            wire = Wire(process)
            ready = wire.receive(120)
            port = state["revision"]
            ensure(ready == dict(event="ready", revision=port, port=port, minId=1,
                                 spent=state["spent"], timeoutSecs=TIMEOUT, maxAttempts=256,
                                 peerIsolation="external"), "unbound supervisor handshake")
            link = Link(wire, state)
            yield link
            process.stdin.close()
            closed = wire.receive(10)
            ensure(closed == dict(event="closed", reason="stopped" if link.stopped else
                                  ("attempt_limit" if link.used == 256 else "eof"),
                                  head=link.head, revision=link.revision, spent=link.spent,
                                  stopped=link.stopped, denied=0, attempts=link.used, port=port)
                   and process.wait(timeout=10) == 0, "supervisor disconnect")


class Link:
    def __init__(self, wire, state):
        self.wire = wire
        self.head = state["kernel"]
        self.revision = self.port = state["revision"]
        self.spent = state["spent"]
        self.used, self.stopped = 0, False

    def send(self, frame):
        ensure(not self.stopped and frame["base"] == self.revision and frame["port"] == self.port,
               "unbound frame")
        self.used += 1
        action = frame["source"]["agent"]
        self.wire.send(dict(id=self.used, revision=self.revision, action=action))
        answer = self.wire.receive(60)
        shape(answer, "event", "head", "reply")
        self.revision += 1
        self.spent += int(action["op"] in ("read", "edit"))
        self.stopped = action["op"] == "stop"
        result = answer["reply"]
        shape(result, "id", "ok", "revision", "spent", "stopped", "result")
        ensure(answer["event"] == "reply" and fingerprint(answer["head"]) != self.head
               and result["ok"] is True and result["id"] == self.used and result["spent"] == self.spent
               and result["revision"] == self.revision and result["stopped"] is self.stopped,
               "transaction not confirmed")
        self.head = answer["head"]
        return result["result"]
