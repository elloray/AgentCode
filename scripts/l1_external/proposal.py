"""Data adapter for the existing Managed and Owner proof relations."""
from dataclasses import dataclass
import secrets

from l1_managed.common import LIMIT, compact, encode, ensure, natural, parse, sha, shape
from l1_managed.storage import (MAX_TEXT, MAX_WIRE, POLICY, POLICY_NAME, VACANT, fingerprint,
                                import_files, reconstruct, validate_objects)
from .channel import ask

MAX_PAGE = 1024 * 1024
ZERO = "0" * 64


def flatten(blocks):
    return [item for block in blocks for item in block]


def chunks(items):
    return [items[i:i + 64] for i in range(0, len(items), 64)]


def printable(value):
    return type(value) is str and len(value.encode()) <= MAX_TEXT and all(
        c >= " " or c in "\t\r\n" for c in value)


def suite(spec, objects):
    tests = spec["tests"]
    ensure(type(tests) is list and 1 <= len(tests) <= 64, "invalid tests")
    cases = []
    for case in tests:
        shape(case, "kind", "key", "expected")
        kind, key, want = case["kind"], case["key"], case["expected"]
        ensure(kind == "text" and any(o["key"] == key for o in objects)
               and (want is None or (printable(want) and want != VACANT)), "invalid text case")
        cases.append([kind, key, want])
    return cases


def genesis(release, source, spec):
    files = import_files(source, spec)
    ensure(all(printable(f["text"]) for f in files), "unsupported text")
    tests = suite(spec, files)
    policy = next(f["text"] for f in files if f["key"] == POLICY_NAME)
    setup = dict(files=files, epoch=secrets.token_hex(32), branches=[], hosts=[],
                 artifact=POLICY_NAME, checks=[dict(key=POLICY_NAME, expected=policy)])
    scope = [setup, release.pin, compact(tests), release.tools, release.deps, len(tests)]
    page = compact([ZERO, ZERO, [scope, [], [], files, None, 0, False], None])
    ensure(len(page.encode()) < MAX_PAGE and ask(release, "A", "genesis", page.encode()) == b"ok",
           "unenrollable scope")
    return page


def test_results(scope, objects):
    # There is no runner command, desktop status, callback or output parser.
    files = {f["key"]: f["text"] for f in objects}
    tests = parse(scope[2])
    return len(tests) == scope[5] > 0 and all(
        kind == "text" and files[key] == (VACANT if want is None else want)
        for kind, key, want in tests)


def minimum(history, port):
    entries = flatten(history[1])
    if not entries or entries[-1][0] != port:
        return 1
    return parse(entries[-1][2])["id"] + 1


def packet(raw):
    ensure(type(raw) is str and 0 < len(raw.encode()) < LIMIT and "\r" not in raw and "\n" not in raw,
           "invalid packet")
    value = parse(raw)
    shape(value, "id", "revision", "action")
    ensure(natural(value["id"]) and natural(value["revision"]) and type(value["action"]) is dict,
           "invalid public input")
    return value


@dataclass(frozen=True)
class Capture:
    domain: str
    epoch: int
    position: int
    handle: int
    page: str
    peer: str
    port: int
    wire: str

    @property
    def head(self):
        return sha(self.page.encode())

    @property
    def registers(self):
        return (self.epoch, self.position, self.handle)


def propose(release, c):
    request = packet(c.wire)
    ident, action = request["id"], request["action"]
    h = parse(c.page)[2]
    scope, entries, log, files, passed, spent, stopped = h
    tape = flatten(log)
    low = minimum(h, c.port)
    if stopped or ident < low or request["revision"] != len(tape):
        return None
    ctx = [scope[0], log, c.port, low, c.wire, files, None]
    report = observations = None
    run = ""
    if action == {"op": "test"}:
        if passed is not None or ask(release, "A", "plan", encode(["test-permit", ctx])) != b"true":
            return None
        run = secrets.token_hex(32)
        if not test_results(scope, files):
            return None
        report = [run, list(range(scope[5])), 0]
    elif action == {"op": "stop"}:
        if passed is None:
            return None
        report = passed
    if report is not None:
        ticket = [c.domain, POLICY, *scope[1:5], report[0], scope[5], files]
        ctx[-1] = [ticket, [ticket, *report[1:]]]
        if run:
            observations = [ticket, [None] * scope[5]]
    plan = parse(ask(release, "A", "plan", encode(["plan", ctx])))
    if plan is None:
        return None
    who, frames, after = plan
    ensure(natural(who) and who == ident and 1 <= len(frames) <= 64 and len(tape) + len(frames) <= 1024,
           "invalid plan")
    ensure(encode(reconstruct(scope[0], tape + frames)) == encode(after), "unbound proposed objects")
    charge = sum(f["source"]["agent"]["op"] in ("read", "edit") for f in frames)
    entry = [c.port, low, c.wire, report]
    value = [scope, chunks(flatten(entries) + [entry]), chunks(tape + frames), after,
             (report or passed) if after == files else None, spent + charge, action == {"op": "stop"}]
    page = compact([c.head, c.peer, value, observations])
    if len(page.encode()) >= MAX_PAGE:
        return None
    pin = sha(page.encode())
    offer = [c.domain, c.position, c.wire, frames, after, value[5], value[6]]
    q = [h, c.port, c.peer, c.wire, offer, c.head, pin, page, scope[2], run]
    cmd = ask(release, "A", "instruction", encode(["select", q]))
    if cmd == b"null":
        return None
    return encode(["select-1", c.domain, *c.registers, c.head, c.page, pin, page,
                   c.peer, c.port, c.wire, observations, cmd.decode()])


def readback(c, frozen):
    """Match actual acquisition fields *before* asking for votes or effecting a write."""
    ensure(type(frozen) is bytes and 0 < len(frozen) < MAX_WIRE, "invalid frozen bytes")
    v = parse(frozen)
    ensure(type(v) is list and len(v) == 14 and encode(v) == frozen, "ambiguous candidate")
    ensure(encode(v[:7]) == encode(["select-1", c.domain, *c.registers, c.head, c.page])
           and encode(v[9:12]) == encode([c.peer, c.port, c.wire]), "stale capture")
    pin, page, obs, cmd = v[7], v[8], v[12], v[13]
    ensure(len(page.encode()) < MAX_PAGE and fingerprint(pin) == sha(page.encode())
           and pin != c.head, "wrong target pin")
    after = parse(page)
    ensure(compact(after) == page and after[:2] == [c.head, c.peer]
           and encode(after[3]) == encode(obs), "changed page")
    validate_objects(after[2][3])
    command = parse(cmd)
    ensure(type(command) is list and len(command) == 6 and
           encode(command[:5]) == encode(["select", c.head, c.position + 1, pin, page]),
           "wrong instruction")
    reply = command[5]
    ensure(type(reply) is str and 0 < len(reply.encode()) < LIMIT and "\n" not in reply
           and "\r" not in reply, "unsafe response")
    public = parse(reply)
    shape(public, "id", "ok", "revision", "result", "stopped")
    ensure(public["ok"] is True and public["id"] == packet(c.wire)["id"]
           and public["revision"] == len(flatten(after[2][2])) and public["stopped"] is after[2][6],
           "wrong response")
    return page, reply
