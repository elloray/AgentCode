"""Single writer with two persistent vote records. There is no repair operation."""
from contextlib import contextmanager
from dataclasses import dataclass, replace
import os
import stat

from l1_managed.common import compact, digest, encode, ensure, natural, parse, sha, shape
from l1_managed.storage import (MAX_WIRE, absolute, bounded, disjoint, fingerprint, locked,
                                newdir, private, sync)
from .bundle import GRADE, SCHEMA, SUFFIXES
from .channel import ask
from .proposal import Capture, flatten, genesis, readback
from .selector import U64

MAX_ROWS = 4096
MAX_BYTES = 192 * 1024 * 1024
LANES = (b"A ", b"B ", b"R ")


class Unknown(Exception):
    """The caller must inspect through a new read-only transaction."""


def immutable(path, cap=MAX_WIRE + 256):
    data = bounded(path, cap)
    info = path.lstat()
    ensure(stat.S_IMODE(info.st_mode) == 0o400 and info.st_uid == os.geteuid(), "row permissions")
    return data


def write_once(path, data):
    # The sandbox allows exclusive creation. A later open for writing, mode
    # change, rename or unlink is forbidden, including by this process.
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o400)
    with os.fdopen(fd, "wb") as stream:
        ensure(stream.write(data) == len(data), "short write")
        stream.flush()
        os.fsync(stream.fileno())
    sync(path.parent)
    ensure(immutable(path) == data, "readback failed")


def name(i, kind):
    return f"{i:04d}" + SUFFIXES[kind]


def enroll(release, home, source, spec, destinations):
    from .receiver import initialize
    home, source = absolute(home), absolute(source)
    slots = [absolute(p) if p else home / d
             for p, d in zip(destinations, ("vote-a", "vote-b", "receiver"), strict=True)]
    left, right, receiver = slots
    dirs = [left, right, home / "registry", receiver]
    disjoint(home, source, release.path)
    disjoint(*dirs, source, release.path)
    for p in (home, *dirs):
        ensure(not os.path.lexists(p), "registration must be new")
    page = genesis(release, source, spec)
    newdir(home)
    for d in dirs:
        newdir(d)
    with locked(home, *dirs):
        repository = initialize(release, receiver, parse(page)[2][3])
        record = dict(schema=SCHEMA, grade=GRADE, build=release.pin,
                      roots=[[str(d), private(d)] for d in [home, *dirs]],
                      genesis=page, repository=repository)
        write_once(home / "origin", encode(record))
    return digest(record)


@dataclass(frozen=True)
class State:
    page: str
    tip: str
    epoch: int = 0
    position: int = 0
    ordinal: int = 0
    enabled: bool = True
    peer: str = ""
    port: int = 0
    pending: str = ""
    review: str = ""
    approval: str = ""
    claimed: int = 0
    applied: bool = False

    @property
    def history(self):
        return parse(self.page)[2]

    @property
    def revision(self):
        return len(flatten(self.history[2]))

    @property
    def domain(self):
        return self.history[0][0]["epoch"]

    @property
    def head(self):
        return sha(self.page.encode())

    def capture(self, wire):
        ensure(self.enabled and self.peer and not self.pending and not self.history[6]
               and self.position < 1024, "no open input")
        return Capture(self.domain, self.epoch, self.position, self.ordinal + 1,
                       self.page, self.peer, self.port, wire)

    def advance(self, kind, body):
        """Pure transition shared by the durable path and restart replay."""
        arg = parse(body)
        ensure(encode(arg) == body, "noncanonical event")
        if kind == "rotate":
            expected, enabled = arg
            ensure(not self.claimed and type(enabled) is bool and natural(expected, U64)
                   and expected == self.epoch < U64, "stale rotation")
            return replace(self, epoch=self.epoch + 1, enabled=enabled, peer="", port=0,
                           pending="", review="", approval="")
        ensure(self.enabled, "revoked")
        if kind == "open":
            ensure(not self.history[6] and fingerprint(arg) != self.peer, "channel refused")
            return replace(self, peer=arg, port=self.revision, pending="")
        if kind in ("close", "drain"):
            ensure(arg == self.peer and self.peer, "wrong channel")
            if kind == "close":
                return replace(self, peer="", port=0, pending="")
            ensure(self.pending, "already consumed")
            return replace(self, pending="")
        if kind == "select":
            page, reply = readback(self.capture(arg[11]), body)
            return replace(self, page=page, position=self.position + 1, pending=reply)
        ensure(self.history[6] and self.history[4] and not self.pending and not self.peer,
               "terminal page and closed channel required")
        if kind == "review":
            ensure(not self.claimed and arg[:4] == [self.domain, self.epoch, self.position, self.head]
                   and len(arg) == 5 and compact(parse(arg[4])) == arg[4], "invalid review")
            return replace(self, review=body.decode(), approval="")
        if kind == "approve":
            ensure(not self.claimed and self.review and arg == sha(self.review.encode())
                   and not self.approval, "wrong review")
            return replace(self, approval=arg)
        if kind == "claim":
            ensure(not self.claimed and self.review and sha(self.review.encode()) == self.approval,
                   "approval unavailable")
            approved = parse(self.review)
            info = parse(approved[4])
            now = arg[9]
            expected = ["publish-1", self.domain, self.epoch, self.position, self.head, self.page,
                        info[0], info[10], info[2], now, info, approved]
            ensure(natural(now) and 0 < now and info[12] <= now < info[13] and body == encode(expected),
                   "stale or different approval")
            return replace(self, claimed=now)
        ensure(kind == "applied" and self.claimed and not self.applied, "invalid receipt")
        target, actual, issued = arg
        info = parse(parse(self.review)[4])
        ensure(target == info[3] and actual == info[2] and natural(issued)
               and self.claimed <= issued < info[13], "invalid issue record")
        return replace(self, applied=True)


class Registry:
    """The operator pins this origin, including the actual directory identities."""
    def __init__(self, release, home, origin):
        self.release = release
        self.home = absolute(home)
        self.origin = fingerprint(origin)
        data = immutable(self.home / "origin")
        ensure(sha(data) == self.origin, "unrecognized registration")
        reg = self.reg = parse(data)
        shape(reg, "schema", "grade", "build", "roots", "genesis", "repository")
        ensure(encode(reg) == data and reg["schema"] == SCHEMA and reg["grade"] == GRADE
               and reg["build"] == release.pin and len(reg["roots"]) == 5, "invalid origin")
        self.roots = [absolute(p) for p, _ in reg["roots"]]
        ensure(self.home == self.roots[0] and self.roots[3] == self.home / "registry",
               "aliased registration")
        self.dirs = self.roots[1:4]
        self.receiver = self.roots[4]
        self.check_identity()
        self.state = State(reg["genesis"], self.origin)
        self.size = 0
        self.seals = []
        self.busy = False
        self.uncertain = False
        ensure(ask(release, "A", "genesis", self.state.page.encode()) == b"ok"
               and self.state.history[0][1] == release.pin, "genesis changed")

    def check_identity(self):
        disjoint(*self.roots[1:], self.release.path)
        ensure([[str(p), private(p)] for p in self.roots] == self.reg["roots"]
               and len({tuple(private(p)) for p in self.roots}) == 5
               and sha(immutable(self.home / "origin")) == self.origin, "registration changed")

    @contextmanager
    def transaction(self, *, floor=None):
        ensure(not self.uncertain and not self.busy, "must reopen for inspection")
        with locked(*self.roots):
            self.release.check()
            self.check_identity()
            self.restore()
            if floor is not None:
                ensure(fingerprint(floor) in [self.origin, *self.seals], "missing durable checkpoint")
            self.busy = True
            try:
                yield self
            finally:
                self.busy = False

    def restore(self):
        count = len(os.listdir(self.dirs[2]))
        ensure(self.state.ordinal <= count <= MAX_ROWS, "history regressed or exhausted")
        expected = sorted(os.listdir(self.dirs[2]))
        ensure(all(sorted(os.listdir(d)) == expected for d in self.dirs), "divergent journals")
        for i, slot in enumerate(expected):
            ensure(slot in (name(i, "open"), name(i, "rotate")), "slot gap or duplicate")
            values = [immutable(d / slot) for d in self.dirs]
            raw = values[2]
            header, data = raw.split(b"\n", 1)
            ensure(data.startswith(b"R ") and all(value == header + b"\n" + role + data[2:]
                   for value, role in zip(values, LANES)), "conflicting votes")
            ordinal, parent, kind = parse(header)
            ensure(slot == name(i, kind), "unprivileged record type")
            if i < self.state.ordinal:
                ensure(sha(raw) == self.seals[i], "committed bytes changed")
                continue
            ensure(header == encode([i, self.state.tip, kind]) and ordinal == self.state.ordinal
                   and parent == self.state.tip, "broken chain")
            body = data[2:]
            updated = self.state.advance(kind, body)
            if kind in ("select", "claim"):
                # File presence never suffices. Re-run both predicates on
                # every new pair before accepting it into a fresh view.
                mode = "vote" if kind == "select" else "publish-vote"
                votes = (ask(self.release, "A", mode, body), ask(self.release, "B", "vote", body))
                capture = self.state.capture(parse(body)[11]) if kind == "select" else None
                ensure(self.permits(capture, body, votes), "unconfirmed historical record")
            self.remember(updated, raw)

    def remember(self, updated, raw):
        self.size += len(raw)
        ensure(self.size <= MAX_BYTES, "log exhausted")
        self.seals.append(sha(raw))
        self.state = replace(updated, tip=self.seals[-1], ordinal=self.state.ordinal + 1)

    def append(self, kind, arg):
        # The guest path must go through select() including the actual voter pipes.
        ensure(kind not in ("select", "claim"), "wrong port")
        self._commit(kind, encode(arg), None)

    def select(self, captured, frozen):
        ensure(self.busy and self.state.capture(captured.wire) == captured, "stale offer")
        readback(captured, frozen)
        ballots = tuple(ask(self.release, tag, "vote", frozen) for tag in ("A", "B"))
        if not self.permits(captured, frozen, ballots):
            return False
        self._commit("select", frozen, (captured, ballots))
        return True

    def claim(self, frozen, votes):
        self._commit("claim", frozen, (None, votes))

    def permits(self, c, body, ballots):
        s = self.state
        if c is None:
            record = parse(body)
            offered = (record[2], record[3], s.ordinal + 1)
            live = s.enabled and bool(s.approval) and not s.claimed
        else:
            offered = tuple(parse(body)[2:5])
            live = s.enabled and s.capture(c.wire) == c
        return self.release.selector.decide((s.epoch, s.position, s.ordinal + 1), offered,
                                            ballots[0] == LANES[0] + body,
                                            ballots[1] == LANES[1] + body, live)

    def _commit(self, kind, body, evidence):
        ensure(self.busy and not self.uncertain, "no exclusive writer")
        s = self.state
        updated = s.advance(kind, body)
        i = s.ordinal
        header = encode([i, s.tip, kind]) + b"\n"
        raw = header + LANES[2] + body
        ensure(i < MAX_ROWS and self.size + len(raw) <= MAX_BYTES, "log full")
        if kind in ("select", "claim"):
            captured, votes = evidence
            ensure(self.permits(captured, body, votes), "missing vote")
        else:
            votes = (LANES[0] + body, LANES[1] + body)
        self.check_identity()
        self.release.check()
        paths = [d / name(i, kind) for d in self.dirs]
        ensure(all(not os.path.lexists(d / name(i, op)) for d in self.dirs for op in ("open", "rotate")),
               "slot already used")
        try:
            self.uncertain = True
            for op in self.release.slot:
                if op in ("A", "B"):
                    lane = 0 if op == "A" else 1
                    write_once(paths[lane], header + votes[lane])
                elif op == "R":
                    pair = tuple(immutable(p) for p in paths[:2])
                    ensure(pair == (header + votes[0], header + votes[1]), "changed vote")
                elif op == "G":
                    if kind in ("select", "claim"):
                        ensure(self.permits(captured, body, tuple(row[len(header):] for row in pair)),
                               "durable authorization lost")
                    self.check_identity()
                elif op == "C":
                    write_once(paths[2], raw)
                elif op == "F":
                    ensure(immutable(paths[2]) == raw, "unconfirmed selection")
                    self.remember(updated, raw)
                else:
                    raise Unknown("unrecognized storage step")
            self.uncertain = False
        except Exception as exc:
            raise Unknown("incomplete durable transaction") from exc
