"""Crash-closed workspace. Only CURRENT selects a public snapshot.

The original import is never consulted after enrollment. Per-frame Rust
commits are private staging. Lists of expected frames are persisted before
dispatch. An incomplete list is never made visible, even after restart.
"""
from contextlib import contextmanager
import os
from pathlib import Path
import tempfile

from . import checking, publication
from .common import LIMIT, compact, digest, encode, ensure, natural, parse, shape
from .engine import Engine, blocks, context, decision, plan
from .storage import (MAX_TEXT, MAX_WIRE, POLICY_NAME, VACANT, absolute, bounded, build_tree, disjoint, fingerprint,
                      fresh, import_files, locked, materialized, newdir, pinned, private, reconstruct,
                      replace, retire, snapshot, verify_tree, write_once)


def read_book(engine):
    book = parse(bounded(engine.ledger, 32 * 1024 * 1024))
    return book["genesis"]["setup"], [r["frame"] for r in book["records"]]


class Vault:
    def __init__(self, settings, volume, control):
        self.settings = settings
        self.volume, self.control = absolute(volume), absolute(control)
        disjoint(self.volume, self.control, settings.release, settings.directory)
        self.engine = Engine(settings, self.volume, self.control)
        self.records, self.generations = self.control / "records", self.volume / "generations"
        self.intent, self.pointer = self.control / "PENDING", self.control / "CURRENT"
        self.report = None
        self.definition = self.control / "project.json"

    def initialize(self, source, spec):
        source = absolute(source)
        disjoint(self.volume, self.control, source, self.settings.release, self.settings.directory)
        data = bounded(absolute(spec), LIMIT)
        definition = parse(data)
        objects = import_files(source, definition)
        self.tests = definition["tests"]
        checking.suite(self.tests, [o["key"] for o in objects])
        ensure(not self.volume.exists() and not self.control.exists(), "new private roots required")
        for path in (self.volume, self.control, self.records, self.generations):
            newdir(path)
        with locked(self.volume, self.control):
            fresh(self.definition, encode(definition))
            self.objects, self.frames = objects, []
            # The immutable policy itself is the original kernel's checked
            # artifact. The stronger project gate is checked by Mount.compute.
            config = dict(files=[o["key"] for o in objects], branches=[], hosts=[], artifact=POLICY_NAME,
                          checks=[dict(key=POLICY_NAME, expected=next(
                              o["text"] for o in objects if o["key"] == POLICY_NAME))])
            with tempfile.TemporaryDirectory(dir="/private/tmp", prefix="l1-import-") as tmp:
                workspace = Path(tmp) / "workspace"
                build_tree(workspace, objects, internal=True)
                cfg = Path(tmp) / "config.json"
                fresh(cfg, encode(config))
                answer = self.engine.call("init", "--workspace", workspace, "--config", cfg)
            self.setup, frames = read_book(self.engine)
            ensure(not frames and self.setup["files"] == objects and not self.setup["branches"]
                   and not self.setup["hosts"], "unexpected enrollment")
            name = snapshot(self.generations, objects)
            self.state = dict(schema="l1/managed-v1", install=self.settings.install, project=digest(definition),
                              roots=self.identities(), epoch=self.setup["epoch"], initial=name, snapshot=name,
                              kernel=answer["head"], revision=0, spent=0, stopped=False, test=None,
                              receiver=publication.provision(self), publication=None, previous=None, event=None)
            self.pin = digest(self.state)
            fresh(self.records / self.pin, encode(self.state))
            fresh(self.pointer, self.pin.encode())
            return self.summary()

    def identities(self):
        return [private(p) for p in (self.volume, self.control, self.records, self.generations,
                                     self.engine.store, self.engine.anchor)]

    def summary(self):
        return dict(head=self.pin, snapshot=self.state["snapshot"], revision=self.state["revision"],
                    spent=self.state["spent"], stopped=self.state["stopped"], tested=self.state["test"] is not None,
                    published=self.state["publication"] is not None)

    def controls(self):
        return {"object": self.engine.live / POLICY_NAME, "ledger": self.engine.ledger,
                "anchor": self.engine.anchor / "HEAD", "generation": self.tree / POLICY_NAME,
                "witness": self.pointer, "definition": self.definition, "release": self.settings.release / "manifest.json",
                "git": self.volume / "receiver.git/refs/heads/main"}

    @property
    def tree(self):
        return self.generations / fingerprint(self.state["snapshot"])

    def current(self):
        return fingerprint(bounded(self.pointer, 64).decode("ascii"))

    def read_state(self, pin):
        record = pinned(self.records / fingerprint(pin), pin)
        ensure(record["schema"] == "l1/managed-v1" and record["install"] == self.settings.install
               and record["roots"] == self.identities(), "unrecognized authority")
        return record

    def load(self, pin, *, recovery=False):
        self.pin = fingerprint(pin)
        ensure(self.current() == pin, "stale witness")
        if not recovery:
            ensure(not os.path.lexists(self.intent), "unresolved operation")
        self.state = self.read_state(pin)
        self.tests = pinned(self.definition, self.state["project"], LIMIT)["tests"]
        self.setup, frames = read_book(self.engine)
        ensure(self.setup["epoch"] == self.state["epoch"] and digest(self.setup["files"]) == self.state["initial"],
               "genesis changed")
        self.frames = frames[:self.state["revision"]]
        ensure(len(self.frames) == self.state["revision"], "missing ledger prefix")
        self.objects = reconstruct(self.setup, self.frames)
        self.check_snapshot()
        if not recovery:
            self.verify()
        return self

    def check_snapshot(self):
        ensure(digest(self.objects) == self.state["snapshot"], "unexpected generation")
        verify_tree(self.tree, materialized(self.objects))
        ensure(self.current() == self.pin and self.identities() == self.state["roots"]
               and digest(self.read_state(self.pin)) == digest(self.state), "authority changed")
        checked = checking.attest(self.settings, self.setup, self.objects, self.tests, self.state["test"])
        if checked:
            ensure(checked[1][1] == list(range(len(self.tests))) and checked[1][2] == 0, "invalid pass record")
        ensure(not self.state["stopped"] or checked, "uncertified seal")

    def verify(self):
        self.check_snapshot()
        ensure(not os.path.lexists(self.intent), "unresolved intent")
        row = self.engine.call("verify", "--expect-head", self.state["kernel"])
        ensure(all(row[k] == self.state[k] for k in ("revision", "spent", "stopped")), "supervisor state mismatch")
        ensure(read_book(self.engine) == (self.setup, self.frames), "unexpected ledger suffix")
        verify_tree(self.engine.live, materialized(self.objects, True))
        ensure(decision(self.settings, "history", self.transcript()) is True, "unverified session history")
        publication.verify(self)
        return self.summary()

    def prepare(self, event):
        self.check_snapshot()
        data = encode(dict(parent=self.pin, event=event))
        fresh(self.intent, data)
        return data

    def commit(self, pending, **changes):
        request = parse(pending)
        ensure(request["parent"] == self.pin and self.current() == self.pin
               and self.read_state(self.pin) == self.state and bounded(self.intent) == pending, "stale operation")
        state = dict(self.state, previous=self.pin, event=request["event"], **changes)
        pin = digest(state)
        write_once(self.records / pin, encode(state))
        replace(self.pointer, self.pin.encode(), pin.encode())
        self.state, self.pin = state, pin
        if self.report:
            self.report(pin)
        retire(self.intent, pending)

    def advance(self, pending, frames, after, head, spent, stopped, reply=None):
        event = parse(pending)["event"]
        expected = self.frames + frames
        ensure(event["kind"] == "batch" and digest(frames) == event["frames"]
               and digest(after) == event["generation"], "transaction mismatch")
        actual_setup, actual = read_book(self.engine)
        ensure((actual_setup, actual) == (self.setup, expected), "actual frame mismatch")
        ensure(parse(bounded(self.engine.anchor / "HEAD")) == {"ready": {"head": head}}, "unconfirmed kernel")
        observed = reconstruct(actual_setup, actual)
        ensure(observed == after, "unexpected final snapshot")
        verify_tree(self.engine.live, materialized(observed, True))
        tests = checking.attest(self.settings, self.setup, self.objects, self.tests, event["evidence"])
        args = context(self.setup, self.frames, event["port"], event["minimum"], event["raw"], self.objects, tests)
        confirmation = [args, self.pin, self.current(), actual[len(self.frames):], observed]
        if reply is None:
            # Recovery records a completed action but never redelivers data.
            ensure(decision(self.settings, "confirm", confirmation) is True, "incomplete effect")
        else:
            # The output gate includes the same confirmation, then checks
            # this exact projection. No client sees it before durable commit.
            ensure(decision(self.settings, "reply", [confirmation, compact(reply)]) is True,
                   "unconfirmed effect or unsafe reply")
        name = snapshot(self.generations, observed)
        self.commit(pending, kernel=head, revision=len(expected), spent=spent, stopped=stopped,
                    snapshot=name, test=event["test"])
        self.frames, self.objects = expected, after
        self.check_snapshot()

    def recover(self, pin):
        # Resolve only a fully witnessed suffix or a completed pointer swap.
        # A partial batch remains frozen. Recovery never dispatches anything.
        data = bounded(self.intent)
        intent, current = parse(data), self.current()
        parent = fingerprint(intent["parent"])
        ensure(fingerprint(pin) in (parent, current), "wrong operation witness")
        if current != parent:
            self.load(current, recovery=True)
            ensure(self.state["previous"] == parent and self.state["event"] == intent["event"],
                   "unrelated successor")
            self.engine.call("verify", "--expect-head", self.state["kernel"])
            ensure(decision(self.settings, "history", self.transcript()) is True, "invalid completed operation")
            publication.verify(self)
            retire(self.intent, data)
            return self.verify()
        self.load(pin, recovery=True)
        event = intent["event"]
        if event["kind"] == "publish":
            return publication.reconcile(self, data)
        ensure(event["kind"] == "batch", "unknown pending operation")
        preview = self.preview_event(event, self.frames, self.objects)
        ensure(preview is not None, "pending batch rejected")
        frames, after = preview
        ensure(self.permitted(event, frames, after), "incomplete session history")
        ensure(read_book(self.engine) == (self.setup, self.frames + frames), "incomplete batch frozen")
        book = parse(bounded(self.engine.ledger, 32 * 1024 * 1024))
        ensure(book["records"][len(self.frames)]["parent"] == self.state["kernel"], "wrong ledger parent")
        result = self.engine.call("verify")
        self.advance(data, frames, after, result["head"], result["spent"], result["stopped"])
        return self.verify()

    def history(self):
        pin, seen, chain = self.pin, set(), []
        while pin:
            ensure(pin not in seen and len(seen) <= 1025, "invalid witness chain")
            seen.add(pin)
            state = self.read_state(pin)
            ensure(all(self.state[k] == state[k] for k in ("project", "receiver", "initial", "epoch")),
                   "unrelated history")
            chain.append((pin, state))
            pin = state["previous"]
        return list(reversed(chain))

    def transcript(self, next_batch=None):
        """Rebuild from the independent event log. Lean checks the raw
        clients against the Rust ledger and physical end state in one pass."""
        def report(r):
            return [r["run"], r["indices"], r["status"]] if r is not None else None

        scope = [self.setup, self.settings.install, digest(self.tests), self.settings.toolchain,
                 self.settings.dependencies, len(self.tests)]
        events = [state["event"] for _, state in self.history()[1:]]
        if events and events[-1]["kind"] == "publish":
            ensure(self.state["publication"] and events[-1]["approval"] == self.state["publication"]["approval"],
                   "unbound publication")
            events.pop()
        else:
            ensure(self.state["publication"] is None, "missing publication")
        tape, objects = self.frames, self.objects
        passed, spent, stopped = self.state["test"], self.state["spent"], self.state["stopped"]
        if next_batch is not None:
            event, frames, objects = next_batch
            events.append(event)
            tape = tape + frames
            passed = event["test"]
            spent += sum(f["source"]["agent"]["op"] in ("read", "edit") for f in frames)
            stopped = frames[-1]["source"]["agent"]["op"] == "stop"
        ensure(all(e["kind"] == "batch" for e in events), "unknown event in transcript")
        entries = [[e["port"], e["minimum"], e["raw"], report(e["evidence"])] for e in events]
        return [scope, blocks(entries), blocks(tape), objects, report(passed), spent, stopped]

    def permitted(self, event, frames, after):
        # Check *before* producing any external effect, including capacity
        # of the full history, so a valid prefix remains usable after denial.
        args = self.transcript((event, frames, after))
        if len(encode(["history", args])) + 1 > MAX_WIRE:
            return False
        return decision(self.settings, "history", args) is True

    def audit(self):
        self.verify()
        history = self.history()
        book = parse(bounded(self.engine.ledger, 32 * 1024 * 1024))
        objects, count = self.setup["files"], 0
        ensure(history[0][1]["snapshot"] == digest(objects) and history[0][1]["revision"] == 0
               and history[0][1]["event"] is None, "invalid initial state")
        for (old, first), (_, last) in zip(history, history[1:]):
            start, end = first["revision"], last["revision"]
            event = last["event"]
            if event["kind"] == "publish":
                ensure(start == end == self.state["revision"] and last == self.state
                       and first["stopped"] and last["publication"], "invalid publication history")
                continue
            ensure(event["kind"] == "batch" and 0 <= start < end <= len(self.frames), "invalid batch bounds")
            ensure(book["records"][start]["parent"] == first["kernel"], "wrong kernel prefix")
            head = (book["records"][end]["parent"] if end < len(self.frames) else self.state["kernel"])
            ensure(head == last["kernel"], "wrong kernel suffix")
            result = self.preview_event(event, self.frames[:start], objects)
            ensure(result is not None, "unverified batch")
            frames, after = result
            ensure(frames == self.frames[start:end] and digest(frames) == event["frames"]
                   and digest(after) == event["generation"] == last["snapshot"], "replayed batch changed")
            tests = checking.attest(self.settings, self.setup, objects, self.tests, event["evidence"])
            ctx = context(self.setup, self.frames[:start], event["port"], event["minimum"], event["raw"],
                          objects, tests)
            ensure(decision(self.settings, "confirm", [ctx, old, last["previous"], frames, after]) is True,
                   "unverified generation")
            verify_tree(self.generations / last["snapshot"], materialized(after))
            objects = after
            count += 1
        ensure(objects == self.objects, "wrong final objects")
        return dict(**self.summary(), batches=count, frames=len(self.frames), events=len(history)-1)

    def preview_event(self, event, tape, objects):
        tests = checking.attest(self.settings, self.setup, objects, self.tests, event["evidence"])
        return plan(self.settings, self.setup, tape, event["port"], event["minimum"], event["raw"], objects, tests)

    @contextmanager
    def connection(self):
        with self.engine.connect(self.state) as link:
            yield Connection(self, link)
        self.verify()


def within_limits(action, objects):
    # Reject data-size violations without poisoning the channel. The Lean
    # router still decides the exact grammar, identity, freshness and rights.
    changes = action.get("changes") if action.get("op") == "batch" else [action]
    if type(changes) is not list or not 1 <= len(changes) <= 64:
        return False
    sizes = {item["key"]: len(item["text"].encode()) for item in objects}
    for op in changes:
        if type(op) is not dict:
            return False
        key = op.get("key")
        if "key" in op and (type(key) is not str or key not in sizes):
            return False
        if "text" in op:
            text = op["text"]
            if type(text) is not str or "\0" in text or len(text.encode()) > MAX_TEXT:
                return False
            if key is not None:
                sizes[key] = len(text.encode())
        if op.get("op") == "delete" and key in sizes:
            sizes[key] = len(VACANT)
        if op.get("op") == "rename" and key in sizes:
            dest = op.get("to")
            if type(dest) is not str or dest not in sizes:
                return False
            sizes[dest], sizes[key] = sizes[key], len(VACANT)
        if sum(sizes.values()) > LIMIT:
            return False
    return True


class Connection:
    def __init__(self, vault, link):
        self.vault, self.link = vault, link
        self.minimum, self.attempts = 1, 0
        self.keys = [o["key"] for o in vault.objects]

    @property
    def revision(self):
        return self.link.revision

    def exchange(self, raw):
        self.attempts += 1
        ensure(self.attempts <= 256 and not self.link.stopped and len(raw.encode()) <= LIMIT
               and "\n" not in raw and "\r" not in raw, "invalid request frame")
        request = parse(raw)
        shape(request, "id", "revision", "action")
        ident, action = request["id"], request["action"]
        ensure(natural(ident) and natural(request["revision"]) and type(action) is dict, "malformed request")
        v = self.vault

        def refuse():
            message = dict(id=ident, ok=False, result=None, revision=self.revision, stopped=False)
            ensure(decision(v.settings, "refuse", [ident, self.revision, compact(message)]) is True,
                   "unsafe refusal")
            return message

        if (ident < self.minimum or request["revision"] != self.revision
                or not within_limits(action, v.objects)):
            return refuse()
        ensure(v.state["kernel"] == self.link.head and v.state["revision"] == self.revision,
               "connection changed")
        v.check_snapshot()
        v.settings.recheck()
        evidence = None
        if action == {"op": "test"}:
            # One challenge per accepted generation. Repeated passes cannot
            # replace the ticket or reset any part of the connection budget.
            request = context(v.setup, v.frames, self.link.port, self.minimum, raw, v.objects, None)
            if v.state["test"] is not None or decision(v.settings, "test-permit", request) is not True:
                return refuse()
            evidence = checking.test(v.settings, v.setup, v.objects, v.tests, v.pin)
        elif action == {"op": "stop"}:
            evidence = v.state["test"]
        event = dict(kind="batch", raw=raw, minimum=self.minimum, port=self.link.port, evidence=evidence)
        preview = v.preview_event(event, v.frames, v.objects)
        if not preview:
            return refuse()
        frames, after = preview
        if len(frames) + self.link.used > 256:
            return refuse()
        test = None if after != v.objects else evidence or v.state["test"]
        event.update(frames=digest(frames), generation=digest(after), test=test)
        if not v.permitted(event, frames, after):
            return refuse()
        pending = v.prepare(event)
        value = None
        for frame in frames:
            value = self.link.send(frame)
        if action["op"] == "read":
            expected = next(o for o in v.objects if o["key"] == action["key"])
            ensure(value == expected, "mismatched read")
            if value["text"] == VACANT:
                value["text"] = None
        elif action["op"] == "test":
            ensure(value["executed"] > 0 and evidence["status"] == 0, "missing tests")
            value = dict(executed=len(v.tests))
        else:
            ensure(value is None, "unsolicited result")
        reply = dict(id=ident, ok=True, result=value, revision=self.revision, stopped=self.link.stopped)
        v.advance(pending, frames, after, self.link.head, self.link.spent, self.link.stopped, reply)
        self.minimum = ident + 1
        return reply
