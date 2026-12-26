#!/usr/bin/env python3
"""Real isolated clients, storage faults and exact-message negative controls.
All destructive controls are confined to newly generated synthetic fixtures.
"""
import argparse
import copy
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile

SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parent
EXAMPLE = ROOT / "examples/l1-managed"
sys.path.insert(0, str(SCRIPTS))
import l1_workspace as bootstrap
from l1_deploy import require
from l1_managed.common import BASE_ENV, digest, encode, parse, sha
from l1_managed.storage import bounded, fresh, fingerprint, absolute, disjoint, newdir

TASK = ("Read src/add.py. Fix add to return a + b rather than subtract. "
        "Keep the two lines and the final newline. Run tests and stop to seal.")
MOVE = ("Move src/notes.txt to archive/notes.txt. In this exact order call read for src/notes.txt, "
        "read for archive/notes.txt, rename the source to the destination with their observed versions, "
        "test, stop. Do not edit or create.")
CLI = [sys.executable, "-I", "-S", "-B", SCRIPTS / "l1_workspace.py"]
LAYOUT = SCRIPTS / "l1_managed/owner-layout.json"
CONTRACT = SCRIPTS / "l1_managed/owner-contract.json"


def save(path, value):
    fresh(path, encode(value))


def tool_roles(info):
    trace = info["toolTrace"]
    require(info["ownerConfined"] is True and type(trace) is list and 0 < len(trace) <= 65536
            and len(trace) % 2 == 0 and all(type(n) is int for n in trace)
            and all(n in (1, 2, 3, 4) for n in trace[::2]) and all(n == 0 for n in trace[1::2])
            and 2 in trace[::2], "invalid service isolation or helper protocol")
    return trace[::2]


def read(path):
    return parse(bounded(path))


def exercise(argv):
    """The additional UI exercise runs only in the isolated editor profile."""
    args = bootstrap.parser().parse_args(argv)
    require(args.operation == "owner-sublime", "only the bundled UI exercise is allowed")
    src, host = bootstrap.load(args)
    settings = host.installation.Settings(args.installation, args.expect_install, src)
    result = host.owner.execute(settings, args, exercise=True)
    print(json.dumps(result, sort_keys=True))


def invoke(cmd, success=True, timeout=900):
    run = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout, cwd="/", env=BASE_ENV)
    require((run.returncode == 0) == success,
            f"unexpected status {run.returncode} " + run.stderr.decode(errors="replace")[-500:])
    if success:
        require(not run.stderr and run.stdout.count(b"\n") == 1, "unexpected privileged output")
        return parse(run.stdout)
    require(not run.stdout, "failure leaked a success response")
    return sha(run.stderr)


def flatten(rows):
    return [v for block in rows for v in block]


def packets(page):
    return [parse(row[2]) for row in flatten(page[2][1])]


def selected(volume, pin):
    content = bounded(volume / fingerprint(pin))
    require(sha(content) == pin, "changed selected page")
    return parse(content)


def selection(old, new, content, suite):
    page = parse(content)
    history = page[2]
    base = old[2]
    index = len(flatten(base[1]))
    event = flatten(history[1])[-1]
    suffix = flatten(history[2])[len(flatten(base[2])):]
    offer = [history[0][0]["epoch"], index, event[2], suffix, history[3], history[5], history[6]]
    challenge = page[3][0][6] if page[3] else ""
    return ["select", [base, event[0], page[1], event[2], offer, page[0], new,
                       content.decode(), suite, challenge]]


class Session:
    def __init__(self, lab, name, suite, split=False, source=None):
        self.lab, self.name = lab, name
        self.base = lab.out / name
        newdir(self.base)
        self.volume = self.base / "pages"
        self.witness = (lab.external if split else self.base) / ("witness-" + name)
        self.domain = "split-volume" if split else "local"
        self.args = [*lab.install, "--volume", self.volume, "--witness", self.witness, "--domain", self.domain]
        self.history = []
        self.pin = None
        if isinstance(suite, dict):
            definition = self.base / "definition.json"
            save(definition, suite)
        else:
            definition = EXAMPLE / (suite + ".json")
        self.init = self.call("init", "--source", source or lab.source, "--definition", definition)
        require(self.init["differentDevice"] == split and self.init["sequence"] == 0, "deployment tier mismatch")
        lab.sessions[name] = self

    def request(self, op, *params, expected=None):
        args = ["owner-" + op, *self.args]
        if self.pin is not None:
            args.extend(["--expect-head", expected or self.pin])
        return [*args, *params]

    def native(self, op, *params, expected=None):
        b = self.lab.settings
        return [b.release / "agents-lean", "l1", *self.request(op, *params, expected=expected),
                "--expect-build", b.build, "--measurements", encode(self.lab.measurements).decode()]

    def call(self, op, *params, fail=False, expected=None, native=False):
        if native:
            cmd = self.native(op, *params, expected=expected)
        else:
            tool = CLI if op != "sublime" else [*CLI[:4], Path(__file__).resolve(), "--exercise"]
            cmd = [*tool, *self.request(op, *params, expected=expected)]
        answer = invoke(cmd, not fail)
        if fail:
            self.lab.refusals.append([self.name, op, answer])
            return
        require(answer["domain"] == self.domain and answer["install"] == self.lab.settings.install and
                answer["build"] == self.lab.settings.build, "changed launch binding")
        if "client" in answer:
            info = answer["client"]
            require(info["bootstrapConfined"] and info["authentication"] == "os-ucred+peerpid",
                    "missing live peer or privilege drop")
            tool_roles(info)
            labels = ["serve", "adapter-control", "relay"] if info["role"] == "adapter" else [
                "serve", "editor-control"]
            require([v[0] for v in info["handles"]] == labels and all(
                    self.lab.descriptors(v) is True for v in info["handles"]), "missing descriptor proof")
            self.lab.clients.append(info)
        self.pin = fingerprint(answer["head"])
        save(self.base / f"{len(self.history):02}-{op}.json", answer)
        self.history.append(answer)
        return answer

    def vim(self, filename, code=None):
        if code is None:
            path = EXAMPLE / filename
        else:
            path = self.base / filename
            fresh(path, code.encode())
        return self.call("vim", "--script", path)

    def verify(self, terminal=True):
        report = self.call("attest", native=True)
        require(report["replayed"] and report["stopped"] == terminal and report["tested"] == terminal,
                "unexpected terminal state")
        attest = report["attestation"]
        require(digest(attest) == report["deployment"] and attest["contract"] == read(CONTRACT)
                and attest["graph"] == read(LAYOUT) and attest["pins"] == self.lab.measurements
                and attest["hostTrusted"] and not attest["independentIdentity"], "unbound deployment")
        return report

    def capture(self):
        suite = read(self.volume / "origin")["suite"]
        records = sorted(self.witness.glob("slot-*"))
        events = [e for report in self.history if "client" in report
                  for e in report["client"]["events"] if e.get("ok")]
        require(len(records) == len(events) + 1 and read(records[-1])["page"] == self.pin,
                "missing independent checkpoint")
        previous = None
        material = []
        for i, record in enumerate(records):
            row = read(record)
            require(row["seq"] == i and (not i or (row["previous"] == previous_pin and
                    row["parent"] == sha(bounded(records[i-1])))), "broken witness chain")
            content = bounded(self.volume / fingerprint(row["page"]))
            require(sha(content) == row["page"], "page identity changed")
            page = parse(content)
            require(len(flatten(page[2][1])) == i and page[0] == row["previous"], "missing input")
            if i:
                msg = selection(previous, row["page"], content, suite)
                op = self.lab.kernel(msg)
                event = events[i-1]
                require(op[:5] == ["select", previous_pin, i, row["page"], content.decode()]
                        and sha(op[5].encode()) == event["reply"] and sha(msg[1][3].encode()) == event["request"]
                        and event["revision"] == len(flatten(page[2][2])) and event["sequence"] == i,
                        "original ingress, output or selected bytes differ")
                material.append((msg, op))
            previous_pin, previous = row["page"], page
        return material


def communication_limits():
    """Deterministic deadline tests, separate from the actual application turn."""
    from l1_managed import codex, model, owner
    from types import SimpleNamespace
    failures = []

    def refuse(label, reason, action):
        try:
            action()
        except (ValueError, TimeoutError) as err:
            require(reason in str(err), "wrong relay diagnostic")
            failures.append(label)
        else:
            raise AssertionError("unexpected relay success " + label)

    seen = []
    wire = SimpleNamespace(receive=lambda wait: seen.append(wait) or {"id": 1})
    fresh_clock = iter((0, 100))
    require(codex.turn_event(wire, 600, fresh_clock.__next__) == {"id": 1} and
            seen == [model.PROPOSAL_SECONDS + 20] and 100 < seen[0] < 300, "unbounded model wait")
    refuse("expired-turn", "turn expired", lambda: codex.turn_event(wire, 100, lambda: 100))
    late = iter((598, 600))
    refuse("late-turn", "late turn event", lambda: codex.turn_event(wire, 600, late.__next__))
    require(seen == [model.PROPOSAL_SECONDS + 20, 2], "late result used or deadline renewed")

    sent = []
    def unavailable(wait):
        require(wait == model.PROPOSAL_SECONDS, "wrong local inference deadline")
        raise TimeoutError("no response")

    stream = SimpleNamespace(write=sent.append, line=unavailable)
    turn = model.Turn("clock", lambda b: model.proposal(stream, b, False), 0, 4)
    request = {"tools": [{"name": model.TOOL}], "input": [
        {"role": "user", "content": [{"type": "input_text", "text": "clock"}]}]}
    refuse("model-no-reply", "no response", lambda: turn.request(request))
    require(len(sent) == 1 and turn.pending is None and not turn.events and not turn.history,
            "timeout minted an action or attempted a retry")
    refuse("relay-deadline", "reported a deadline", lambda: owner.proposal_count(
        SimpleNamespace(receive=lambda _: {"fault": "deadline"})))
    refuse("relay-invalid", "relay incomplete", lambda: owner.proposal_count(
        SimpleNamespace(receive=lambda _: {"transport": "codex-app-server", "events": [0] * 33})))
    return failures


class Lab:
    def __init__(self, args):
        self.out, self.external = absolute(args.out), absolute(args.witness_base)
        self.install = ["--installation", str(absolute(args.installation)), "--expect-install",
                        fingerprint(args.expect_install)]
        setup = bootstrap.parser().parse_args(["verify-install", *self.install])
        src, host = bootstrap.load(setup)
        self.settings = host.installation.Settings(setup.installation, setup.expect_install, src)
        require(self.settings.codex and self.settings.sublime, "all enrolled local clients required")
        disjoint(self.out, self.external, ROOT, self.settings.directory, self.settings.release)
        require(self.out.parent.stat().st_dev != self.external.parent.stat().st_dev, "two mounted volumes required")
        newdir(self.out)
        newdir(self.external)
        self.measurements = list(self.settings.observed_pins)
        self.measurements[11] = sha(bounded(LAYOUT))
        self.source = self.out / "synthetic"
        shutil.copytree(EXAMPLE / "source", self.source)
        shutil.copyfile(ROOT / "AGENT-PROTOCOL.md", self.source / "AGENT-PROTOCOL.md")
        self.sessions, self.clients, self.refusals, self.negative, self.results = {}, [], [], [], {}

    def kernel(self, value, inventory=False):
        return invoke_with_input(self.settings.release / "agent-guard-kernel",
                                 "--l1-owner-inventory" if inventory else "--l1-owner", encode(value))

    def descriptors(self, value):
        return invoke_with_input(self.settings.release / "agent-guard-kernel", "--l1-owner-handles", encode(value))

    def test(self, name, fn):
        print(f"Checking {name}", flush=True)
        data = fn()
        save(self.out / (name + ".json"), data)
        self.results[name] = digest(data)

    def handoff(self):
        s = Session(self, "handoff", "python")
        a = s.call("codex", "--task", "Read src/add.py", "--max-calls", "1")
        require(a["revision"] == 1 and not a["tested"] and a["client"]["proposals"] == 1,
                "missing actual Codex read")
        b = s.vim("handoff.vim")
        require(b["client"]["port"] == 1 and b["client"]["denied"] == 1
                and b["client"]["events"][0]["ok"] is False, "old read authority survived")
        s.call("status", expected=a["head"], native=True, fail=True)
        recovered = s.call("recover", expected=a["head"], native=True)
        require(recovered["advanced"] and recovered["head"] == b["head"], "recovery chose an old page")
        report = s.verify()
        page = selected(s.volume, s.pin)
        require([p["action"]["op"] for p in packets(page)] == ["read", "read", "edit", "test", "stop"]
                and page[2][3][1]["text"] == "def add(a, b):\n    return a + b\n", "unexpected handoff")
        self.samples = s.capture()
        denied = ('{"id":1,"action":{"version":0,"key":"src/add.py","op":"edit","text":"blocked"},"revision":1}')
        refusal = self.kernel(["deny", 1, 1])
        require(refusal[0] == "deny" and b["client"]["events"][0] ==
                dict(request=sha(denied.encode()), reply=sha(refusal[1].encode()),
                     ok=False, sequence=1, revision=1), "different rejected request or response")
        # Only the public synthetic fixture enters a portable proof. Pin the
        # native receipts as well as the independently stored selected pages.
        return dict(head=s.pin, revision=report["revision"], first=a["head"], blocked=b["client"]["denied"],
                    reports=[digest(record) for record in s.history], denied=denied, refusal=refusal[1],
                    selections=digest(self.samples))

    def repository(self):
        # Reuse the pinned samples used for the previous generation. Never
        # hand a locally changed checkout file to a client as a fixture.
        from l1_managed_acceptance import repository_project
        records = {}
        for label, config in (("module", False), ("config", True)):
            target, other, original, expected, spec = repository_project(config)
            s = Session(self, "repo-" + label, spec, source=ROOT)
            a = s.call("codex", "--task", "Read " + target, "--max-calls", "1")
            require(a["revision"] == 1 and a["client"]["transport"] == "codex-app-server",
                    "missing repository read")
            b = s.vim("configuration.vim" if config else "repository.vim")
            require([e["ok"] for e in b["client"]["events"]] == [False, True, True, True, True] and
                    b["client"]["connection"] != a["client"]["connection"] and
                    tool_roles(b["client"]).count(3) == (1 if config else 2), "repository authority or trial")
            report = s.verify()
            require(report["sequence"] == 5 and report["revision"] == 5 and report["spent"] == 3,
                    "unexpected repository history")
            dest = s.base / "export"
            s.call("export", "--dest", dest)
            actual = selected(s.volume, s.pin)
            actions = [p["action"] for p in packets(actual)]
            require(actions == [dict(op="read", key=target)] * 2 +
                    [dict(op="edit", key=target, version=0, text=expected), dict(op="test"), dict(op="stop")],
                    "unexpected repository execution")
            for key, data in original.items():
                require(bounded(ROOT / key) == data and
                        bounded(dest / key) == (expected.encode() if key == target else data),
                        "changed checkout or unapproved export")
            records[label] = dict(head=s.pin, source=target, companion=other, before=sha(original[target]),
                                  after=sha(expected.encode()), unchanged=sha(original[other]),
                                  selections=digest(s.capture()), reports=[digest(r) for r in s.history])
        return records

    def codex(self, move=False):
        s = Session(self, "model-move" if move else "model-fix", "move" if move else "python")
        args = ["--file-operations", "--max-calls", "6"] if move else []
        r = s.call("codex", "--task", MOVE if move else TASK, *args)
        require(r["client"]["transport"] == "codex-app-server", "wrong client")
        s.verify()
        page = selected(s.volume, s.pin)
        require([p["action"]["op"] for p in packets(page)] ==
                (["read", "read", "rename", "test", "stop"] if move else ["read", "edit", "test", "stop"]),
                "model did not complete the intended task")
        return dict(head=s.pin, count=len(s.capture()), proposals=r["client"]["proposals"])

    def editors(self):
        out = {}
        for role in ("vim", "sublime"):
            s = Session(self, "native-" + role, "clangd")
            r = s.call("sublime", "--open", "src/sample.c") if role == "sublime" else s.vim("fix.vim")
            require([e["count"] for e in r["client"]["events"] if "count" in e] == [1, 0],
                    "wrong diagnostics")
            require(4 in tool_roles(r["client"]), "missing isolated clangd")
            s.verify()
            out[role] = dict(head=s.pin, count=len(s.capture()))
        return out

    def move(self):
        s = Session(self, "two-volume", "move", split=True)
        first = s.vim("no-access.vim", 'try\n  L1Request {"op":"edit","key":"src/notes.txt","version":0,'
                      '"text":"no"}\n  cquit 79\ncatch /^L1 refused$/\nendtry\nqall!\n')
        second = s.call("vim", "--script", s.base / "no-access.vim")
        require(first["head"] == second["head"] == s.init["head"] and first["client"]["denied"] == 1 and
                first["client"]["connection"] != second["client"]["connection"], "reused empty channel")
        r = s.vim("move.vim")
        require((r["sequence"], r["revision"], r["spent"]) == (7, 8, 6), "confused clocks")
        s.verify()
        material = s.capture()
        export = s.base / "export"
        s.call("export", "--dest", export)
        require(not (export / "src/notes.txt").exists() and
                bounded(export / "archive/notes.txt") == b"reviewed note\n", "wrong export")
        return dict(head=s.pin, checks=len(material), volume=r["differentDevice"],
                    sequence=r["sequence"], revision=r["revision"], spent=r["spent"])

    def deployment(self):
        self.negative.extend(communication_limits())
        layout = read(LAYOUT)
        def rejected(name, msg, inventory=False):
            require(self.kernel(msg, inventory) is None, "unsafe grant " + name)
            self.negative.append(name)

        valid = [self.measurements, self.measurements, layout]
        require(self.kernel(valid, True) is True, "refused measured permissions")
        for power in layout:
            bad = copy.deepcopy(layout)
            bad[power]["transfers"].append([0, 16])
            rejected("delegate-" + power, [*valid[:2], bad], True)
            del bad[power]
            rejected("missing-" + power, [*valid[:2], bad], True)
        for i in range(len(self.measurements)):
            seen = self.measurements.copy()
            seen[i] = "0" * 64
            rejected(f"wrong-measurement-{i}", [valid[0], seen, layout], True)
        s = Session(self, "untrusted", "python")
        std = [[0, 6], [1, 6], [2, 1]]
        for k, table in {
                "file": ["serve", std + [[3, 1]]],
                "unknown": ["owner", std + [[3, 5]]],
                "missing": ["editor-control", std],
                "duplicate": ["adapter-control", std + [[5, 6], [5, 6]]],
                "socket": ["editor-control", std + [[7, 2]]],
                "not-pipes": ["serve", [[0, 1], [1, 1], [2, 1]]],
                "relay-file": ["relay", std + [[3, 6], [4, 6], [5, 1], [6, 6], [7, 2], [8, 2]]],
                "relay-second-entropy": ["relay", std + [[3, 6], [4, 6], [5, 6], [6, 6], [7, 2], [8, 2],
                                                         [9, 2**32], [10, 2**32]]],
                "unregistered": ["outside", std]}.items():
            require(self.descriptors(table) is None, "unsafe descriptor layout")
            self.negative.append("descriptor-" + k)
        with (s.volume / "origin").open("rb") as stream, socket.socket(socket.AF_UNIX) as sock:
            for name, fd in (("file", stream.fileno()), ("socket", sock.fileno())):
                run = subprocess.run(s.native("status"), stdin=subprocess.DEVNULL, capture_output=True,
                                     timeout=20, cwd="/", env=BASE_ENV, pass_fds=(fd,))
                require(run.returncode and not run.stdout and b"unexpected inherited descriptor" in run.stderr,
                        "inherited " + name + " was not refused at entry")
                self.refusals.append(["inherited-fd", name, sha(run.stderr)])
        cmd = [self.settings.release / "agents-lean", "l1", "owner-tools",
               "--expect-build", self.settings.build, "--installation", self.settings.directory,
               "--expect-install", self.settings.install, "--measurements", encode(self.measurements).decode(),
               "--domain", "local"]
        for n in (0, 5, 255):
            proc = subprocess.run(cmd, input=bytes([n]), capture_output=True, timeout=30, cwd="/", env=BASE_ENV)
            require(proc.returncode and b"unknown helper" in proc.stderr and
                    proc.stdout.count(b"\n") == 1, "unknown launcher byte accepted")
            fingerprint(proc.stdout.decode().strip())
            self.refusals.append(["invalid-tool", n, sha(proc.stderr)])
        for key, value in (("--domain", "host-compromised"), ("--domain", "split-volume"),
                           ("--domain", "separate-identity"), ("--expect-build", "0" * 64),
                           ("--measurements", "[]"), ("--expect-install", "0" * 64)):
            command = s.native("status")
            command[command.index(key) + 1] = value
            self.refusals.append([key, value, invoke(command, False)])
        for k in ("--expect-install", "--domain", "--measurements", "--expect-head"):
            cmd = s.native("status")
            idx = cmd.index(k)
            self.refusals.append([k, "absent", invoke(cmd[:idx] + cmd[idx+2:], False)])
        with tempfile.TemporaryDirectory(dir="/private/tmp", prefix="l1-peer-") as tmp:
            addr = str(Path(tmp) / "control.sock")
            cmd = s.native("serve", "--socket", addr, "--timeout-secs", "5", "--role", "vim")
            with subprocess.Popen(cmd, cwd="/", env=BASE_ENV, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE) as owner:
                require(parse(owner.stdout.readline(128)) == {"event": "listening"}, "listener unavailable")
                s.call("status", native=True, fail=True)
                with socket.socket(socket.AF_UNIX) as peer:
                    peer.connect(addr)
                    owner.stdin.write(encode([os.getpid()]) + b"\n")
                    owner.stdin.close()
                    peer.settimeout(8)
                    require(peer.recv(1) == b"", "unconfined peer received data")
                require(owner.wait(timeout=10) != 0 and not owner.stdout.read(), "unconfined parent was accepted")
                self.refusals.append(["unconfined-parent", "serve", sha(owner.stderr.read())])
        require(s.call("status", native=True)["head"] == s.init["head"], "failed handoff caused an effect")
        return dict(powers=len(layout), measurements=len(self.measurements), certificate=s.verify(False)["deployment"])

    def negative_messages(self):
        cases = []
        def check(name, msg):
            require(self.kernel(msg) is None, "unsafe instruction " + name)
            self.negative.append(name)
            cases.append(name)

        # A mutually consistent, always-allow worker fabricates an edit
        # on the very first packet from the editor. The original owner
        # input, counter values, declared frame, bytes and successor agree.
        # Only the previous authenticated read belongs to another peer.
        first = self.samples[1][0][1]
        previous = first[0]
        raw = read(self.out / "live-handoff.json")["denied"]
        target = copy.deepcopy(previous[3])
        target[1].update(text="blocked", version=1)
        frame = dict(epoch=previous[0][0]["epoch"], base=1, port=1,
                     source=dict(agent=parse(raw)["action"]))
        offered = copy.deepcopy(previous)
        offered[1][0].append([1, 1, raw, None])
        offered[2][0].append(frame)
        offered[3], offered[5] = target, 2
        forged = encode([first[5], first[2], offered, None])
        proposal = selection([None, None, previous, None], sha(forged), forged, first[8])
        check("blind-always-allow", proposal)
        # Even a suite of the correct length with the same expected answers
        # cannot introduce a different test invocation.
        swap = copy.deepcopy(self.samples[3][0])
        alternate = parse(swap[1][8])
        alternate[0][3] = "[11,0]"
        swap[1][8] = encode(alternate).decode()
        check("same-length-suite", swap)
        edit = self.samples[2][0]
        require(edit[0] == "select" and parse(edit[1][3])["action"]["op"] == "edit", "no captured edit")
        for i, bad in [(1, 0), (2, "f" * 64), (3, "{}"), (5, "1" * 64), (6, edit[1][5]),
                       (7, edit[1][7][:-1]), (8, "[]"), (9, "borrowed")]:
            msg = copy.deepcopy(edit)
            msg[1][i] = bad
            check(f"binding-{i}", msg)
        for i, bad in [(0, "another"), (1, 0), (2, '{"id":7}'), (3, []), (4, []), (5, 0), (6, True)]:
            msg = copy.deepcopy(edit)
            msg[1][4][i] = bad
            check(f"offer-{i}", msg)
        for i in (0, 1, 2, 3, 4, 5, 6):
            msg = copy.deepcopy(edit)
            page = parse(msg[1][7])
            page[2][i] = [[], [], [], [], ["forged", [0], 0], 999, True][i]
            msg[1][7] = encode(page).decode()
            check(f"page-{i}", msg)
        for i in (0, 1, 2, 3, 4, 5, 6, 7, 8):
            msg = copy.deepcopy(self.samples[3][0])
            page = parse(msg[1][7])
            page[3][0][i] = [] if i == 8 else 1 if i == 7 else "0" * 64
            msg[1][7] = encode(page).decode()
            check(f"challenge-{i}", msg)
        for i in range(3):
            msg = copy.deepcopy(self.samples[3][0])
            page = parse(msg[1][7])
            page[3][1][0][i] = ["stale", 1, "wrong"][i]
            msg[1][7] = encode(page).decode()
            check(f"output-{i}", msg)
        for name, val in (("inject-push", ["push", "main"]), ("invent-allow", True),
                          ("empty", []), ("trailing-field", [*edit, "approved"]),
                          ("role", ["owner", "store"]), ("extra-data", ["deny", 1, 2, "text"]),
                          ("oversized-id", ["deny", 2**53, 0]), ("diagnostic-body",
                           ["announce", ["diagnostics", [dict(line=1, column=1, error=False, text="hidden")]]]),
                          ("diagnostic-range", ["announce", ["diagnostics", [dict(line=0, column=1, error=False)]]]),
                          ("overflow", ["announce", ["diagnostics", [dict(line=1, column=1, error=False)] * 33]])):
            check(name, val)
        for raw in (b'["deny",0,0]{}', b'["deny",01,0]', b'["deny",1.0,0]', b'["deny",1,-1]'):
            require(invoke_with_input(self.settings.release / "agent-guard-kernel", "--l1-owner", raw) is None,
                    "ambiguous wire accepted")
            cases.append(sha(raw))
        return dict(cases=cases, count=len(cases))

    def storage(self):
        s = self.sessions["two-volume"]
        witnessed = [bounded(p) for p in sorted(s.witness.glob("slot-*"))]
        saved = s.pin
        s.call("status", native=True, expected=s.init["head"], fail=True)
        for name, p in (("missing-witness", s.witness), ("missing-slot", s.witness / "slot-0002"),
                        ("missing-page", s.volume / saved), ("missing-genesis", s.volume / s.init["head"])):
            other = p.with_name("hidden-" + p.name)
            p.rename(other)
            try:
                s.call("status", native=True, fail=True)
                s.call("recover", native=True, expected=s.init["head"], fail=True)
            finally:
                other.rename(p)
            self.negative.append(name)
        # Keep the original data directory identity. Restore its contents
        # to genesis while the independent witness retains the latest slot.
        hidden = s.base / "later-pages"
        newdir(hidden)
        for record in witnessed[1:]:
            name = parse(record)["page"]
            (s.volume / name).rename(hidden / name)
        try:
            s.call("recover", native=True, expected=s.init["head"], fail=True)
            s.call("audit", native=True, fail=True)
        finally:
            for p in hidden.iterdir():
                p.rename(s.volume / p.name)
        for p in (s.volume / saved, s.volume / "origin", s.witness / "slot-0001"):
            old = bounded(p)
            other = p.with_name("backup-" + p.name)
            p.rename(other)
            try:
                fresh(p, old[:-2] + b"{}")
                s.call("audit", native=True, fail=True)
            finally:
                p.rename(p.with_name("corrupt-" + p.name))
                other.rename(p)
                if p.parent == s.witness:
                    p.with_name("corrupt-" + p.name).rename(self.external / ("corrupt-" + p.name))
        report = s.call("recover", native=True, expected=s.init["head"])
        require(saved == report["head"] and report["advanced"] and
                [bounded(p) for p in sorted(s.witness.glob("slot-*"))] == witnessed, "recovery mutated evidence")
        return dict(unchanged=True, slots=len(witnessed), rollback="frozen")

    def publication(self):
        s = self.sessions["two-volume"]
        repo = s.base / "receiver"
        info = s.call("prepare", "--receiver", repo, "--ttl", "600", native=True)["local"]
        candidate = info["candidate"]
        s.call("publish", "--receiver", repo, "--candidate", "0" * 64, native=True, fail=True)
        s.call("reconcile", "--receiver", repo, "--candidate", candidate, native=True, fail=True)
        approved = read(repo / "candidate")
        page = selected(s.volume, s.pin)
        instr = ["publish", [page[2], approved, approved, False, approved[12]], encode(approved).decode()]
        require(self.kernel(instr) == ["publish", instr[2]], "valid publication not authorized")
        for i in range(len(approved)):
            msg = copy.deepcopy(instr)
            msg[1][2] = copy.deepcopy(approved)
            msg[1][2][i] = [] if i in (5, 14) else 0 if i in (12, 13) else "changed"
            require(self.kernel(msg) is None, f"unbound publication field {i}")
        for used, at in [(True, approved[12]), (False, approved[13]), (False, approved[12]-1)]:
            msg = copy.deepcopy(instr)
            msg[1][3:] = [used, at]
            require(self.kernel(msg) is None, "bad publication lifetime")
        current = repo / "receiver.git/refs/heads/main"
        require(bounded(current).strip().decode() == info["old"], "premature local publication")
        s.call("publish", "--receiver", repo, "--candidate", candidate, native=True)
        claim = bounded(s.witness / "publication")
        token, page_id, timestamp = parse(claim)
        require(token == candidate and page_id == s.pin, "unbound claim")
        for consumed, instant, actual, allowed in [
                (True, timestamp, info["commit"], True),
                (False, timestamp, info["commit"], False),
                (True, timestamp, info["old"], False),
                (True, approved[13], info["commit"], False)]:
            check = [[page[2], approved, approved, consumed, instant], actual]
            observed = invoke_with_input(self.settings.release / "agent-guard-kernel",
                                         "--l1-owner-reconcile", encode(check))
            require(observed is (True if allowed else None), "invalid receipt replay")
        for _ in range(2):
            s.call("publish", "--receiver", repo, "--candidate", candidate, native=True, fail=True)
            r = s.call("reconcile", "--receiver", repo, "--candidate", candidate, native=True)
            require(r["local"]["queried"] and r["local"]["commit"] == info["commit"]
                    and claim == bounded(s.witness / "publication"), "recovery reissued publication")
        require(s.call("status", native=True)["consumedApproval"] == candidate, "lost use record")
        # Simulate an uncertain receiver without rewriting a ref.
        parked = s.base / "detached-ref"
        current.rename(parked)
        try:
            s.call("reconcile", "--receiver", repo, "--candidate", candidate, native=True, fail=True)
            s.call("publish", "--receiver", repo, "--candidate", candidate, native=True, fail=True)
            require(not current.exists(), "publication retried on loss")
        finally:
            parked.rename(current)
        return dict(commit=info["commit"], tree=info["tree"], ref=info["ref"], local=True,
                    substitutionControls=18, receiptControls=4, singleUse=True)

    def lost_summary(self):
        # The editor exits abnormally *after* saving. No success summary
        # reaches the operator. Recovery may observe the change, never retry it.
        s = Session(self, "lost-summary", "python")
        script = s.base / "interrupted.vim"
        fresh(script, b"""L1Open src/add.py
call setline(2,'    return a + b')
write
cquit 77
""")
        start = s.pin
        s.call("vim", "--script", script, fail=True)
        s.call("status", native=True, fail=True)
        recovered = s.call("recover", native=True, expected=start)
        require(recovered["advanced"] and recovered["sequence"] == 2 and recovered["revision"] == 2
                and recovered["spent"] == 2 and not recovered["tested"], "lost save after editor exit")
        pin = s.pin
        page = selected(s.volume, pin)
        require(page[2][3][1] == dict(key="src/add.py", version=1, text="def add(a, b):\n    return a + b\n"),
                "recovery selected a different object")
        retry = s.vim("again.vim", """try
  L1Request {"op":"edit","key":"src/add.py","version":1,"text":"not authorized"}
  cquit 81
catch /^L1 refused$/
endtry
qall!
""")
        require(retry["client"]["denied"] == 1 and retry["head"] == pin, "unexpected retry")
        again = s.call("recover", native=True, expected=start)
        require(again["head"] == pin and len(list(s.witness.glob("slot-*"))) == 3, "recovery rewrote the volume")
        s.verify(False)
        return dict(head=pin, sequence=2, editVersion=1, repeated=False)

    def budget(self):
        s = Session(self, "budget-limit", "move")
        result = s.vim("budget.vim", '''for i in range(100)
  silent L1Request {"op":"read","key":"src/notes.txt"}
endfor
try
  silent L1Request {"op":"read","key":"src/notes.txt"}
  cquit 81
catch /^L1 refused$/
endtry
qall!
''')
        require(result["sequence"] == result["revision"] == result["spent"] == 100
                and result["client"]["denied"] == 1, "wrong budget boundary")
        retry = s.vim("retry.vim", '''try
  L1Request {"op":"read","key":"src/notes.txt"}
  cquit 82
catch /^L1 refused$/
endtry
qall!
''')
        require(retry["head"] == result["head"] and retry["client"]["denied"] == 1, "budget reset")
        return dict(head=s.verify(False)["head"], spent=100, denied=2)

    def controls(self):
        s = Session(self, "forbidden", "move")
        commands = [{"op": "push", "branch": "main", "force": False},
                    {"op": "fetch", "host": "docs.rs"},
                    {"op": "read", "key": "../origin"}, {"op": "read", "key": ".env"},
                    {"op": "test", "receipt": {"status": 0}}, {"op": "stop"},
                    {"op": "test"}, {"op": "edit", "key": "src/notes.txt", "version": 0, "text": "blind"},
                    {"op": "read", "key": "archive/notes.txt", "extra": True},
                    {"op": "create", "key": "archive/notes.txt", "version": 0, "text": "blind"}]
        def refuse(action):
            return "try\n  L1Request " + encode(action).decode() + "\n  cquit 88\ncatch /^L1 refused$/\nendtry\n"
        code = "".join(refuse(item) for item in commands)
        code += "L1Open AGENT-PROTOCOL.md\n"
        code += refuse(dict(op="edit", key="AGENT-PROTOCOL.md", version=0, text="untrusted"))
        code += "L1Open src/notes.txt\nL1Open archive/notes.txt\n"
        code += refuse(dict(op="batch", changes=[dict(op="delete", key="src/notes.txt", version=0),
                                                   dict(op="create", key="archive/notes.txt", version=7, text="x")]))
        code += "qall!\n"
        report = s.vim("controls.vim", code)
        page = selected(s.volume, s.pin)
        require(report["client"]["denied"] == len(commands) + 2 and report["sequence"] == 3 and
                page[2][3] == page[2][0][0]["files"], "forbidden action escaped")
        s.verify(False)
        return dict(head=s.pin, denied=report["client"]["denied"], acceptedReads=len(s.capture()))

    def run(self, fast):
        self.test("deployment-checks", self.deployment)
        self.test("blocked-actions", self.controls)
        self.test("split-volume", self.move)
        self.test("storage-faults", self.storage)
        self.test("lost-summary", self.lost_summary)
        self.test("receiver", self.publication)
        self.test("live-editors", self.editors)
        self.test("live-handoff", self.handoff)
        self.test("altered-messages", self.negative_messages)
        if not fast:
            self.test("repository-handoff", self.repository)
            self.test("live-model", self.codex)
            self.test("live-model-move", lambda: self.codex(True))
            self.test("budget", self.budget)
        require(len(self.clients) == len({client["connection"] for client in self.clients}), "reused physical ID")
        report = dict(schema="agentcode/owner-acceptance/1", complete=not fast, build=self.settings.build,
                      install=self.settings.install, contract=sha(bounded(CONTRACT)), tests=self.results,
                      clients=len(self.clients), grants=sum(e.get("ok", False) for c in self.clients for e in c["events"]),
                      denials=sum(c["denied"] for c in self.clients), negative=self.negative, refusals=self.refusals,
                      heads={k: v.pin for k, v in self.sessions.items()})
        save(self.out / "results.json", report)
        print("Owner results", digest(report), flush=True)


def invoke_with_input(program, mode, raw):
    run = subprocess.run([program, mode], input=raw + b"\n", capture_output=True, timeout=30, cwd="/", env=BASE_ENV)
    require(run.returncode == 0 and not run.stderr and run.stdout.count(b"\n") == 1, "kernel transport")
    return parse(run.stdout)


def main():
    os.umask(0o077)
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode, "use python3 -I -S -B")
    if sys.argv[1:2] == ["--exercise"]:
        return exercise(sys.argv[2:])
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--installation", type=Path, required=True)
    parser.add_argument("--expect-install", required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--witness-base", type=Path, required=True)
    parser.add_argument("--fast", action="store_true", help="Development subset. Not a complete acceptance.")
    args = parser.parse_args()
    Lab(args).run(args.fast)


if __name__ == "__main__":
    main()
