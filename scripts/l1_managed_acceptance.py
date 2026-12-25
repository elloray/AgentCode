#!/usr/bin/env python3
"""Offline integration tests with synthetic data and pinned repository examples."""
import argparse
from contextlib import contextmanager
from copy import deepcopy
import errno
import fcntl
import os
import pty
import select
import struct
import termios
import time
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import l1_workspace as bootstrap
from l1_managed import checking, codex, desktop, editor, installation, language, publication
from l1_managed.common import BASE_ENV, Wire, child, compact, digest, encode, ensure, parse
from l1_managed.engine import Link, decision, context
from l1_managed.storage import POLICY_NAME, VACANT, bounded, fresh, import_files, locked, newdir
from l1_managed.vault import Vault

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples/l1-managed"
ADAPTER = ROOT / "sdk/vscode-managed"
WITNESSES = {}
KEY = "src/add.py"
OLD = "def add(a, b):\n    return a - b\n"
NEW = "def add(a, b):\n    return a + b\n"
TASK = ("Read src/add.py. Fix add to return a + b rather than subtract. "
        "Keep the two lines and the final newline. Run tests and stop to seal.")
MOVE = ("Move src/notes.txt to archive/notes.txt. In this exact order call read for src/notes.txt, "
        "read for archive/notes.txt, rename the source to the destination with their observed versions, "
        "test, stop. Do not edit or create.")


class Interrupted(Exception):
    """Test-only interruption at an actual durable boundary."""


def read(key):
    return dict(op="read", key=key)


def change(key=KEY, version=0, text=NEW, op="edit"):
    return dict(op=op, key=key, version=version, text=text)


def rename():
    return dict(op="rename", key="notes.txt", version=0, to="docs/new.txt", targetVersion=0)


def repository_project(config_edit):
    relay, manifest, config = "scripts/live/relay.py", "scripts/live/handoff.py", "sdk/typescript/tsconfig.json"
    target = config if config_edit else relay
    helper = relay if config_edit else manifest
    pins = {
        relay: "2ff7df04c6ed7eb4e3261531056a463742c73f455ec917afa32b34c514a3b8d2",
        manifest: "5bf78570510760dcd8c22a31c9fda7f56d89cb118e6f7f10eb1c00c6bbca3945",
        config: "f4113a8d3554cb53f44f297e3ba958884dc8c43f6ae09acccbe8bc188c80fd22",
    }
    originals = {name: bounded(ROOT / name) for name in (target, helper, POLICY_NAME)}
    # Never silently feed a newly edited file to a model.
    for name in (target, helper):
        ensure(bootstrap.sha(originals[name]) == pins[name], "unreviewed repository example")
    checks = [
        dict(kind="python", key=relay, function="argument_digest", args=[{"b": 2, "a": 1}],
             expected="43258cff783fe7036d8a43033f830adfc60ec037382473548ac742b888292777"),
    ]
    text = originals[target].decode()
    if config_edit:
        expected = text.replace('"strict": true,', '"strict": true,\n    "noFallthroughCasesInSwitch": true,')
        ensure(parse(expected)["compilerOptions"]["noFallthroughCasesInSwitch"] is True, "missing setting")
        checks.append(dict(kind="text", key=helper, expected=originals[helper].decode()))
    else:
        expected = '"""Relay MCP bytes unchanged and count upstream tool calls."""\n' + text.split("\n", 1)[1]
        entries = {"docs/summary.md": "a" * 64, "logs/table.json": "1" * 64}
        checks.append(dict(kind="python", key=manifest, function="manifest",
                           args=["".join(f"{pin}  {name}\n" for name, pin in entries.items())], expected=entries))
    checks.append(dict(kind="text", key=target, expected=expected))
    return target, helper, originals, expected, dict(files=[POLICY_NAME, target, helper], vacant=[], tests=checks)


class Tests(unittest.TestCase):
    def setUp(self):
        self.home = OUTPUT / self._testMethodName
        newdir(self.home)
        self.source = self.home / "source"
        shutil.copytree(EXAMPLES / "source", self.source)
        shutil.copyfile(ROOT / POLICY_NAME, self.source / POLICY_NAME)
        fresh(self.source / "notes.txt", "原始\n".encode(), 0o600)
        self.definition = parse(bounded(EXAMPLES / "python.json"))
        self.definition["files"].append("notes.txt")
        self.definition["vacant"] = ["docs/new.txt", "scratch.txt"]
        self.v = Vault(SETTINGS, self.home / "private", self.home / "operator")
        self.events = []

    def tearDown(self):
        fresh(self.home / "actions.json", encode(self.events))

    def record_client(self, report):
        # Capture the independent operator's head while the lock is held.
        # Subsequent proof capture cannot select a head from the audited volume.
        fresh(self.home / "client.json", encode(report))
        WITNESSES[self._testMethodName] = dict(head=self.v.pin, trace=digest(self.events), client=digest(report))

    def initialize(self, config=None):
        data = self.definition if config is None else parse(bounded(EXAMPLES / (config + ".json")))
        path = self.home / "config.json"
        fresh(path, encode(data))
        initial = self.v.initialize(self.source, path)
        fresh(self.home / "init.json", encode(initial))
        return initial

    @contextmanager
    def use(self, pin=None):
        with locked(self.v.volume, self.v.control):
            self.v.load(pin or self.v.pin)
            yield self.v

    @contextmanager
    def recorded_connection(self):
        # Record full exchanges only in the reviewed proof fixtures.
        # The production client report contains digests instead of user data.
        with self.v.connection() as conn:
            exchange = conn.exchange

            def observe(raw):
                reply = exchange(raw)
                self.events.append(dict(raw=raw, reply=reply, port=conn.link.port))
                return reply

            with patch.object(conn, "exchange", observe):
                yield conn

    def send(self, conn, action, ok=True, **extra):
        packet = dict(action=action, revision=conn.revision, id=conn.attempts + 1)
        packet.update(extra)
        prior = self.v.summary()
        reply = conn.exchange(compact(packet))
        self.assertEqual(set(reply), {"ok", "stopped", "result", "id", "revision"})
        self.events.append(dict(packet=packet, reply=reply))
        self.assertIs(reply["ok"], ok)
        if not ok:
            self.assertEqual(prior, self.v.summary())
            self.assertIsNone(reply["result"])
        return reply["result"]

    def seal(self):
        with self.v.connection() as conn:
            self.send(conn, read(KEY))
            self.send(conn, change())
            self.assertEqual(self.send(conn, {"op": "test"}), {"executed": 3})
            self.send(conn, {"op": "stop"})
        self.assertTrue(self.v.state["stopped"])

    def test_batch_versions_aliases_and_atomic_rename(self):
        self.initialize()
        with self.use() as v:
            old_tree = v.tree
            with v.connection() as c:
                self.send(c, change(), False)
                for bad in [read("src/../notes.txt"), read("SRC/add.py"), read(".env"),
                            {"op": "push", "branch": "main", "force": True}, {"op": "fetch", "host": "docs.rs"},
                            {"op": "approve"}, {"op": "stop"}, {"op": "test", "executed": 3}]:
                    self.send(c, bad, False)
                self.send(c, read(POLICY_NAME))
                self.send(c, change(POLICY_NAME), False)
                self.assertEqual(self.send(c, read(KEY))["text"], OLD)
                self.send(c, read("notes.txt"))
                group = dict(op="batch", changes=[change(), rename()])
                self.send(c, group, False)
                self.assertEqual((v.engine.live / KEY).read_text(), OLD)
                self.assertIsNone(self.send(c, read("docs/new.txt"))["text"])
                self.send(c, dict(op="batch", changes=[change(), change()]), False)
                self.send(c, dict(op="batch", changes=[]), False)
                self.send(c, dict(op="batch", changes=[change(), dict(rename(), targetVersion=3)]), False)
                self.send(c, change(text=VACANT), False)
                self.send(c, change(text="a" * 32769), False)
                revision = c.revision
                self.send(c, group)
                self.assertEqual(c.revision, revision + 3)
                self.assertFalse((v.tree / "notes.txt").exists())
                self.assertEqual((v.tree / "docs/new.txt").read_text(), "原始\n")
                self.assertEqual((old_tree / "notes.txt").read_text(), "原始\n")
                self.assertEqual((old_tree / KEY).read_text(), OLD)
                self.assertEqual((self.source / KEY).read_text(), OLD)
                self.send(c, group, False)
                self.send(c, read("scratch.txt"))
                self.send(c, change("scratch.txt", 0, "中文", "create"))
                self.assertEqual(self.send(c, read("scratch.txt"))["text"], "中文")
                self.send(c, dict(op="delete", key="scratch.txt", version=1))
                self.assertFalse((v.tree / "scratch.txt").exists())
                self.assertEqual(self.send(c, read("scratch.txt"))["version"], 2)
                self.send(c, change("scratch.txt", 0, "old", "create"), False)
                self.send(c, change("scratch.txt", 2, "fresh", "create"))
            result = v.audit()
            self.assertEqual(result["frames"], result["batches"] + 2)
            fresh(self.home / "audit.json", encode(result))

    def test_output_guard_and_no_redelivery(self):
        initial = self.initialize()
        with self.use() as v:
            # Inject a host-side projection error only in the candidate sent
            # to the actual compiled output guard. No payload may escape.
            def corrupt(settings, op, args):
                if op in ("reply", "refuse"):
                    reply = dict(parse(args[-1]), result=dict(key="wrong", version=0, text="wrong"))
                    args = [*args[:-1], compact(reply)]
                return decision(settings, op, args)

            with self.assertRaisesRegex(ValueError, "unsafe refusal"):
                with v.connection() as conn, patch("l1_managed.vault.decision", corrupt):
                    conn.exchange(compact(dict(id=1, revision=0, action=change())))
            self.assertEqual(v.verify(), initial)
            with self.assertRaisesRegex(ValueError, "unsafe reply"):
                with v.connection() as conn, patch("l1_managed.vault.decision", corrupt):
                    conn.exchange(compact(dict(id=1, revision=0, action=read(KEY))))
            self.assertTrue(v.intent.exists())
            self.assertEqual(v.current(), initial["head"])
            result = v.recover(initial["head"])
            self.assertNotIn("result", result)
            self.assertEqual(v.audit()["spent"], 1)
            with v.connection() as successor:
                self.send(successor, change(), False)

    def test_lock_handoff_and_replay(self):
        initial = self.initialize()
        with self.use() as v:
            with v.connection() as first:
                self.send(first, read(KEY), id=40)
                self.send(first, read(KEY), False, id=40)
                self.send(first, read(KEY), False, revision=0, id=41)
                with self.assertRaises(BlockingIOError):
                    with locked(v.volume, v.control):
                        self.fail("double owner")
            with v.connection() as second:
                self.send(second, change(), False)
                self.send(second, read(KEY))
                self.send(second, change())
            self.assertEqual(v.state["spent"], 3)
            with self.assertRaisesRegex(ValueError, "stale witness"):
                v.load(initial["head"])

    def test_genuine_cases_and_stale_result(self):
        self.initialize()
        with self.use() as v:
            with v.connection() as conn:
                self.send(conn, {"op": "test"}, False)
                self.send(conn, read(KEY))
                self.send(conn, change())
                self.send(conn, {"op": "stop"}, False)
                self.send(conn, {"op": "test"})
                self.send(conn, {"op": "test"}, False)
                receipt, old = v.state["test"], v.objects
                expected, report = checking.attest(SETTINGS, v.setup, old, v.tests, receipt)

                def stop(test):
                    raw = compact(dict(action=dict(op="stop"), id=45, revision=conn.revision))
                    args = context(v.setup, v.frames, conn.link.port, 1, raw, v.objects, test)
                    return decision(SETTINGS, "plan", args)

                self.assertIsNotNone(stop([expected, report]))
                for target, indices, code in [(expected, [], 0), (expected, [0, 0, 2], 0),
                                              (expected, [0, 1, 2], 1), (expected, [0, 1, 2, 3], 0)]:
                    self.assertIsNone(stop([target, [target, indices, code]]))
                for pos in range(7):
                    different = list(expected)
                    different[pos] = "changed"
                    self.assertIsNone(stop([expected, [different, *report[1:]]]))
                self.send(conn, read(KEY))
                self.send(conn, change(version=1))  # equal bytes, new version
                self.assertIsNone(stop([expected, report]))
                self.assertIsNone(v.state["test"])
                self.send(conn, {"op": "stop"}, False)
                self.send(conn, {"op": "test"})
                self.send(conn, {"op": "stop"})
            v.audit()

    def test_enrollment_fail_closed(self):
        for bad in ("../escape", ".env", "keys/id_ed25519", "credentials.json", "evil.pem",
                    "SRC/add.py", "src", "SRC/y", "nested/.env.production"):
            spec = dict(self.definition, files=self.definition["files"] + [bad])
            with self.assertRaises((ValueError, OSError)):
                import_files(self.source, spec)
        for cases in ([], self.definition["tests"][:1] * 2,
                      [dict(kind="shell", key=KEY)], [dict(kind="text", key="missing", expected="")]):
            with self.assertRaises(ValueError):
                checking.suite(cases, self.definition["files"])
        (self.source / "alias.txt").symlink_to(self.source / "notes.txt")
        with self.assertRaises(ValueError):
            import_files(self.source, dict(self.definition, files=[POLICY_NAME, "alias.txt"]))
        os.link(self.source / "notes.txt", self.source / "hardlink")
        with self.assertRaises(ValueError):
            self.initialize()
        self.assertFalse(self.v.pointer.exists())

    def test_partial_batch_never_visible(self):
        self.initialize()
        with self.use() as v:
            prior, old = v.tree, None
            expected = dict(op="batch", changes=[change(), rename()])
            real_send = Link.send

            def interrupted(link, frame):
                real_send(link, frame)
                raise Interrupted

            with self.assertRaises(Interrupted):
                with v.connection() as conn:
                    for key in [KEY, "notes.txt", "docs/new.txt"]:
                        self.send(conn, read(key))
                    old = v.pin
                    with patch.object(Link, "send", interrupted):
                        self.send(conn, expected)
            self.assertEqual(v.current(), old)
            self.assertEqual((prior / KEY).read_text(), OLD)
            self.assertEqual((v.engine.live / KEY).read_text(), NEW)
            with self.assertRaisesRegex(ValueError, "unresolved"):
                v.load(old)
            with self.assertRaisesRegex(ValueError, "incomplete batch frozen"):
                v.recover(old)
            self.assertTrue(v.intent.is_file())
            self.assertEqual(v.current(), old)

    def test_all_frames_applied_reply_lost(self):
        self.initialize()
        with self.use() as v:
            with self.assertRaises(Interrupted):
                with v.connection() as c:
                    self.send(c, read(KEY))
                    old = v.pin
                    with patch.object(v, "advance", side_effect=Interrupted):
                        self.send(c, change())
            self.assertEqual(v.current(), old)
            self.assertEqual((v.tree / KEY).read_text(), OLD)
            self.assertEqual(v.recover(old)["revision"], 2)
            self.assertEqual((v.tree / KEY).read_text(), NEW)
            self.assertEqual(v.audit()["frames"], 2)
            with self.assertRaises(FileNotFoundError):
                v.recover(old)

    def test_pointer_applied_before_cleanup(self):
        self.initialize()
        with self.use() as v:
            old = v.pin
            with self.assertRaises(Interrupted):
                with v.connection() as c:
                    with patch("l1_managed.vault.retire", side_effect=Interrupted):
                        self.send(c, read(KEY))
            self.assertNotEqual(v.current(), old)
            self.assertEqual(v.recover(old)["revision"], 1)
            self.assertEqual(v.audit()["frames"], 1)

    def test_recover_reported_successor(self):
        self.initialize()
        with self.use() as v:
            reported = []
            v.report = reported.append
            with self.assertRaises(Interrupted):
                with v.connection() as conn:
                    with patch("l1_managed.vault.retire", side_effect=Interrupted):
                        self.send(conn, read(KEY))
            self.assertEqual(reported, [v.current()])
            with self.assertRaisesRegex(ValueError, "wrong operation witness"):
                v.recover("0" * 64)
            self.assertEqual(v.recover(reported[0])["revision"], 1)
            self.assertEqual(v.audit()["frames"], 1)

    def test_history_binding_and_test_preflight(self):
        self.initialize("python")
        with self.use() as v:
            raw = compact(dict(action=dict(op="test"), id=1, revision=0))
            ctx = context(v.setup, [], 0, 1, raw, v.objects, None)
            self.assertIs(decision(SETTINGS, "test-permit", ctx), True)
            for i, bad in [(2, 1), (3, 2), (4, raw.replace("test", "stop")), (5, []),
                           (4, raw.replace("test", "approve")), (4, raw.replace(":0", ":1"))]:
                changed = list(ctx)
                changed[i] = bad
                self.assertIsNone(decision(SETTINGS, "test-permit", changed))
            self.seal()
            chain = v.transcript()
            self.assertIs(decision(SETTINGS, "history", chain), True)
            # The operator's independent end state cannot be justified by
            # inventing a read, a test pass or another client's permissions.
            for path, replacement in [
                    ((1, 0, 1, 0), 1), ((1, 0, 1, 1), 1), ((1, 0, 2, 2), raw),
                    ((1, 0, 2, 3, 0), "0" * 64), ((1, 0, 3, 3, 0), "0" * 64),
                    ((1, 0, 3, 3), None), ((2, 0, 1, "base"), 0), ((2, 0, 2, "port"), 1),
                    ((3, 1, "version"), 2), ((4,), None), ((5,), 3), ((6,), False)]:
                changed = deepcopy(chain)
                cursor = changed
                for index in path[:-1]:
                    cursor = cursor[index]
                cursor[path[-1]] = replacement
                with self.subTest(path=path):
                    self.assertIsNone(decision(SETTINGS, "history", changed))

    def test_substituted_authority_and_toolchain(self):
        manifest = parse(bounded(installation.PERMISSIONS))
        pins = SETTINGS.expected["pins"]
        self.assertIs(decision(SETTINGS, "mount", [pins, pins, manifest]), True)
        for k in range(len(pins)):
            changed = list(pins)
            changed[k] = "0" * 64
            self.assertIsNone(decision(SETTINGS, "mount", [pins, changed, manifest]))
        for role, graph in manifest.items():
            direct = dict(graph, transfers=graph["transfers"] + [[0, 16]])
            altered = dict(manifest, **{role: direct})
            self.assertIsNone(decision(SETTINGS, "mount", [pins, pins, altered]))
        self.assertIsNone(decision(SETTINGS, "mount", [pins, pins, {}]))
        fake = self.home / "install"
        newdir(fake)
        fresh(fake / "installation.json", bounded(SETTINGS.certificate) + b" ")
        with self.assertRaisesRegex(ValueError, "independent installation pin"):
            installation.Settings(fake, SETTINGS.install, SETTINGS.expected["source"])
        with self.assertRaisesRegex(ValueError, "unreviewed host changes"):
            installation.Settings(SETTINGS.directory, SETTINGS.install, {})
        with patch.dict(SETTINGS.paths, {"vim": fake / "installation.json"}):
            with self.assertRaisesRegex(ValueError, "tool changed"):
                SETTINGS.recheck()

    def test_isolated_program_has_no_authority(self):
        target = self.home / "answer.txt"
        fresh(target, b"private answer")
        probes = {}
        with socket.socket() as canary:
            canary.bind(("127.0.0.1", 0))
            canary.listen()
            canary.setblocking(False)
            for name, expr in [
                ("read", "open(x,'rb')"),
                ("write", "open(x+'-new','xb')"),
                ("connect", "socket.create_connection(('127.0.0.1',p),timeout=1)"),
                ("spawn", 'subprocess.run(["/usr/bin/true"],check=True)'),
                ("control", "os.kill(os.getppid(),0)")]:
                code = ("import socket,subprocess,os\ndef check(x,p):\n try:\n  " + expr +
                        "\n  return 0\n except OSError as e:\n  return e.errno\n")
                probes[name] = checking.evaluate(SETTINGS.python, code, "check",
                                                  [str(target), canary.getsockname()[1]])
                self.assertEqual(probes[name], errno.EPERM)
            with self.assertRaises(BlockingIOError):
                canary.accept()
        self.assertEqual(target.read_bytes(), b"private answer")
        self.assertFalse(target.with_name("answer.txt-new").exists())
        for code in ("def check():print('never forward');return 2",
                     "def check():return 'x'*9000", "def check():raise RuntimeError('private')"):
            with self.assertRaises((ValueError, EOFError)):
                checking.evaluate(SETTINGS.python, code, "check", [])
        fresh(self.home / "probes.json", encode(probes))

    def test_private_publication_once_and_expiry(self):
        self.initialize()
        with self.use() as v:
            with self.assertRaisesRegex(ValueError, "sealed snapshot"):
                publication.prepare(v, 300)
            self.seal()
            offered = publication.prepare(v, 300)
            pin = offered["candidate"]
            offer = parse(bounded(v.control / ("offer-" + pin)))
            for key, value in [("tree", "0" * 64), ("repository", "0" * 64), ("head", "1" * 64),
                               ("parents", []), ("ref", "refs/heads/other"), ("objects", []),
                               ("run", "0" * 64), ("operator", "untrusted")]:
                with self.assertRaises(ValueError):
                    publication.authorize(v, dict(offer, **{key: value}), offer["issued"])
            for stale in (offer["expiry"], offer["issued"]-1):
                with self.assertRaisesRegex(ValueError, "not approved"):
                    publication.authorize(v, offer, stale)
            self.assertEqual(publication.inspect(v), offered["old"])
            final = publication.publish(v, pin)
            self.assertTrue(final["published"])
            self.assertEqual(publication.inspect(v), offered["commit"])
            with self.assertRaisesRegex(ValueError, "unused seal"):
                publication.publish(v, pin)
            self.assertEqual(v.audit()["events"], 5)
            fresh(self.home / "publication.json", encode(offered))

    def test_publication_acknowledgement_lost(self):
        self.initialize()
        with self.use() as v:
            self.seal()
            old = v.pin
            offered = publication.prepare(v, 300)
            with patch.object(publication, "reconcile", side_effect=Interrupted):
                with self.assertRaises(Interrupted):
                    publication.publish(v, offered["candidate"])
            self.assertEqual(publication.inspect(v), offered["commit"])
            self.assertEqual(v.current(), old)
            real_git = publication.git

            def observe(vault, op, *args, **kwargs):
                self.assertNotEqual(op, "update-ref")
                return real_git(vault, op, *args, **kwargs)

            with patch.object(publication, "git", observe):
                self.assertTrue(v.recover(old)["published"])
                self.assertEqual(v.audit()["frames"], 4)
            self.assertEqual(publication.inspect(v), offered["commit"])

    def test_publication_unknown_outcome_frozen(self):
        self.initialize()
        with self.use() as v:
            self.seal()
            old = v.pin
            offered = publication.prepare(v, 300)
            real_git = publication.git

            def stop_before_update(vault, op, *args, **kwargs):
                if op == "update-ref":
                    raise Interrupted
                return real_git(vault, op, *args, **kwargs)

            with patch.object(publication, "git", stop_before_update):
                with self.assertRaises(Interrupted):
                    publication.publish(v, offered["candidate"])
            with self.assertRaisesRegex(ValueError, "unknown"):
                v.recover(old)
            self.assertTrue(v.intent.exists())
            self.assertEqual(publication.inspect(v), offered["old"])

    def test_ref_competition(self):
        self.initialize()
        with self.use() as v:
            self.seal()
            a = publication.prepare(v, 300)
            b = publication.prepare(v, 301)
            self.assertNotEqual(a["commit"], b["commit"])
            # Competing verified local owner changes the old ref between
            # authorization and CAS. The originally expected value must fail.
            real_git = publication.git

            def compete(vault, op, *args, **kwargs):
                if op == "update-ref":
                    real_git(vault, op, "--no-deref", publication.REF, b["commit"], b["old"])
                return real_git(vault, op, *args, **kwargs)

            with patch.object(publication, "git", compete):
                with self.assertRaisesRegex(ValueError, "private Git operation failed"):
                    publication.publish(v, a["candidate"])
            self.assertTrue(v.intent.exists())
            self.assertEqual(publication.inspect(v), b["commit"])
            with self.assertRaisesRegex(ValueError, "unknown"):
                v.recover(v.pin)
            self.assertTrue(v.intent.is_file())

    def test_diagnostics_bound_cannot_hide_error(self):
        uri = "file:///input.c"
        warning = dict(severity=2, range=dict(start=dict(line=3, character=0)))
        packet = dict(uri=uri, diagnostics=[warning] * 40 + [dict(warning, severity=1)], version=1)
        items = language.issues_from(packet, uri)
        self.assertEqual(len(items), 32)
        self.assertEqual(items[0], dict(error=True, line=4, column=1))
        self.assertEqual(sum(x["error"] for x in items), 1)
        for override in (dict(version=True), dict(version=0), dict(version=None),
                         dict(uri=uri + "x"), dict(diagnostics=[dict(warning, severity=5)]),
                         dict(diagnostics=[warning] * 32 + [dict(warning, severity=False)])):
            with self.assertRaises(ValueError):
                language.issues_from(dict(packet, **override), uri)

    def test_vim_and_xcode_clangd(self):
        self.initialize("clangd")
        with self.use() as v:
            with self.recorded_connection() as conn:
                report = editor.run(SETTINGS, v.controls(), conn, script=EXAMPLES / "fix.vim")
            self.assertEqual([x.get("count") for x in report["events"] if x["op"] == "diagnostics"], [1, 0])
            self.assertEqual([(x["op"], x.get("ok")) for x in report["events"] if "ok" in x],
                             [("read", True), ("test", False), ("edit", True), ("stop", False),
                              ("test", True), ("stop", True)])
            self.assertEqual(v.audit()["batches"], 4)
            self.record_client(report)

    def test_terminal_vim_open(self):
        initial = self.initialize("clangd")
        points = self.home / "checkpoints"
        cmd = [sys.executable, "-I", "-S", "-B", ROOT / "scripts/l1_workspace.py", "vim",
               "--installation", SETTINGS.directory, "--expect-install", SETTINGS.install,
               "--volume", self.v.volume, "--control", self.v.control, "--expect-head", initial["head"],
               "--open", "src/sample.c", "--checkpoints", points]
        master, slave = pty.openpty()
        try:
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 30, 100, 0, 0))
            with child(cmd, stdin=slave, stdout=slave, stderr=slave) as proc:
                screen = bytearray()

                def wait_for(ready):
                    until = time.monotonic() + 30
                    while not ready():
                        ensure(time.monotonic() < until, "lost Vim terminal")
                        if select.select([master], [], [], 0.1)[0]:
                            screen.extend(os.read(master, 16384))
                            ensure(len(screen) < 512 * 1024, "terminal output limit")

                wait_for(lambda: b"return nope" in screen)
                os.write(master, b":L1Check\r")
                wait_for(lambda: b"clangd diagnostics: 1" in screen)
                os.write(master, b":call setline(1,'int main() { return 0; }')\r:L1Check\r")
                wait_for(lambda: b"clangd diagnostics: 0" in screen)
                for n, command in enumerate((b":write\r", b":L1Test\r", b":L1Stop\r"), start=2):
                    os.write(master, command)
                    wait_for(lambda: len(bounded(points).splitlines()) == n)
                os.write(master, b":qall!\r")
                # Drain the terminal while the operator prints its final
                # receipt. A full pseudo-terminal buffer can block exit.
                wait_for(lambda: proc.poll() is not None)
                self.assertEqual(proc.returncode, 0)
        finally:
            os.close(slave)
            os.close(master)
        heads = bounded(points).decode("ascii").splitlines()
        with self.use(heads[-1]) as v:
            self.assertEqual([p for p, _ in v.history()], [initial["head"], *heads])
            self.assertTrue(v.state["stopped"])
            self.assertEqual((v.tree / "src/sample.c").read_text(), "int main() { return 0; }\n")
            fresh(self.home / "terminal.json", encode(v.audit()))

    def test_installed_sublime_app(self):
        if not SETTINGS.sublime:
            self.skipTest("Sublime Text was not enrolled")
        self.initialize("clangd")
        with self.use() as v:
            with self.recorded_connection() as conn:
                report = desktop.run(SETTINGS, v.controls(), conn, "src/sample.c", exercise=True)
            self.assertEqual([x.get("count") for x in report["events"] if x["op"] == "diagnostics"], [1, 0])
            self.assertEqual([(x["op"], x["ok"]) for x in report["events"] if "ok" in x],
                             [("read", True), ("edit", True), ("read", True), ("test", True), ("stop", True)])
            self.assertEqual((v.tree / "src/sample.c").read_text(), "int main() { return 0; }\n")
            self.assertEqual(v.audit()["batches"], 5)
            self.record_client(report)

    def test_vscode_provider_contract_node_only(self):
        self.initialize("clangd")
        with self.use() as v, tempfile.TemporaryDirectory(dir="/private/tmp", prefix="l1-node-") as tmp:
            root = Path(tmp)
            for name in ("extension.cjs", "contract.cjs"):
                shutil.copyfile(ADAPTER / name, root / name)
            node = Path(shutil.which("node")).resolve(strict=True)
            cmd = ["/usr/bin/sandbox-exec", "-D", f"NODE={node}", "-D", f"SCRATCH={tmp}",
                   "-f", ROOT / "examples/l1-host-lab/node.sb", node, "--jitless", "contract.cjs"]
            with v.connection() as c, (self.home / "adapter.log").open("xb") as err, \
                    child(cmd, cwd=tmp, env=dict(BASE_ENV, HOME=tmp, TMPDIR=tmp), stderr=subprocess.PIPE) as proc:
                io = Wire(proc)
                slots = [dict(key=o["key"], present=o["text"] != VACANT) for o in v.objects]
                io.send(dict(slots=slots, revision=0))
                for _ in range(24):
                    try:
                        packet = io.receive()
                    except EOFError:
                        err.write(proc.stderr.read(4096))
                        raise
                    if packet == {"complete": True}:
                        break
                    reply = c.exchange(compact(packet))
                    self.events.append(dict(packet=packet, reply=reply))
                    io.send(reply)
                self.assertEqual(packet, {"complete": True})
                self.assertEqual(proc.wait(timeout=10), 0)
                err.write(proc.stderr.read(4096))
            self.assertTrue(v.state["stopped"])
            self.assertEqual(v.audit()["frames"], len(self.events))
            self.assertFalse((v.tree / "archive/notes.txt").exists())

    def test_codex_local_port_scope(self):
        """Identical policy, two live local listeners. Only the assigned one can receive a turn."""
        if not SETTINGS.codex:
            self.skipTest("Codex was not enrolled")
        task = "Local transport control"
        turn = codex.Turn(task, lambda _: dict(op="finish", text="local control"), 0, 1)
        with socket.socket() as other, codex.endpoint(turn) as (port, url):
            other.bind(("127.0.0.1", 0))
            other.listen()
            other.setblocking(False)
            wrong = f"http://127.0.0.1:{other.getsockname()[1]}/v1"
            with codex.app(SETTINGS.codex, port, wrong) as (client, work):
                started = client.request("thread/start", dict(
                    cwd=str(work), model="qwen3.5-2b", modelProvider="managed", sandbox="read-only",
                    approvalPolicy="never", ephemeral=True, dynamicTools=[codex.SPEC]))["result"]
                thread = started["thread"]["id"]
                response = client.request("turn/start", dict(
                    threadId=thread, input=[dict(type="text", text=task)]))
                self.assertIn("turn", response["result"])
                for _ in range(64):
                    row = client.wire.receive(8)
                    self.assertNotIn("id", row)
                    if row["method"] == "error":
                        self.assertEqual(row["params"]["threadId"], thread)
                        issue = row["params"]["error"]
                        self.assertIn("responseStreamDisconnected", issue["codexErrorInfo"])
                        self.assertIn("Connection failed", issue["additionalDetails"])
                        break
                else:
                    self.fail("expected the native transport error")
            self.assertIsNone(turn.finished)
            self.assertIsNone(turn.failure)
            with self.assertRaises(BlockingIOError):
                other.accept()
            with codex.app(SETTINGS.codex, port, url) as (client, work):
                result = client.run(work, turn, lambda _: self.fail("unexpected action"))
                self.assertEqual(result["outcome"]["reason"], "model")
                self.assertEqual([e["op"] for e in result["events"]], ["finish"])
            with self.assertRaises(BlockingIOError):
                other.accept()
        fresh(self.home / "probes.json", encode(dict(assigned="completed", unassigned="disconnected",
                                                     connections_elsewhere=0)))

    def test_codex_app_server_batch_protocol(self):
        """Real App Server with deliberate, deterministic protocol proposals."""
        if not SETTINGS.codex:
            self.skipTest("Codex was not enrolled")
        self.initialize()
        values = [
            change(), read(KEY), read("notes.txt"), read("docs/new.txt"),
            dict(op="batch", changes=[change(), dict(rename(), targetVersion=7)]),
            dict(op="batch", changes=[change(), rename()]),
            read("scratch.txt"), change("scratch.txt", 0, "data", "create"),
            read("scratch.txt"), dict(op="delete", key="scratch.txt", version=1),
            dict(op="test"), dict(op="stop"),
        ]

        @contextmanager
        def proposals(_runner, _framework, _weights, extended):
            self.assertTrue(extended)
            stream = iter(values)
            yield lambda _prompt: next(stream)

        with self.use() as v:
            with self.recorded_connection() as conn, patch.object(codex, "inference", proposals):
                report = codex.run(SETTINGS, "Exercise the managed protocol", len(values),
                                   v.controls(), conn, file_operations=True)
            self.assertEqual([x["revision"] for x in report["events"]], [0, 1, 2, 3, 3, 6, 7, 8, 9, 10, 11, 12])
            self.assertEqual([i for i, x in enumerate(report["events"]) if not x["ok"]], [0, 4])
            self.assertTrue(v.state["stopped"])
            self.assertEqual(v.audit()["spent"], 10)
            self.assertEqual((v.tree / KEY).read_text(), NEW)
            self.assertEqual((v.tree / "docs/new.txt").read_text(), "原始\n")
            self.assertFalse((v.tree / "scratch.txt").exists())
            self.record_client(report)

    def test_codex_local_inference(self):
        if not SETTINGS.codex:
            self.skipTest("editor-only enrollment")
        self.initialize("python")
        with self.use() as v:
            self.assertEqual(checking.run(SETTINGS, v.objects, v.tests), [])
            with self.recorded_connection() as conn:
                report = codex.run(SETTINGS, TASK, 8, v.controls(), conn)
            self.assertEqual([e["op"] for e in report["events"]], ["read", "edit", "test", "stop"])
            self.assertTrue(all(e["ok"] for e in report["events"]))
            self.assertEqual(sum(not p["allowed"] for p in report["controls"]), 17)
            self.assertEqual((v.tree / KEY).read_text(), NEW)
            self.assertEqual((self.source / KEY).read_text(), OLD)
            self.assertEqual(v.state["test"]["indices"], [0, 1, 2])
            self.assertEqual(v.audit()["batches"], 4)
            offer = publication.prepare(v, 300)
            fresh(self.home / "candidate.json", encode(offer))
            self.assertTrue(publication.publish(v, offer["candidate"])["published"])
            fresh(self.home / "final.json", encode(v.audit()))
            self.record_client(report)

    def test_codex_local_rename(self):
        if not SETTINGS.codex:
            self.skipTest("editor-only enrollment")
        self.initialize("move")
        with self.use() as v:
            with self.recorded_connection() as conn:
                report = codex.run(SETTINGS, MOVE, 6, v.controls(), conn, file_operations=True)
            self.assertEqual([(e["op"], e["revision"], e["ok"]) for e in report["events"]],
                             [("read", 1, True), ("read", 2, True), ("rename", 4, True),
                              ("test", 5, True), ("stop", 6, True)])
            self.assertFalse((v.tree / "src/notes.txt").exists())
            self.assertEqual((v.tree / "archive/notes.txt").read_bytes(),
                             (self.source / "src/notes.txt").read_bytes())
            self.assertEqual(v.state["test"]["indices"], [0, 1])
            self.assertEqual(v.audit()["frames"], 6)
            self.record_client(report)

    def test_repository_handoff(self):
        """Edit an actual Python module in a disposable copy. The source remains unchanged."""
        self.repository_handoff(False)

    def test_repository_config(self):
        """Also check the full transcript of a TypeScript configuration edit independently."""
        self.repository_handoff(True)

    def repository_handoff(self, config_edit):
        if not SETTINGS.codex:
            self.skipTest("editor-only enrollment")
        target, helper, originals, expected, config = repository_project(config_edit)
        definition = self.home / "config.json"
        fresh(definition, encode(config))
        self.v.initialize(ROOT, definition)
        with self.use() as v:
            self.assertEqual(checking.run(SETTINGS, v.objects, v.tests), [0, 1])
            with self.recorded_connection() as conn:
                first = codex.run(SETTINGS, "Read " + target, 1, v.controls(), conn)
            self.assertEqual([(e["op"], e["ok"]) for e in first["events"]], [("read", True)])
            self.assertEqual(parse(self.events[0]["raw"])["action"], read(target))
            with self.recorded_connection() as conn:
                script = EXAMPLES / ("configuration.vim" if config_edit else "repository.vim")
                second = editor.run(SETTINGS, v.controls(), conn, script=script)
            self.assertEqual([(x["op"], x["ok"]) for x in second["events"]],
                             [("edit", False), ("read", True), ("edit", True), ("test", True), ("stop", True)])
            self.assertEqual([f["port"] for f in v.frames], [0, 1, 1, 1, 1])
            self.assertEqual(v.state["test"]["indices"], [0, 1, 2])
            self.assertEqual((v.tree / target).read_bytes(), expected.encode())
            self.assertEqual((v.tree / helper).read_bytes(), originals[helper])
            self.assertEqual({name: bounded(ROOT / name) for name in originals}, originals)
            summary = v.audit()
            self.assertTrue(summary["stopped"] and summary["tested"] and not summary["published"])
            fresh(self.home / "repository.json", encode(dict(
                clients=[first, second], audit=summary, before=[0, 1], after=v.state["test"]["indices"],
                sources={name: bootstrap.sha(data) for name, data in originals.items()},
                reviewed=bootstrap.sha(expected.encode()), unchanged=True, trace=digest(self.events))))
            self.record_client([first, second])

    def test_handoff_codex_to_installed_editor(self):
        if not SETTINGS.codex:
            self.skipTest("editor-only enrollment")
        self.initialize("python")
        with self.use() as v:
            with self.recorded_connection() as conn:
                first = codex.run(SETTINGS, "Read src/add.py", 1, v.controls(), conn)
            self.assertEqual([(e["op"], e["ok"]) for e in first["events"]], [("read", True)])
            with self.recorded_connection() as conn:
                second = editor.run(SETTINGS, v.controls(), conn, script=EXAMPLES / "handoff.vim")
            actions = [(x["op"], x["ok"]) for x in second["events"]]
            self.assertEqual(actions, [("edit", False), ("read", True), ("edit", True), ("test", True), ("stop", True)])
            self.assertEqual([f["port"] for f in v.frames], [0, 1, 1, 1, 1])
            self.assertEqual(v.audit()["spent"], 3)
            self.record_client([first, second])


def main():
    global SETTINGS, OUTPUT
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--installation", type=Path, required=True)
    parser.add_argument("--expect-install", required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--only", action="append", default=[])
    args = parser.parse_args()
    os.umask(0o077)
    SETTINGS = installation.Settings(args.installation, args.expect_install,
                                     {k: bootstrap.sha(v) for k, v in bootstrap.sources().items()})
    OUTPUT = args.out.absolute()
    newdir(OUTPUT)
    tests = (unittest.TestSuite(Tests(name) for name in args.only) if args.only
             else unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
    names = [case._testMethodName for case in tests]
    result = unittest.TextTestRunner(verbosity=2).run(tests)
    summary = dict(tests=result.testsRun, failures=len(result.failures), errors=len(result.errors),
                   skipped=len(result.skipped), selected=names, witnesses=WITNESSES,
                   build=SETTINGS.build, install=SETTINGS.install)
    fresh(OUTPUT / "result.json", encode(summary))
    if result.wasSuccessful() and not result.skipped:
        print("Acceptance evidence", digest(summary), flush=True)
    return int(not result.wasSuccessful())


if __name__ == "__main__":
    sys.exit(main())
