"""Recovery, loss, rekeying, replay, performance and cross-process serialization."""
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import secrets
import statistics
import subprocess
import sys
import time

from l1_external.service import exchange
from l1_managed.common import BASE_ENV, digest, encode, measure
from l1_managed.storage import fresh
from .support import EDIT, READ, SPEC, Case, packet


def crash(f, cut, approval=None):
    data = dict(release=str(f.release.path), build=f.release.pin, home=str(f.home),
                origin=f.origin, peer=f.peer, cut=cut, approval=approval)
    p = subprocess.run([sys.executable, "-I", "-S", "-B", Path(__file__).with_name("cut.py")],
                       env=BASE_ENV, cwd="/", input=encode(data) + b"\n", capture_output=True, timeout=60)
    if p.returncode != 79 or p.stdout or p.stderr:
        raise AssertionError(f"boundary {cut} missed, status {p.returncode}")


def race(f, op, *args, count=4):
    def one(_):
        r = subprocess.run(f.command(op, *args), cwd="/", env=BASE_ENV, input=b"",
                           capture_output=True, timeout=60)
        return r.returncode
    with ThreadPoolExecutor(max_workers=count) as pool:
        return sorted(pool.map(one, range(count)))


def fingerprint(rows):
    return digest([(p.name, measure(p)) for d in rows for p in sorted(d.iterdir())])


class Durability(Case):
    def test_receipt(self):
        f = self.fixture().start()
        f.request(READ)
        h = f.log.state
        with f.log.transaction(), self.assertRaises(ValueError):
            f.log.append("drain", f.peer)
        c, body = f.prepare(EDIT)
        f.start()
        self.assertNotEqual(f.peer, h.peer)
        with f.log.transaction(), self.assertRaises(ValueError):
            f.log.select(c, body)
        f.request(EDIT, ok=False)
        f.request(READ)
        f.request(EDIT)
        self.assertEqual(f.log.state.position, 3)
        f.request(EDIT, ok=False)

    def test_epoch(self):
        f = self.fixture().start()
        f.request(READ)
        pending = f.prepare(EDIT)
        old = f.log.state
        f.rotate(False)
        with self.assertRaises(ValueError):
            f.request(EDIT)
        with self.assertRaises(ValueError):
            f.start()
        f.cli("rotate", "--expect-epoch", "0", "--state", "enabled", status=2)
        f.rotate(True)
        with self.assertRaises(ValueError), f.log.transaction():
            f.log.select(*pending)
        self.assertEqual(f.log.state.head, old.head)
        self.assertEqual(f.log.state.epoch, 2)
        f.start()
        f.request(EDIT, ok=False)
        f.request(READ)
        f.request(EDIT)
        self.assertEqual(f.inspect()["spent"], 3)

    def test_active_revocation(self):
        f = self.fixture()
        with f.pipe() as (process, wire):
            self.assertEqual(wire.receive()["revision"], 0)
            wire.write(packet(1, 0, READ).encode() + b"\n")
            self.assertTrue(wire.receive()["ok"])
            f.rotate(False)
            wire.write(packet(2, 1, EDIT).encode() + b"\n")
            process.stdin.close()
            self.assertEqual(process.wait(timeout=10), 3)
            self.assertFalse(wire.buffer or process.stdout.read())
        self.assertEqual(f.inspect()["position"], 1)
        f.rotate(True)
        with f.pipe(2) as (process, wire):
            self.assertEqual(wire.receive()["revision"], 1)
            wire.write(packet(1, 1, EDIT).encode() + b"\n")
            self.assertFalse(wire.receive()["ok"])
            process.stdin.close()
            self.assertEqual(process.wait(timeout=10), 0)

    def test_race(self):
        f = self.fixture()
        results = []
        for n in range(8):
            codes = race(f, "rotate", "--state", "enabled", "--expect-epoch", str(n))
            self.assertEqual(codes, [0, 2, 2, 2])
            self.assertEqual(f.inspect()["epoch"], n + 1)
            results.append(codes)
        self.record(attempts=32, wins=8, results=results)

    def test_power_boundaries(self):
        outcomes = {}
        for cut in ("before", 1, 2, "short", 3, 4, 5, 6, "send"):
            f = self.fixture().start()
            crash(f, cut)
            before = fingerprint(f.log.dirs)
            if cut in (1, 2, "short", 4, 5):
                f.cli("inspect", "--challenge", secrets.token_hex(32), status=3)
                f.cli("rotate", "--state", "enabled", "--expect-epoch", "0", status=2)
                self.assertEqual(fingerprint(f.log.dirs), before)
                outcomes[str(cut)] = "frozen"
                continue
            status = f.inspect()
            self.assertEqual(fingerprint(f.log.dirs), before)
            self.assertEqual(status["position"], int(cut != "before"))
            self.assertEqual(status["pending"], cut == 3)
            f.start()
            self.assertFalse(f.log.state.pending)
            with f.log.transaction(), self.assertRaises(ValueError):
                f.log.append("drain", f.peer)
            f.request(EDIT, ok=False)
            f.request(READ)
            f.request(EDIT)
            outcomes[str(cut)] = ["old", "new"][status["position"]]
        self.record(processExits=len(outcomes), outcomes=outcomes)

    def test_missing_and_conflicting(self):
        for kind in ("missing", "rewrite", "hole", "alias", "hardlink", "permissions", "swap-directory"):
            f = self.fixture().start()
            left, right, reg = f.log.dirs
            slot = left / "0000.row"
            original = slot.read_bytes()
            preserved = f.base / "preserved"
            if kind == "swap-directory":
                left.rename(preserved)
                left.mkdir(mode=0o700)
                fresh(slot, original)
            elif kind == "permissions":
                slot.chmod(0o600)
            else:
                slot.rename(preserved)
                if kind == "rewrite":
                    fresh(slot, original[:-3] + b"bad")
                if kind == "hole":
                    fresh(left / "0001.row", original)
                if kind == "alias":
                    slot.symlink_to(preserved)
                if kind == "hardlink":
                    os.link(preserved, slot)
            f.cli("inspect", "--challenge", secrets.token_hex(32), status=3)
            with self.assertRaises((ValueError, OSError)), f.reopen().transaction():
                self.fail("unexpected recovery")
        self.record(corruptions=7)

    def test_witness_and_floor(self):
        f = self.fixture().start()
        f.request(READ)
        old = f.inspect()
        f.request(EDIT)
        last = f.inspect()
        for i, d in enumerate(f.log.dirs):
            for slot in sorted(d.iterdir())[old["rows"]:]:
                slot.rename(f.base / f"prior-{i}-{slot.name}")
            if i < 2:
                f.cli("inspect", "--challenge", secrets.token_hex(32), status=3)
        # Explicit negative control. No single-host mechanism can tell that
        # all copies have regressed after losing the independently kept head.
        self.assertEqual(f.inspect()["head"], old["head"])
        f.cli("inspect", "--challenge", secrets.token_hex(32), "--floor", last["floor"], status=3)
        with self.assertRaises(ValueError), f.log.transaction():
            self.fail("live controller forgot newer prefix")
        self.record(wholeRollbackWithoutFloor="indistinguishable", withFloor="refused",
                    survivingCopies=[2, 1])

    def test_terminal_failure(self):
        f = self.fixture().start()
        raw = packet(1, 0, READ)
        with self.assertRaisesRegex(Exception, "uncertain delivery"):
            exchange(f.log, f.peer, f.epoch, raw, lambda _: (_ for _ in ()).throw(BrokenPipeError()))
        self.assertFalse(f.log.state.pending)
        f.start()
        f.request(EDIT, ok=False)
        f.request(READ)
        f.request(EDIT)


class Budget(Case):
    def test_budget(self):
        f = self.fixture(dict(SPEC, tests=[dict(kind="text", key="x", expected="b")])).start()
        elapsed = []
        for i in range(100):
            if i == 50:
                f.rotate(True)
                f.start()
            t = time.monotonic_ns()
            f.request(READ)
            elapsed.append(time.monotonic_ns() - t)
        self.assertEqual(f.log.state.history[5], 100)
        self.assertEqual(f.inspect()["revision"], 100)
        before = f.log.state
        f.request(READ, ok=False)
        f.request(EDIT, ok=False)
        self.assertEqual(f.log.state, before)
        self.assertEqual(f.inspect()["spent"], 100)
        self.record(**f.profile(100, elapsed), p50Ns=statistics.median_low(elapsed),
                    p95Ns=sorted(elapsed)[94], worstNs=max(elapsed))
