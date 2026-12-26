"""Live post-launch capability checks and malformed history controls on disposable resources."""
import ctypes
import os
import signal
import subprocess

from l1_external.guard import query
from l1_external.journal import LANES
from l1_external.receiver import REF
from l1_managed.common import BASE_ENV, compact, encode, parse
from l1_managed.storage import fresh
from .support import READ, Case, packet


def workers(pid):
    lib = ctypes.CDLL(None)
    pids = (ctypes.c_int * 8)()
    count = lib.proc_listchildpids(pid, pids, ctypes.sizeof(pids))
    # The per-process list length is bounded here. Image identity is also required.
    if not 0 < count <= ctypes.sizeof(pids):
        raise ValueError("unavailable children")
    result = {}
    for child in pids:
        if child > 0:
            buf = ctypes.create_string_buffer(4096)
            if lib.proc_pidpath(child, buf, len(buf)) <= 0 or buf.value in result:
                raise ValueError("unidentified validator")
            result[buf.value] = child
    return result


class Custody(Case):
    def test_surrender(self):
        f = self.fixture()
        f.rotate(True)
        with f.pipe(1) as (proc, wire):
            self.assertEqual(wire.receive()["revision"], 0)
            pid = proc.pid
            self.assertEqual(query(pid, None), 1)
            self.assertEqual(query(pid, b"network-bind"), 1)
            self.assertEqual(query(pid, b"process-fork"), 1)
            for program in ("/bin/sh", self.release.git, self.release.path / "A"):
                self.assertEqual(query(pid, b"process-exec*", program), 1)
            for dest in (f.log.receiver / REF, f.src / "x", f.base / "spec.json"):
                self.assertEqual(query(pid, b"file-read-data", dest), 1)
                self.assertEqual(query(pid, b"file-write-data", dest), 1)
            for d in f.log.dirs:
                row, admin = d / "0001.row", d / "0000.admin"
                self.assertTrue(row.is_file() and admin.is_file())
                self.assertEqual(query(pid, b"file-write-create", row), 0)
                self.assertEqual(query(pid, b"file-write-create", admin), 1)
                for target in (admin, row):
                    self.assertEqual(query(pid, b"file-read-data", target), 0)
                    for op in (b"file-write-data", b"file-write-unlink", b"file-write-mode"):
                        self.assertEqual(query(pid, op, target), 1)
            children = workers(pid)
            self.assertEqual(set(children), {os.fsencode(self.release.checked(k)) for k in ("A", "B")})
            for child in children.values():
                for path in (f.home / "origin", f.log.receiver / REF, *(d / "0001.row" for d in f.log.dirs)):
                    self.assertEqual(query(child, b"file-read-data", path), 1)
                    self.assertEqual(query(child, b"file-write-data", path), 1)
            wire.write(packet(1, 0, READ).encode() + b"\n")
            self.assertEqual(wire.receive()["result"]["text"], "b")
            proc.stdin.close()
            self.assertEqual(proc.wait(10), 0)
        self.record(validatorProcesses=2, protectedLogs=3, read=True, administrativeCreate=False,
                    fork=False, git=False, networkBind=False)

    def test_extra_handle(self):
        f = self.fixture()
        with (f.src / "x").open("rb") as handle:
            r = subprocess.run(f.command("serve", "--expect-epoch", "0"), input=b"",
                               pass_fds=(handle.fileno(),), cwd="/", env=BASE_ENV,
                               capture_output=True, timeout=30)
        self.assertEqual((r.returncode, r.stdout), (3, b""))
        self.assertEqual(f.inspect()["rows"], 0)

    def test_missing_lane(self):
        for lane in ("A", "B"):
            f = self.fixture()
            with f.pipe() as (proc, wire):
                self.assertEqual(wire.receive()["revision"], 0)
                key = os.fsencode(self.release.checked(lane))
                pid = workers(proc.pid)[key]
                self.assertIsNone(proc.poll())
                self.assertEqual(workers(proc.pid)[key], pid)
                # Terminate only the named, measured test child of this test's server.
                os.kill(pid, signal.SIGTERM)
                wire.write(packet(1, 0, READ).encode() + b"\n")
                proc.stdin.close()
                self.assertEqual(proc.wait(15), 3)
                self.assertFalse(wire.buffer or proc.stdout.read())
            self.assertEqual(f.inspect()["position"], 0)
        self.record(stoppedLanes=2)

    def test_wrong_slot_class(self):
        for kind in ("rotate", "open"):
            f = self.fixture()
            if kind == "rotate":
                f.rotate(True)
                old, new = "admin", "row"
            else:
                f.start()
                old, new = "row", "admin"
            for d in f.log.dirs:
                (d / f"0000.{old}").rename(d / f"0000.{new}")
            f.cli("inspect", "--challenge", "f" * 64, status=3)
            f.cli("rotate", "--state", "revoked", "--expect-epoch", "0", status=2)
        self.record(mismatches=2)

    def test_revalidate_selection(self):
        f = self.fixture().start()
        _, body = f.prepare()
        value = parse(body)
        cmd = parse(value[-1])
        reply = parse(cmd[-1])
        reply["result"]["text"] = "different content"
        cmd[-1] = compact(reply)
        value[-1] = compact(cmd)
        changed = encode(value)
        # This passes the storage shape and matches across all three replicas.
        f.log.state.advance("select", changed)
        head = encode([1, f.log.state.tip, "select"]) + b"\n"
        for root, tag in zip(f.log.dirs, LANES, strict=True):
            fresh(root / "0001.row", head + tag + changed)
        f.cli("inspect", "--challenge", "d" * 64, status=3)
        f.cli("rotate", "--state", "revoked", "--expect-epoch", "0", status=2)
        with self.assertRaises(ValueError), f.reopen().transaction():
            self.fail("restored a forged grant")
        self.record(alignedCopies=3, refused=True)
