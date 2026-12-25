"""Synthetic-only operator. Never connect this test to a real project or provider."""
import json
import os
from pathlib import Path
import select
import shutil
import subprocess
import sys
import time

KIT = Path(__file__).resolve().parent
PATH = "/usr/bin:/bin:/usr/sbin:/sbin"
OLD = "draft\n"
NEW = 'revision 1 你好 "ok"\n'
KEY = "work.txt"
READ = {"op": "read", "key": KEY}
EDIT = {"op": "edit", "key": KEY, "text": NEW, "version": 0}
TEST = {"op": "test"}
STOP = {"op": "stop"}
ADMIN = {"op": "approve", "branch": "main"}


def require(ok, label):
    if not ok:
        raise RuntimeError(label)


def compact(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def unique(pairs):
    require(len(pairs) == len(dict(pairs)), "duplicate JSON member")
    return dict(pairs)


def parse(text):
    return json.loads(text, object_pairs_hook=unique)


def packet(revision, action):
    return compact(dict(revision=revision, action=action))


class Lines:
    def __init__(self, process):
        self.p = process
        self.buf = bytearray()

    def send(self, value):
        self.p.stdin.write((value + "\n").encode())
        self.p.stdin.flush()

    def receive(self, timeout=20):
        end = time.monotonic() + timeout
        while b"\n" not in self.buf:
            require(len(self.buf) < 1024 * 1024, "oversize response")
            remaining = end - time.monotonic()
            if remaining <= 0 or not select.select([self.p.stdout], [], [], remaining)[0]:
                raise TimeoutError("peer did not respond")
            part = os.read(self.p.stdout.fileno(), 65536)
            require(part, "peer closed without a response")
            self.buf.extend(part)
        raw, _, self.buf = self.buf.partition(b"\n")
        return parse(raw)


def close(child):
    if child.stdin and not child.stdin.closed:
        child.stdin.close()
    try:
        child.wait(timeout=4)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait()
    child.stdout.close()


class Volume:
    """One trusted lifetime in memory, one synthetic workspace, one client at a time."""
    def __init__(self, source, release, pin, base, *, include_policy=False):
        self.base = base
        self.include_policy = include_policy
        self.cmd = [sys.executable, "-B", str(source / "scripts/l1_deploy.py"), "exec",
                    "--release", str(release), "--expect-build", pin]
        self.env = {"PATH": PATH, "LC_ALL": "C"}
        self.roots = ["--store", str(base / "managed"), "--anchor", str(base / "anchor")]
        self.head = None
        self.p = None
        ws = base / "unmanaged"
        ws.mkdir(parents=True, mode=0o700)
        shutil.copyfile(source / "AGENT-PROTOCOL.md", ws / "AGENT-PROTOCOL.md")
        (ws / KEY).write_text(OLD)
        files = [KEY, "AGENT-PROTOCOL.md"] if include_policy else [KEY]
        config = dict(files=files, artifact=KEY, hosts=[], branches=[],
                      checks=[dict(key=KEY, expected=NEW)])
        cfg = base / "config.json"
        cfg.write_text(compact(config))
        result = self.call("init", "--workspace", ws, "--config", cfg)
        self.head = result["head"]
        self.revision = result["revision"]

    def args(self, op):
        flags = ["--expect-head", self.head] if self.head else []
        return [*self.cmd, op, *self.roots, *flags]

    def call(self, op, *flags):
        out = subprocess.run([*self.args(op), *flags], stdin=subprocess.DEVNULL,
                             cwd="/", env=self.env, stdout=subprocess.PIPE, timeout=45, check=True)
        return parse(out.stdout)

    def connect(self):
        require(self.p is None, "one principal per connection")
        self.p = subprocess.Popen(self.args("client"), cwd="/", env=self.env, close_fds=True,
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.io = Lines(self.p)
        require(self.io.receive() == {"event": "ready", "revision": self.revision, "peerIsolation": "external"}, "connect")

    def exchange(self, raw):
        require(isinstance(raw, str) and "\n" not in raw and len(raw.encode()) < 262144,
                "invalid frame")
        self.io.send(raw)
        out = self.io.receive()
        require(out["event"] == "reply", "protocol error")
        reply = out["reply"]
        require(set(reply) == {"ok", "stopped", "result", "revision"}, "unexpected response")
        require(self.revision + int(reply["ok"]) == reply["revision"], "unexpected sequence")
        require((self.head != out["head"]) == reply["ok"], "head did not match decision")
        with (self.base / "exchange.ndjson").open("a", encoding="utf-8") as log:
            log.write(compact(dict(packet=raw, reply=reply)) + "\n")
        self.head, self.revision = out["head"], reply["revision"]
        return reply

    def disconnect(self, success=True):
        if self.p is not None:
            close(self.p)
            ret = self.p.returncode
            self.p = None
            if success:
                require(ret == 0, "client refused")

    def confirm(self, expected, spent):
        self.disconnect()
        verified = self.call("verify", "--require-stopped")
        require(verified["stopped"] and verified["head"] == self.head and
                verified["revision"] == expected and verified["spent"] == spent, "verify")
        self.call("export", "--dest", self.base / "export")
        require((self.base / "export" / KEY).read_text() == NEW, "export mismatch")
        require((self.base / "unmanaged" / KEY).read_text() == OLD, "source changed")
        if self.include_policy:
            require((self.base / "unmanaged/AGENT-PROTOCOL.md").read_bytes() ==
                    (self.base / "export/AGENT-PROTOCOL.md").read_bytes(), "policy changed")
        return dict(revision=expected, spent=spent, stopped=True, export="match", original="unchanged")
