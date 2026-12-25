"""Shared wire primitives. Nothing on an untrusted pipe is Python source."""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import select
import stat
import subprocess
import time

HERE = Path(__file__).resolve().parent
BASE_ENV = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C", "HOME": "/nonexistent"}
LIMIT = 256 * 1024
MAX_ID = (1 << 53) - 1
SANDBOX = "/usr/bin/sandbox-exec"


def ensure(ok, why):
    if not ok:
        raise ValueError(why)


def natural(value, maximum=MAX_ID):
    return type(value) is int and 0 <= value <= maximum


def compact(data):
    return json.dumps(data, ensure_ascii=False, allow_nan=False, separators=(",", ":"), sort_keys=True)


def encode(data):
    return compact(data).encode("utf-8")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def digest(item):
    return sha(encode(item))


def regular(p):
    p = Path(p)
    mode = p.lstat()
    ensure(p.is_absolute() and p.resolve(strict=True) == p and stat.S_ISREG(mode.st_mode)
           and mode.st_nlink == 1, "expected a unique regular file")
    return p


def measure(path):
    with regular(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def distinct(items):
    result = {}
    for key, value in items:
        ensure(key not in result, "duplicate JSON field")
        result[key] = value
    return result


def nonfinite(_value):
    raise ValueError("nonfinite JSON value")


def parse(raw):
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8")
    value = json.loads(raw, object_pairs_hook=distinct, parse_constant=nonfinite)
    encode(value)  # also reject unpaired Unicode surrogates
    return value


def shape(value, *keys):
    ensure(type(value) is dict and value.keys() == set(keys), "unexpected fields")


def confined(profile, params, args):
    flags = [opt for key, value in params.items() for opt in ("-D", f"{key}={value}")]
    return [SANDBOX, *flags, "-f", HERE / profile, *args]


@contextlib.contextmanager
def child(cmd, *, cwd="/", env=BASE_ENV, **kwargs):
    opts = dict(stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                close_fds=True, bufsize=0, start_new_session=True)
    opts.update(kwargs)
    proc = subprocess.Popen(cmd, cwd=cwd, env=env, **opts)
    try:
        yield proc
    finally:
        if proc.stdin:
            proc.stdin.close()
        if proc.poll() is None:
            try:
                proc.wait(timeout=1)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        for fd in (proc.stdout, proc.stderr):
            if fd:
                fd.close()


class Wire:
    """Bounded, deadline-based I/O on exclusive streams, including partial frames."""

    def __init__(self, process, size=LIMIT):
        self.writer = process.stdin.fileno()
        self.reader = process.stdout.fileno()
        self.size = size
        self.buffer = bytearray()
        for fd in (self.reader, self.writer):
            os.set_blocking(fd, False)

    def send(self, value, timeout=10):
        self.write(encode(value) + b"\n", timeout)

    def write(self, data, timeout=10):
        ensure(0 < len(data) <= self.size, "invalid send size")
        until = time.monotonic() + timeout
        view = memoryview(data)
        while view:
            if time.monotonic() >= until or not select.select([], [self.writer], [], max(0, until - time.monotonic()))[1]:
                raise TimeoutError("write deadline")
            try:
                n = os.write(self.writer, view)
            except BlockingIOError:
                continue
            ensure(n > 0, "write closed")
            view = view[n:]

    def line(self, timeout=20):
        until = time.monotonic() + timeout
        while True:
            end = self.buffer.find(b"\n")
            if end >= 0:
                data = bytes(self.buffer[:end])
                del self.buffer[:end + 1]
                ensure(0 < len(data) < self.size, "invalid line length")
                return data
            ensure(len(self.buffer) < self.size, "frame too long")
            if time.monotonic() >= until or not select.select([self.reader], [], [], max(0, until - time.monotonic()))[0]:
                raise TimeoutError("read deadline")
            try:
                data = os.read(self.reader, min(65536, self.size - len(self.buffer)))
            except BlockingIOError:
                continue
            if not data:
                raise EOFError("unexpected disconnect")
            self.buffer.extend(data)

    def receive(self, timeout=20):
        return parse(self.line(timeout))
