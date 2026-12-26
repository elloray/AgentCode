"""Darwin handoff. Two fixed validator ports, no launcher or admin channel after activation."""
from contextlib import ExitStack, contextmanager
import ctypes
import os
from pathlib import Path
import stat
import struct

from l1_managed.common import SANDBOX, Wire, child, ensure
from l1_managed.storage import MAX_WIRE, bounded
from .bundle import PYTHON
from .receiver import REF

LIB = ctypes.CDLL(None)
TAGS = {"instruction": b"i", "plan": b"p", "vote": b"v"}


def descriptors():
    info = LIB.proc_pidinfo
    info.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int]
    buf = ctypes.create_string_buffer(8 * 64)
    size = info(os.getpid(), 1, 0, buf, len(buf))
    ensure(24 <= size < len(buf) and size % 8 == 0, "missing or truncated descriptor inventory")
    items = list(struct.iter_unpack("=II", buf.raw[:size]))
    ensure(len(dict(items)) == len(items), "duplicate descriptor")
    return dict(items)


def check_handles(extra):
    # PROC_FDTYPE_VNODE = 1 and PROC_FDTYPE_PIPE = 6 on this Darwin build.
    expected = {fd: 6 for fd in (0, 1, 2, *extra)}
    err = os.fstat(2)
    if stat.S_ISCHR(err.st_mode) and os.path.samestat(err, os.stat("/dev/null")):
        expected[2] = 1
    ensure(descriptors() == expected and all(stat.S_ISFIFO(os.fstat(i).st_mode)
                                            for i in expected if expected[i] == 6),
           "unexpected input, output or inherited descriptor")


def query(pid, operation, path=None):
    f = LIB.sandbox_check
    f.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int]
    value = f(pid, operation, 0) if path is None else f(pid, operation, 1, ctypes.c_char_p(os.fsencode(path)))
    ensure(value in (0, 1), "unknown sandbox result")
    return value


def check_child(proc, exe, log):
    buf = ctypes.create_string_buffer(4096)
    size = LIB.proc_pidpath(proc.pid, buf, len(buf))
    ensure(0 < size < len(buf) and os.fsdecode(buf.value) == str(exe) and proc.poll() is None
           and query(proc.pid, None) == 1 and query(proc.pid, b"file-read-data", exe) == 0
           and query(proc.pid, b"process-fork") == 1 and query(proc.pid, b"network-bind") == 1,
           "validator not confined")
    for p in (log.home / "origin", log.receiver / REF, *log.dirs):
        ensure(query(proc.pid, b"file-read-data", p) == query(proc.pid, b"file-write-data", p) == 1,
               "validator reached storage")


def restrict(log):
    loader = LIB.sandbox_init_with_parameters
    loader.argtypes = [ctypes.c_char_p, ctypes.c_uint64, ctypes.POINTER(ctypes.c_char_p),
                       ctypes.POINTER(ctypes.c_char_p)]
    flags = dict(RELEASE=log.release.path, HOME_DIR=log.home, ORIGIN=log.home / "origin",
                 LEFT=log.dirs[0], RIGHT=log.dirs[1], REGISTRY=log.dirs[2], RECEIVER=log.receiver,
                 PY=PYTHON, GIT=log.release.git, SANDBOX=Path(SANDBOX))
    code = bounded(log.release.checked("driver/l1_external/session.sb"), 16384)
    parents = {parent for p in flags.values() for parent in p.parents}
    ensure(len(parents) <= 256, "excessive parameter depth")
    for i, p in enumerate(sorted(parents)):
        flags[f"P{i}"] = p
        code += f'\n(allow file-read-metadata (literal (param "P{i}")))'.encode()
    args = [b for k, v in flags.items() for b in (k.encode(), os.fsencode(v))]
    params = (ctypes.c_char_p * (len(args) + 1))(*args, None)
    error = ctypes.c_char_p()
    if loader(code, 0, params, ctypes.byref(error)):
        if error.value is not None:
            LIB.sandbox_free_error.argtypes = [ctypes.c_char_p]
            LIB.sandbox_free_error(error)
        raise ValueError("session profile unavailable")
    pid = os.getpid()
    ensure(query(pid, None) == 1 and query(pid, b"process-fork") == 1
           and query(pid, b"network-bind") == 1 and query(pid, b"file-read-data", flags["ORIGIN"]) == 0
           and query(pid, b"file-write-data", flags["ORIGIN"]) == 1
           and query(pid, b"file-write-data", log.release.path / "A") == 1
           and query(pid, b"file-read-data", log.receiver / REF) == 1
           and query(pid, b"file-write-data", log.receiver / REF) == 1
           and all(query(pid, b"process-exec*", p) == 1 for p in (PYTHON, log.release.git, "/bin/sh")),
           "session retained operator permissions")
    for directory in log.dirs:
        ensure(query(pid, b"file-write-unlink", directory) == 1
               and query(pid, b"file-write-create", directory / "0000.admin") == 1,
               "administrative access retained")
    try:
        fd = os.open(log.receiver / REF, os.O_RDONLY | os.O_NOFOLLOW)
    except PermissionError:
        pass
    else:
        os.close(fd)
        raise ValueError("unexpected receiver access")


@contextmanager
def handoff(log):
    """Call only in the dedicated process, before reading any client-controlled bytes."""
    check_handles([])
    release = log.release
    ensure(release.ports is None, "handoff repeated")
    handles, ports = [], {}
    with ExitStack() as stack:
        for lane in ("A", "B"):
            exe, sb = release.checked(lane), release.checked("kernel.sb")
            proc = stack.enter_context(child([SANDBOX, "-D", f"KERNEL={exe}", "-f", sb, exe, "session"]))
            ch = Wire(proc, MAX_WIRE + 4)
            ensure(ch.line(20) == lane.encode(), "missing private validator")
            check_child(proc, exe, log)
            ports[lane] = (ch, proc)
            handles.extend([ch.reader, ch.writer])
        check_handles(handles)
        restrict(log)
        release.check()
        release.ports = ports
        yield
        for ch, proc in ports.values():
            proc.stdin.close()
            ensure(proc.wait(timeout=10) == 0 and not ch.buffer and not proc.stdout.read(),
                   "unconsumed validator output")


def exchange(ports, lane, mode, raw):
    ensure(mode in TAGS and (lane == "A" or mode == "vote") and len(raw) < MAX_WIRE,
           "management on session port")
    wire, proc = ports[lane]
    ensure(proc.poll() is None and not wire.buffer, "disconnected or ambiguous validator")
    wire.write((TAGS[mode] if lane == "A" else b"") + raw + b"\n", 30)
    answer = wire.line(30)
    ensure(b"\r" not in answer and not wire.buffer and proc.poll() is None, "invalid validator response")
    return answer
