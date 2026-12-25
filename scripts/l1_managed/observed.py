"""Darwin process observations, supplementary to the fail-closed profiles.

These checks are a version-specific measurement, never a proof that the OS
implements the profile, or that a finite probe list covers all authorities.
"""
import ctypes
import os
import select
from pathlib import Path
import struct
import time

from .common import HERE, ensure, regular


def resident(pid):
    # PROC_PIDTASKINFO in Darwin sys/proc_info.h, first two uint64_t fields.
    size = 6 * 8 + 12 * 4
    buf = ctypes.create_string_buffer(size)
    info = ctypes.CDLL(None).proc_pidinfo
    info.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int]
    ensure(info(pid, 4, 0, buf, size) == size, "missing task measurement")
    return struct.unpack_from("=QQ", buf)[1]


def case_output(process, wire):
    """Bound stdout, running time and sampled resident memory from outside."""
    deadline = time.monotonic() + 5
    output = bytearray()
    while time.monotonic() < deadline:
        status = process.poll()
        if status is None:
            try:
                rss = resident(process.pid)
            except ValueError:
                if process.poll() is None:
                    raise
            else:
                if rss > 256 * 1024**2:
                    process.kill()
                    raise ValueError("case resident limit")
        if not select.select([wire.reader], [], [], 0.02)[0]:
            continue
        chunk = os.read(wire.reader, 8193)
        if not chunk:
            ensure(process.wait(timeout=1) == 0 and output.endswith(b"\n") and output.count(b"\n") == 1,
                   "invalid case exit or output")
            return bytes(output)
        output.extend(chunk)
        ensure(len(output) <= 8192, "oversized case output")
    raise TimeoutError("case deadline")


def direct_child(pid, parent):
    # PROC_PIDT_SHORTBSDINFO, first two uint32_t fields in sys/proc_info.h.
    buf = ctypes.create_string_buffer(64)
    info = ctypes.CDLL(None).proc_pidinfo
    info.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int]
    return (pid > 0 and info(pid, 13, 0, buf, len(buf)) == len(buf)
            and struct.unpack_from("=II", buf) == (pid, parent))


def verify(process, binary, controls=(), *, gui=False):
    lib = ctypes.CDLL(None)
    path = lib.proc_pidpath
    path.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
    buf = ctypes.create_string_buffer(4096)
    until = time.monotonic() + 4
    expected = regular(Path(binary))
    # sandbox-exec first installs the profile, then execs the measured image.
    while True:
        ensure(process.poll() is None and time.monotonic() < until, "unobserved child image")
        if path(process.pid, buf, len(buf)) > 0 and os.fsdecode(buf.value) == str(expected):
            break
        time.sleep(0.005)
    check = lib.sandbox_check
    check.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int]
    check.restype = ctypes.c_int

    def query(operation, target=None):
        if target is None:
            return check(process.pid, operation, 0)
        return check(process.pid, operation, 1, ctypes.c_char_p(os.fsencode(target)))

    ensure(query(None) == 1 and query(b"network-bind") == 1, "expected a confined non-listening process")
    if gui:
        ensure(query(b"process-exec*", expected) == 0
               and query(b"process-exec*", "/usr/bin/true") == 1
               and query(b"process-exec*", "/bin/sh") == 1, "unrestricted GUI process execution")
    else:
        ensure(query(b"process-fork") == 1, "unexpected child process authority")
    ensure(query(b"file-read-data", expected) == 0, "positive image control failed")
    for item in (HERE / "installation.py", *controls):
        ensure(query(b"file-read-data", item) == 1 and query(b"file-write-data", item) == 1,
               "raw access to an operator resource")
    ensure(process.poll() is None, "lost live child")
