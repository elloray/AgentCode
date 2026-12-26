"""One process, one pipe pair, one transaction. Never accept role fields on a wire."""
import os
import selectors
import subprocess
import time

from l1_managed.common import BASE_ENV, SANDBOX, child, ensure
from l1_managed.storage import MAX_WIRE, bounded


def invoke(args, payload, *, cap=MAX_WIRE, cwd="/", env=BASE_ENV, timeout=30):
    """Bound all three pipes even if a validator stalls or writes before reading."""
    ensure(type(payload) is bytes and len(payload) <= MAX_WIRE, "input over limit")
    deadline = time.monotonic() + timeout
    result = bytearray()

    def remaining():
        t = deadline - time.monotonic()
        ensure(t > 0, "private endpoint timeout")
        return t

    with child(args, cwd=cwd, env=env, stderr=subprocess.PIPE) as p, selectors.DefaultSelector() as io:
        for fd in (p.stdout, p.stderr, p.stdin):
            os.set_blocking(fd.fileno(), False)
        io.register(p.stdout, selectors.EVENT_READ)
        io.register(p.stderr, selectors.EVENT_READ)
        pending = memoryview(payload)
        if pending:
            io.register(p.stdin, selectors.EVENT_WRITE)
        else:
            p.stdin.close()
        try:
            while io.get_map():
                for key, _ in io.select(remaining()):
                    stream = key.fileobj
                    try:
                        if stream is p.stdin:
                            n = os.write(stream.fileno(), pending[:65536])
                            ensure(n > 0, "closed input")
                            pending = pending[n:]
                            if not pending:
                                io.unregister(stream)
                                stream.close()
                        else:
                            chunk = os.read(stream.fileno(), 65536)
                            if not chunk:
                                io.unregister(stream)
                                continue
                            ensure(stream is p.stdout and len(result) + len(chunk) <= cap,
                                   "private endpoint error or overflow")
                            result.extend(chunk)
                    except BlockingIOError:
                        continue
            ensure(not pending and p.wait(timeout=remaining()) == 0, "incomplete endpoint")
        finally:
            if p.poll() is None:
                p.kill()
    return bytes(result)


def confined(profile, params, program, args, data, *, read_only=False, **kw):
    flags = [opt for key, value in params.items() for opt in ("-D", f"{key}={value}")]
    source = bounded(profile, 16384).decode("ascii")
    if read_only:
        writable = '(allow file-read* file-write* (subpath (param "REPO")) (literal "/dev/null"))'
        ensure(source.count(writable) == 1, "unexpected profile")
        source = source.replace(writable, '(allow file-read* (subpath (param "REPO")))\n'
                                '(allow file-read* file-write* (literal "/dev/null"))')
    if "REPO" in params:
        for i, parent in enumerate(params["REPO"].parents):
            ensure(i < 64, "receiver path too deep")
            flags.extend(("-D", f"PARENT{i}={parent}"))
            source += f'\n(allow file-read-metadata (literal (param "PARENT{i}")))'
    return invoke([SANDBOX, *flags, "-p", source, program, *args], data, **kw)


def ask(release, lane, mode, raw):
    ensure(type(raw) is bytes and not (b"\n" in raw or b"\r" in raw), "invalid private frame")
    ensure((lane == "A" and mode in ("preflight", "genesis", "plan", "instruction", "vote",
                                      "publish", "publish-vote", "reconcile"))
           or (lane == "B" and mode == "vote"), "invalid private port")
    exe = release.checked(lane)
    if release.ports is not None:
        from .guard import exchange
        result = exchange(release.ports, lane, mode, raw)
        release.checked(lane)
        return result
    answer = confined(release.checked("kernel.sb"), {"KERNEL": exe}, exe,
                      [mode] if lane == "A" else [], raw + b"\n", cap=MAX_WIRE + 3)
    ensure(answer.endswith(b"\n") and answer.count(b"\n") == 1 and b"\r" not in answer,
           "ambiguous endpoint output")
    release.checked(lane)
    return answer[:-1]
