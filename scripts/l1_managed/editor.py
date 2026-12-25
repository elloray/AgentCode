"""Pin a single editor process to a single authenticated socket and gate."""
import ctypes
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile

from .common import BASE_ENV, HERE, LIMIT, child, confined, digest, encode, ensure, parse, regular, shape
from .language import diagnostics
from . import observed


def check_peer(conn, process):
    # Darwin SOL_LOCAL, LOCAL_PEERPID. Check liveness while the child is
    # still owned by this parent. A JSON PID or role is never accepted.
    uid, gid = ctypes.c_uint(), ctypes.c_uint()
    creds = ctypes.CDLL(None).getpeereid
    creds.argtypes = [ctypes.c_int, ctypes.POINTER(ctypes.c_uint), ctypes.POINTER(ctypes.c_uint)]
    creds.restype = ctypes.c_int
    ensure(creds(conn.fileno(), ctypes.byref(uid), ctypes.byref(gid)) == 0
           and uid.value == os.geteuid() and gid.value == os.getegid()
           and conn.getsockopt(0, 2) == process.pid and process.poll() is None, "foreign peer")


def handle(settings, process, conn, canary, controls, connection, *, gui=False):
    check_peer(conn, process)
    binary = settings.plugin_host if gui else settings.vim
    observed.verify(process, binary, controls.values(), gui=gui)
    conn.settimeout(120)
    events = []
    ensure(all(regular(p) for p in controls.values()), "invalid control files")
    canaries = [p.parent / ("probe-" + secrets.token_hex(10)) for p in controls.values()]
    ensure(not any(p.exists() for p in canaries), "invalid canary")
    nonce = secrets.token_hex(24)
    conn.sendall(encode(dict(event="challenge", nonce=nonce, files=list(map(str, controls.values())),
                             canaries=list(map(str, canaries)), other=canary.getsockname()[1])) + b"\n")
    with conn.makefile("rb") as src:
        result = src.readline(256)
        ensure(result.endswith(b"\n") and parse(result) == {"checked": nonce}, "editor self-test failed")
        ensure(not any(p.exists() for p in canaries), "editor reached another domain")
        try:
            client, _ = canary.accept()
        except BlockingIOError:
            pass
        else:
            client.close()
            raise ValueError("editor connected to another service")
        conn.sendall(encode(dict(event="ready", revision=connection.revision,
                                 files=connection.keys)) + b"\n")
        for _ in range(256):
            line = src.readline(LIMIT + 1)
            if not line:
                break
            ensure(line.endswith(b"\n") and len(line) <= LIMIT, "invalid editor frame")
            check_peer(conn, process)
            if gui:
                observed.verify(process, binary, controls.values(), gui=True)
            request = parse(line)
            if "diagnostics" in request:
                shape(request, "diagnostics", "text")
                key = request["diagnostics"]
                ensure(key in connection.keys, "unknown document")
                issues = diagnostics(settings.clangd, Path(key).suffix, request["text"])
                events.append(dict(op="diagnostics", count=len(issues)))
                conn.sendall(encode(dict(issues=issues)) + b"\n")
                continue
            reply = connection.exchange(line[:-1].decode("utf-8"))
            events.append(dict(op=request["action"]["op"], packet=digest(request), ok=reply["ok"],
                               revision=reply["revision"], reply=digest(reply)))
            conn.sendall(encode(reply) + b"\n")
            if reply["stopped"]:
                break
    return dict(client="sublime" if gui else "vim", peer="credentials+live-pid", controls=list(controls),
                events=events)


def run(settings, controls, connection, first=None, script=None, errors=None):
    ensure(first is None or first in connection.keys, "unknown initial document")
    if not script:
        ensure(sys.stdin.isatty() and sys.stdout.isatty(), "Vim needs a terminal or a batch script")
    with tempfile.TemporaryDirectory(dir="/private/tmp", prefix="l1-vim-") as tmp, \
            socket.socket(socket.AF_UNIX) as server, socket.socket() as canary:
        base = Path(tmp)
        work = base / "work"
        work.mkdir(mode=0o700)
        addr = str(base / "editor.sock")
        server.bind(addr)
        os.chmod(addr, 0o600)
        server.listen(1)
        server.settimeout(10)
        canary.bind(("127.0.0.1", 0))
        canary.listen(1)
        canary.setblocking(False)
        plugin = work / "managed.vim"
        with plugin.open("xb") as dest:
            dest.write(regular(HERE / "managed.vim").read_bytes())
        env = dict(BASE_ENV, HOME=str(work), TMPDIR=str(work), LC_ALL="en_US.UTF-8", TERM="xterm-256color",
                   L1_SOCKET=addr, L1_START=first or "")
        args = [settings.vim, "-Nu", "NONE", "-i", "NONE", "-n", "--noplugin", "-X"]
        if script:
            with (work / "actions.vim").open("xb") as dest:
                dest.write(regular(script).read_bytes())
            args += ["--not-a-term", "-es", "-S", "managed.vim", "-S", "actions.vim"]
            if errors:
                args += ["-V1"]
            opts = dict(stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=errors or subprocess.DEVNULL)
        else:
            args += ["-S", "managed.vim"]
            opts = dict(stdin=None, stdout=None, stderr=None, start_new_session=False)
        cmd = confined("vim.sb", dict(SCRATCH=work, SOCKET=addr), args)
        with child(cmd, cwd=work, env=env, **opts) as process:
            conn, _ = server.accept()
            with conn:
                server.close()
                result = handle(settings, process, conn, canary, controls, connection)
            ensure(process.wait(timeout=10 if script else 120) == 0, "Vim exited unsuccessfully")
            return result
